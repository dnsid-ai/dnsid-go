//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/internal/cryptoutil"
	"github.com/dnsid-ai/dnsid-go/jose"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const testLR = "c2sp-tlog:testnet:https://log.example#issuance_AAAAAAAAAAAAAAAAAAAAAA"
const testOrg = "11111111-1111-4111-8111-111111111111"
const testDomain = "agent.example"

type fixture struct {
	mu          sync.Mutex
	t           *testing.T
	gi          string // governance domain used by the registry fakes and the issuance event
	operational dnsid.KeyProvider
	entity      dnsid.KeyProvider
	client      *Client
	store       *FileFoundryStore
	registry    *fakeRegistry
	log         *fakeLog
	record      string
	responses   map[string]json.RawMessage
	dnsMissing  bool
	publicCalls int
	dnsCalls    int
	publicURLs  []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithGI(t, "governance.example")
}

// newFixtureWithGI builds a fixture whose registry onboarding, publication
// config, published record and ISSUANCE event all use gi as the governance
// domain, with the entity key endpoint at https://<gi>/ek.
func newFixtureWithGI(t *testing.T, gi string) *fixture {
	t.Helper()
	f := &fixture{t: t, gi: gi, operational: dnsid.GenerateEd25519KeyProvider(), entity: dnsid.GenerateES256KeyProvider(), responses: map[string]json.RawMessage{}}
	store, err := NewFileFoundryStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	logClient, err := c2sptlog.New(testLR)
	if err != nil {
		t.Fatal(err)
	}
	f.log = &fakeLog{NoopLogReader: dnsidlog.NoopLogReader{Method: "fake"}, f: f}
	f.registry = &fakeRegistry{f: f, logClient: logClient, status: "VERIFIED", responseDomain: testDomain}
	var onboarding dnsid.OrganizationOnboardingResponse
	// The registry returns gi in non-canonical form (mixed case, trailing dot)
	// so Foundry's normalization is exercised.
	if err := json.Unmarshal([]byte(`{"org_id":"`+testOrg+`","governance_domain":"`+mixedCase(gi)+`.","gi":{"domain":"`+strings.ToUpper(gi)+`","state":"verified","gate_authorized":true},"ek":{"status":"verified"}}`), &onboarding); err != nil {
		t.Fatal(err)
	}
	f.registry.onboarding = &onboarding
	f.publish(f.operational, gi, testLR, dnsid.AgentStateActive)
	f.client = f.newClient(f.operational, store)
	return f
}

// mixedCase capitalizes the first letter of each label, matching the
// non-canonical "Governance.Example" form the registry fake has always returned.
func mixedCase(name string) string {
	labels := strings.Split(name, ".")
	for i, l := range labels {
		if l != "" {
			labels[i] = strings.ToUpper(l[:1]) + l[1:]
		}
	}
	return strings.Join(labels, ".")
}

func (f *fixture) newClient(provider dnsid.KeyProvider, store FoundryStore) *Client {
	f.t.Helper()
	return f.newClientWithFoundryConfig(provider, store, config.FoundryConfig{})
}

// newClientWithFoundryConfig is newClient with Foundry account expectations,
// which New validates.
func (f *fixture) newClientWithFoundryConfig(provider dnsid.KeyProvider, store FoundryStore, foundryCfg config.FoundryConfig) *Client {
	f.t.Helper()
	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register("c2sp-tlog", func(string) dnsidlog.LogReader { return f.log }); err != nil {
		f.t.Fatal(err)
	}
	client, err := New(config.Loaded{Foundry: foundryCfg, Registry: config.Registry{RegistryURL: "https://registry.example"}, Dnsid: dnsid.Config{Verification: dnsid.VerificationConfig{TrustedEntities: []dnsid.TrustedEntity{}}}}, Dependencies{Credential: "not-for-public-hosts", KeyProvider: provider, RegistryClient: f.registry, Store: store, LogRegistry: logs, DNSResolver: fakeDNS{f}, HTTPSFetcher: fakeHTTPS{f}})
	if err != nil {
		f.t.Fatal(err)
	}
	return client
}

func (f *fixture) publish(provider dnsid.KeyProvider, gi, lr string, state dnsid.AgentState) {
	f.t.Helper()
	manager, err := dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{Domain: testDomain, GovernanceID: gi, LogRef: lr, StatusURL: "https://agent.example/status", KeyURL: "https://agent.example/ku", EntityKeyURL: "https://" + gi + "/ek"}}, provider, dnsid.WithEntityKeyProvider(f.entity))
	if err != nil {
		f.t.Fatal(err)
	}
	record, err := manager.CreateTXTRecord()
	if err != nil {
		f.t.Fatal(err)
	}
	f.record = record.Serialize()
	for url, provider := range map[string]dnsid.KeyProvider{"https://" + gi + "/ek": f.entity, "https://agent.example/ku": provider} {
		set := jwk.NewSet()
		if err := set.AddKey(provider.JWK()); err != nil {
			f.t.Fatal(err)
		}
		data, err := json.Marshal(set)
		if err != nil {
			f.t.Fatal(err)
		}
		f.responses[url] = data
	}
	f.setStatus(state)
}
func (f *fixture) setStatus(state dnsid.AgentState) {
	f.t.Helper()
	status := dnsid.AgentStatus{State: state, LastTransitionAt: time.Now().Add(-time.Minute).UTC().Truncate(time.Second)}
	if state == dnsid.AgentStateRevoked {
		status.RevocationReason = "keyCompromise"
	}
	data, err := json.Marshal(status)
	if err != nil {
		f.t.Fatal(err)
	}
	f.responses["https://agent.example/status"] = data
}

func (f *fixture) document(name string) *RecoveryDocument {
	f.t.Helper()
	key := OperationKey{f.client.loaded.Registry.RegistryURL, testOrg, name}
	doc, err := readDocument(filepath.Join(f.store.directory, key.digest()+".json"))
	if err != nil {
		f.t.Fatal(err)
	}
	return doc
}

type fakeDNS struct{ f *fixture }

func (d fakeDNS) FetchTXT(ctx context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	d.f.mu.Lock()
	defer d.f.mu.Unlock()
	d.f.publicCalls++
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	d.f.dnsCalls++
	if d.f.dnsMissing {
		return nil, dnsid.DNSSECStateUnsigned, nil
	}
	if name != "_dnsid."+testDomain {
		return nil, "", fmt.Errorf("unexpected DNS name %q", name)
	}
	return []dnsid.TXTRecordRData{{Value: d.f.record, TTL: time.Hour}}, dnsid.DNSSECStateUnsigned, nil
}

type fakeHTTPS struct{ f *fixture }

func (h fakeHTTPS) FetchJSON(ctx context.Context, url string, opts dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.publicCalls++
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	h.f.publicURLs = append(h.f.publicURLs, url)
	body, ok := h.f.responses[url]
	if !ok {
		return nil, nil, fmt.Errorf("unexpected public URL %q", url)
	}
	return append(json.RawMessage(nil), body...), nil, nil
}

type fakeLog struct {
	dnsidlog.NoopLogReader
	f            *fixture
	events       []dnsidlog.LogEvent
	historyErr   error
	bindingErr   error
	historyCalls int
	currentThumb string
}

func (l *fakeLog) Canonical(event dnsidlog.LogEvent) ([]byte, error) {
	client, err := c2sptlog.New(testLR)
	if err != nil {
		return nil, err
	}
	return client.Canonical(event)
}

func (l *fakeLog) RebuildHistory(context.Context, string) ([]dnsidlog.LogEvent, error) {
	l.historyCalls++
	return append([]dnsidlog.LogEvent(nil), l.events...), l.historyErr
}
func (l *fakeLog) VerifyBilateralBinding(_ context.Context, input dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	if l.bindingErr != nil {
		return dnsidlog.BilateralBinding{}, l.bindingErr
	}
	if len(l.events) == 0 {
		return dnsidlog.BilateralBinding{}, fmt.Errorf("no accepted issuance")
	}
	event := l.events[0]
	a, _ := keyThumb(input.EntityKey)
	if event.Domain != input.Domain || event.GovernanceID != input.GovernanceID || a != event.InitialEntityThumbprint {
		return dnsidlog.BilateralBinding{}, fmt.Errorf("fake verified binding mismatch")
	}
	return dnsidlog.BilateralBinding{InitialEntityThumbprint: a, InitialOperationalThumbprint: event.InitialOperationalThumbprint, Timestamp: event.Timestamp}, nil
}
func (l *fakeLog) VerifyOperationalContinuity(_ context.Context, _ string, initial, current string) error {
	if len(l.events) == 0 {
		return errors.New("no issuance")
	}
	expected := l.currentThumb
	if expected == "" {
		expected = l.events[0].InitialOperationalThumbprint
	}
	if initial != l.events[0].InitialOperationalThumbprint || current != expected {
		return dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "no authorized operational continuity", nil)
	}
	return nil
}
func (l *fakeLog) VerifyGovernanceRelationship(context.Context, string, string) error { return nil }
func (l *fakeLog) KeyTimestamp(context.Context, string, string) (time.Time, error) {
	return time.Now().Add(-time.Minute), nil
}
func (l *fakeLog) VerifyNonRevocation(context.Context, string, time.Time) (dnsidlog.LoggedStateEvidence, error) {
	return dnsidlog.LoggedStateEvidence{LogReference: testLR, LoggedState: dnsidlog.AgentStateActive, FreshnessTime: time.Now()}, nil
}

func (*fakeRegistry) GetPreparedEventSubmission(context.Context, string, string, string, uint64, *dnsid.SubmissionResult) (*dnsid.SubmissionResult, error) {
	return nil, nil
}

func (*fakeRegistry) RegistryTarget() dnsid.RegistryConfig {
	return dnsid.RegistryConfig{RegistryURL: "https://registry.example", API: dnsid.RegistryAPIV1}
}

type fakeRegistry struct {
	f                 *fixture
	logClient         *c2sptlog.Client
	onboarding        *dnsid.OrganizationOnboardingResponse
	onboardingErr     error
	status            string
	statuses          []string
	responseDomain    string
	oidcIssuerURL     string
	name              string
	requestID         string
	initial           json.RawMessage
	createCalls       int
	prepareCalls      int
	prepareErr        error
	proofCalls        int
	reissueCalls      int
	reissueErr        error
	submissions       [][]byte
	keys              []string
	createErr         error
	createResponseErr error
	submitErr         error
	challenge         bool
	expired           bool
	lostProof         bool
	competing         bool
	acceptedEntry     []byte
	beforeSubmit      func()
}

func (r *fakeRegistry) GetOrganizationOnboarding(context.Context) (*dnsid.OrganizationOnboardingResponse, error) {
	return r.onboarding, r.onboardingErr
}
func (r *fakeRegistry) CreateLiveAgent(_ context.Context, input *dnsid.LiveAgentRegistrationInput, key string) (*dnsid.LiveProvisioningResponse, error) {
	r.createCalls++
	saved := r.f.document(input.Name)
	if saved == nil || saved.Phase != "creation-pending" {
		r.f.t.Fatal("create before durable intent")
	}
	if r.initial != nil && !sameJSON(r.initial, input.PublicKey) {
		return nil, &dnsid.RegistryAPIError{StatusCode: 409, Code: "KEY_MISMATCH"}
	}
	r.name = input.Name
	r.requestID = key
	r.initial, _ = json.Marshal(input.PublicKey)
	if r.createErr != nil {
		err := r.createErr
		r.createErr = nil
		return nil, err
	}
	response := &dnsid.LiveProvisioningResponse{RequestID: key, AgentID: "agent-id", Status: r.status, Domain: r.responseDomain}
	if r.challenge {
		r.challengeResponse(response, "first")
	}
	return response, r.createResponseErr
}
func (r *fakeRegistry) challengeResponse(response *dnsid.LiveProvisioningResponse, nonce string) {
	expires := time.Now().Add(time.Hour)
	if r.expired {
		expires = time.Now().Add(-time.Hour)
	}
	key, _ := parsePublicKey(r.initial)
	thumb, _ := keyThumb(key)
	transcript := dnsid.LiveChallengeTranscript{Protocol: "dnsid-live-provisioning-pop/v1", OrgID: testOrg, AgentID: "agent-id", FQDN: testDomain, KeyID: thumb, Nonce: nonce, ExpiresAt: expires.UTC().Truncate(time.Second)}
	data, _ := json.Marshal(transcript)
	response.Challenge = nonce
	response.ChallengeMessage = base64.RawURLEncoding.EncodeToString(data)
	response.Status = "challenge_pending"
}
func (r *fakeRegistry) GetAgentStatus(context.Context, string) (*dnsid.AgentDetail, error) {
	if len(r.statuses) > 0 {
		r.status = r.statuses[0]
		r.statuses = r.statuses[1:]
	}
	return &dnsid.AgentDetail{ID: "agent-id", Domain: testDomain, Name: r.name, Status: r.status, Managed: "dnsid", DNSPublished: true, OIDCIssuerURL: r.oidcIssuerURL, PublicationConfig: dnsid.PublicationConfig{PublishProfile: dnsid.DefaultPublishProfile, GovernanceID: r.f.gi, LogRef: testLR, StatusURL: "https://agent.example/status", KeyURL: "https://agent.example/ku", EntityKeyURL: "https://" + r.f.gi + "/ek"}}, nil
}
func (r *fakeRegistry) SubmitLiveProof(_ context.Context, _ string, request *dnsid.LiveProofRequest) (*dnsid.LiveProofResponse, error) {
	r.proofCalls++
	saved := r.f.document(r.name)
	if saved.Proof == nil || saved.Proof.Signature != request.Signature || saved.Proof.Outcome != "submitting" {
		r.f.t.Fatal("proof not persisted before submit")
	}
	if r.lostProof {
		r.lostProof = false
		return nil, &dnsid.RegistryAPIError{Cause: errors.New("lost proof response")}
	}
	return &dnsid.LiveProofResponse{RequestID: r.requestID, AgentID: "agent-id", Status: "accepted"}, nil
}
func (r *fakeRegistry) ReissueLiveProof(_ context.Context, domain string, request *dnsid.LiveProofReissueRequest) (*dnsid.LiveProofReissueResponse, error) {
	r.reissueCalls++
	if domain != testDomain || request.RequestID != r.requestID || !sameJSON(request.PublicKey, r.initial) {
		r.f.t.Fatal("reissue changed operation or initial key")
	}
	if r.reissueErr != nil {
		return nil, r.reissueErr
	}
	r.expired = false
	response := &dnsid.LiveProvisioningResponse{}
	r.challengeResponse(response, "replacement")
	return &dnsid.LiveProofReissueResponse{RequestID: r.requestID, AgentID: "agent-id", Status: response.Status, Domain: testDomain, Challenge: response.Challenge, ChallengeMessage: response.ChallengeMessage}, nil
}
func (r *fakeRegistry) PrepareKeyRotation(context.Context, string, *dnsid.KeyRotationPreparationRequest, string) (*dnsid.PreparedRegistryEvent, error) {
	return nil, errors.New("unexpected rotation")
}
func (r *fakeRegistry) PrepareIssuance(ctx context.Context, domain, key string) (*dnsid.PreparedRegistryEvent, error) {
	r.prepareCalls++
	r.keys = append(r.keys, key)
	if r.prepareErr != nil {
		return nil, r.prepareErr
	}
	if len(r.f.log.events) > 0 {
		return nil, &dnsid.RegistryAPIError{StatusCode: http.StatusConflict, Code: "TLOG_PREPARATION_MISMATCH"}
	}
	prepared, err := r.logClient.PrepareEvent(dnsidlog.LogEvent{Type: dnsidlog.LogEventIssuance, Domain: domain, GovernanceID: r.f.gi, Timestamp: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), InitialEntityPublicKey: r.f.entity.JWK(), InitialOperationalPublicKey: r.f.operational.JWK()})
	if err != nil {
		return nil, err
	}
	prepared, err = r.logClient.SignPreparedEvent(ctx, prepared, c2sptlog.SignerEntity, r.f.entity)
	if err != nil {
		return nil, err
	}
	data, err := prepared.Bytes()
	return &dnsid.PreparedRegistryEvent{EntryBytes: data}, err
}
func (r *fakeRegistry) SubmitPreparedEvent(ctx context.Context, domain string, data []byte, key string) (*dnsid.SubmissionResult, error) {
	r.submissions = append(r.submissions, append([]byte(nil), data...))
	r.keys = append(r.keys, key)
	saved := r.f.document(r.name)
	if saved.Issuance == nil || saved.Issuance.Operation == nil || !bytes.Equal(saved.Issuance.Operation.EntryBytes, data) {
		r.f.t.Fatal("exact issuance bytes not durable before submission")
	}
	if r.beforeSubmit != nil {
		r.beforeSubmit()
	}
	if r.submitErr != nil {
		err := r.submitErr
		r.submitErr = nil
		return nil, err
	}
	_, prepared, err := c2sptlog.ParsePreparedIssuance(data)
	if err != nil {
		return nil, err
	}
	if _, err := r.logClient.PreparedEntryBytes(ctx, prepared); err != nil {
		return nil, err
	}
	event, err := prepared.Event()
	if err != nil {
		return nil, err
	}
	if r.competing {
		other, err := r.PrepareIssuance(ctx, domain, key)
		if err != nil {
			return nil, err
		}
		object, err := decodeObject(other.EntryBytes)
		if err != nil {
			return nil, err
		}
		signatures := object["sigs"].(map[string]any)
		entitySignature := signatures["ae"].(map[string]any)
		signature, err := base64.RawURLEncoding.DecodeString(entitySignature["sig"].(string))
		if err != nil {
			return nil, err
		}
		s := new(big.Int).SetBytes(signature[32:])
		s.Sub(cryptoutil.P256Order, s).FillBytes(signature[32:])
		entitySignature["sig"] = base64.RawURLEncoding.EncodeToString(signature)
		other.EntryBytes, err = canonical(object)
		if err != nil {
			return nil, err
		}
		_, prepared, err := c2sptlog.ParsePreparedIssuance(other.EntryBytes)
		if err != nil {
			return nil, err
		}
		prepared, err = r.logClient.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, r.f.operational)
		if err != nil {
			return nil, err
		}
		r.acceptedEntry, err = r.logClient.PreparedEntryBytes(ctx, prepared)
		if err != nil {
			return nil, err
		}
		event, err = prepared.Event()
		if err != nil {
			return nil, err
		}
		r.f.log.events = []dnsidlog.LogEvent{event}
		return nil, &dnsid.RegistryAPIError{StatusCode: 422, Code: "IDEMPOTENCY_MISMATCH"}
	}
	r.f.log.events = []dnsidlog.LogEvent{event}
	sum := sha256.Sum256(data)
	index := uint64(0)
	ref, _ := c2sptlog.ParseReference(testLR)
	return &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hex.EncodeToString(sum[:]), Index: &index, LogRef: string(ref.FinalEventRef(index))}, nil
}

func requireKind(t *testing.T, err error, kind ErrorKind) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Kind != kind {
		t.Fatalf("error=%v, want %s", err, kind)
	}
	return e
}
func requirePaused(t *testing.T, err error) {
	t.Helper()
	var paused *SigningPaused
	if !errors.As(err, &paused) {
		t.Fatalf("error=%v, want SigningPaused", err)
	}
}

func TestNameAndHashVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/foundry/registration-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		OrganizationID string `json:"organizationId"`
		InitialKeyID   string `json:"initialKeyId"`
		Registration   []struct {
			Name            string
			RegistrationKey string
		}
		Issuance []struct {
			RegistrationKey string
			IssuanceKey     string
		}
		RejectedNames []struct {
			Name        string
			NameUTF8Hex string `json:"nameUtf8Hex"`
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Registration)+len(vectors.Issuance) != 17 || len(vectors.RejectedNames) != 3 {
		t.Fatal("incomplete registration, issuance, or rejected-name vectors")
	}
	for _, test := range vectors.Registration {
		t.Run(test.Name, func(t *testing.T) {
			key, err := RegistrationKey(vectors.OrganizationID, test.Name, vectors.InitialKeyID)
			if err != nil || key != test.RegistrationKey {
				t.Fatalf("registration=%s, want=%s, err=%v", key, test.RegistrationKey, err)
			}
		})
	}
	for _, test := range vectors.Issuance {
		if got := IssuanceKey(test.RegistrationKey); got != test.IssuanceKey {
			t.Fatalf("issuance=%s, want=%s", got, test.IssuanceKey)
		}
	}
	for _, test := range vectors.RejectedNames {
		name := test.Name
		if test.NameUTF8Hex != "" {
			raw, err := hex.DecodeString(test.NameUTF8Hex)
			if err != nil {
				t.Fatal(err)
			}
			name = string(raw)
		}
		if ValidateName(name) == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	for _, name := range []string{"\\u2028", "\u2028", "\x00<&\n"} {
		var b bytes.Buffer
		quote(&b, name)
		var decoded string
		if err := json.Unmarshal(b.Bytes(), &decoded); err != nil || decoded != name {
			t.Fatalf("quote roundtrip %q: %s, %v", name, b.String(), err)
		}
	}
}

func TestCreateActiveAndCompletedResume(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id, err := f.client.Create(ctx, " agent ")
	if err != nil {
		t.Fatal(err)
	}
	if id.Domain() != testDomain || id.State() != "" {
		t.Fatalf("unexpected handle %s %s", id.Domain(), id.State())
	}
	_, err = id.Sign([]byte("data"))
	requirePaused(t, err)
	_, err = id.IdentityManager()
	requirePaused(t, err)
	if _, err := id.Active(ctx); err != nil {
		t.Fatal(err)
	}
	manager, err := id.IdentityManager()
	if err != nil {
		t.Fatal(err)
	}
	if id.State() != dnsid.AgentStateActive {
		t.Fatal(id.State())
	}
	signature, err := id.Sign([]byte("data"))
	if err != nil || len(signature) != 64 {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := jose.NewFromIdentityManagerKeyProvider(manager, jose.Config{}).CreateJWT(jose.JWTOptions{Audience: "recipient.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := id.Active(ctx); err != nil {
		t.Fatal(err)
	}
	second, _ := id.IdentityManager()
	if second != manager {
		t.Fatal("manager instance changed")
	}
	publicCalls := f.publicCalls
	reopened, err := f.client.Create(ctx, " agent ")
	if err != nil {
		t.Fatal(err)
	}
	if f.publicCalls != publicCalls {
		t.Fatal("completed resume made public network calls")
	}
	if _, err := reopened.Sign([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if f.registry.createCalls != 1 || f.registry.prepareCalls != 1 || len(f.registry.submissions) != 1 {
		t.Fatalf("duplicate work: %+v", f.registry)
	}
	if f.document(" agent ").Phase != "complete" {
		t.Fatal("completion was not durable")
	}
	f.setStatus(dnsid.AgentStateRetired)
	_, err = id.Active(ctx)
	requireKind(t, err, Terminal)
	_, err = manager.KeyProvider().Sign([]byte("data"))
	requirePaused(t, err)
}

// TestCreate_LongGovernanceIDUsesDNSLengthLimit pins that Foundry treats gi
// as an ordinary DNS name (253 octets), not an agent FQDN (246 octets), on
// every path: onboarding, the configured expected gi, active publication and
// the observed record. A 250-octet gi must create and activate cleanly rather
// than surface as an Integrity failure, and a 254-octet gi must be refused.
func TestCreate_LongGovernanceIDUsesDNSLengthLimit(t *testing.T) {
	labels := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	gi := labels + strings.Repeat("d", 50) + ".example"
	if len(gi) != 250 {
		t.Fatalf("gi is %d octets, want 250", len(gi))
	}
	ctx := context.Background()

	t.Run("250 octets activates", func(t *testing.T) {
		f := newFixtureWithGI(t, gi)
		// The expected gi goes through New, which validates it.
		f.client = f.newClientWithFoundryConfig(f.operational, f.store, config.FoundryConfig{GovernanceID: strings.ToUpper(gi)})
		id, err := f.client.Create(ctx, "long")
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if _, err := id.Active(ctx); err != nil {
			t.Fatalf("Active: %v", err)
		}
		if _, err := id.Active(ctx); err != nil {
			t.Fatalf("second Active: %v", err)
		}
		if doc := f.document("long"); doc.GovernanceID != gi || doc.Phase != "complete" {
			t.Fatalf("document gi=%q phase=%q, want %q complete", doc.GovernanceID, doc.Phase, gi)
		}
	})

	t.Run("254 octets refused", func(t *testing.T) {
		f := newFixture(t)
		// governance_domain and gi.domain must agree, so that only the length
		// limit (not the gi binding check) can reject the onboarding response.
		gi254 := labels + strings.Repeat("d", 54) + ".example"
		f.registry.onboarding.GovernanceDomain = gi254
		f.registry.onboarding.GI.Domain = gi254
		_, err := f.client.Create(ctx, "long")
		requireKind(t, err, Integrity)
		if f.registry.createCalls != 0 {
			t.Fatal("refused gi reached agent creation")
		}
	})
}

func TestCreateValidationAndErrors(t *testing.T) {
	for _, test := range []struct {
		name        string
		configure   func(*fixture)
		kind        ErrorKind
		unsupported bool
	}{
		{"wrong org", func(f *fixture) { f.client.loaded.Foundry.OrganizationID = "other" }, Integrity, false},
		{"wrong gi", func(f *fixture) { f.client.loaded.Foundry.GovernanceID = "wrong.example" }, Integrity, false},
		{"pending", func(f *fixture) { f.registry.onboarding.EK.Status = "pending" }, WorkflowOutcome, false},
		{"no endpoint", func(f *fixture) { f.registry.onboardingErr = &dnsid.RegistryAPIError{StatusCode: 404} }, UnsupportedContract, true},
		{"missing governance", func(f *fixture) { f.registry.onboarding.GI = nil }, WorkflowOutcome, false},
		{"unsupported algorithm", func(f *fixture) { f.client.deps.KeyProvider = dnsid.GenerateES256KeyProvider() }, UnsupportedAlgorithm, false},
		{"revoked credential", func(f *fixture) {
			f.registry.onboardingErr = &dnsid.RegistryAPIError{StatusCode: 403, Code: "KEY_REVOKED"}
		}, KeyRevoked, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			test.configure(f)
			_, err := f.client.Create(context.Background(), "name")
			requireKind(t, err, test.kind)
			if test.unsupported {
				var unsupported *UnsupportedRegistry
				if !errors.As(err, &unsupported) {
					t.Fatal(err)
				}
			}
			if f.registry.createCalls != 0 {
				t.Fatal("create dispatched before validation")
			}
		})
	}
	for _, code := range []string{"KEY_MISMATCH", "IDEMPOTENCY_CONFLICT", "IDEMPOTENCY_MISMATCH", "NAME_IN_USE"} {
		t.Run(code, func(t *testing.T) {
			f := newFixture(t)
			f.registry.createErr = &dnsid.RegistryAPIError{StatusCode: 409, Code: code}
			_, err := f.client.Create(context.Background(), "name")
			var e *Error
			if !errors.As(err, &e) || e.Code != code || e.StatusCode != http.StatusConflict {
				t.Fatal(err)
			}
		})
	}
}

type emptyProvider struct{ dnsid.KeyProvider }

func (p *emptyProvider) ListKeyIds() []string { return nil }
func (p *emptyProvider) JWK(...string) jwk.Key {
	panic("empty provider must be detected through ListKeyIds")
}

func TestCreateEmptyProvider(t *testing.T) {
	f := newFixture(t)
	f.client.deps.KeyProvider = &emptyProvider{}
	_, err := f.client.Create(context.Background(), "empty")
	requireKind(t, err, KeyMissing)
	if !strings.Contains(err.Error(), "create the signing key first") || f.registry.createCalls != 0 {
		t.Fatalf("missing key remedy or unexpected mutation: %v", err)
	}
}

func TestReplayWithoutDomainAndLostCreate(t *testing.T) {
	f := newFixture(t)
	f.registry.responseDomain = ""
	_, err := f.client.Create(context.Background(), "same")
	e := requireKind(t, err, Unresolved)
	if e.IdentityID != "agent-id" || !e.Resumable {
		t.Fatal(err)
	}
	saved := f.document("same")
	if saved.IdentityID != "agent-id" || saved.Domain != "" {
		t.Fatal("lost creation facts")
	}
	key := saved.RequestID
	f.registry.responseDomain = testDomain
	id, err := f.client.Create(context.Background(), "same")
	if err != nil {
		t.Fatal(err)
	}
	if id.Domain() != testDomain || f.registry.requestID != key {
		t.Fatal("replay changed request")
	}
	// A lost HTTP response reuses exactly the frozen request and idempotency key.
	f = newFixture(t)
	f.registry.createErr = &dnsid.RegistryAPIError{Cause: errors.New("lost")}
	_, err = f.client.Create(context.Background(), "lost")
	requireKind(t, err, Unresolved)
	key = f.document("lost").RequestID
	if _, err := f.client.Create(context.Background(), "lost"); err != nil {
		t.Fatal(err)
	}
	if f.registry.requestID != key {
		t.Fatal("changed replay key")
	}
}

func TestProofExpiryAndLostResponse(t *testing.T) {
	f := newFixture(t)
	f.registry.challenge = true
	f.registry.expired = true
	f.registry.lostProof = true
	id, err := f.client.Create(context.Background(), "proof")
	if err != nil {
		t.Fatal(err)
	}
	_, err = id.Active(context.Background())
	requireKind(t, err, Unresolved)
	saved := f.document("proof")
	if saved.Proof.Signature == "" || saved.Proof.Challenge != "replacement" {
		t.Fatal("lost proof progress")
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.registry.reissueCalls != 1 || f.registry.proofCalls != 1 {
		t.Fatal("repeated accepted proof or reissue")
	}
}

func TestRegistryStates(t *testing.T) {
	for _, state := range []string{"ERROR", "REJECTED", "CANCELLED", "REVOKED", "RETIRED", "UNKNOWN"} {
		t.Run(state, func(t *testing.T) {
			f := newFixture(t)
			id, err := f.client.Create(context.Background(), "state")
			if err != nil {
				t.Fatal(err)
			}
			f.registry.status = state
			timeout := 2 * time.Second
			if state == "UNKNOWN" {
				timeout = 300 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_, err = id.Active(ctx)
			kind := WorkflowOutcome
			if state == "REVOKED" || state == "RETIRED" {
				kind = Terminal
			}
			if state == "UNKNOWN" {
				kind = Deadline
			}
			requireKind(t, err, kind)
			if id.State() != "" || id.RegistryStatus() != state {
				t.Fatal("registry status was mapped to public state")
			}
			if f.registry.createCalls != 1 {
				t.Fatal("state triggered replacement")
			}
		})
	}
}

func TestIssuanceSameBytesAndCompetingWinner(t *testing.T) {
	f := newFixture(t)
	f.registry.submitErr = &dnsid.RegistryAPIError{StatusCode: 503, Code: "TLOG_SUBMISSION_INDETERMINATE"}
	id, err := f.client.Create(context.Background(), "retry")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.registry.submissions) != 2 || !bytes.Equal(f.registry.submissions[0], f.registry.submissions[1]) || f.registry.prepareCalls != 1 {
		t.Fatal("unknown outcome regenerated bytes")
	}
	f = newFixture(t)
	f.registry.competing = true
	id, err = f.client.Create(context.Background(), "winner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(f.registry.acceptedEntry, f.registry.submissions[0]) {
		t.Fatal("fixture did not produce competing signature bytes")
	}
	saved := f.document("winner")
	if !saved.Issuance.Recovered || saved.Issuance.Operation.Submission.State != dnsid.SubmissionStateRejected {
		t.Fatal("winner receipt acknowledged losing bytes")
	}
}

func TestReplicasAndKeyMismatch(t *testing.T) {
	f := newFixture(t)
	id, err := f.client.Create(context.Background(), "replica")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileFoundryStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	client := f.newClient(f.operational, store)
	f.store = store
	other, err := client.Create(context.Background(), "replica")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.registry.prepareCalls != 2 || len(f.registry.submissions) != 1 {
		t.Fatal("replica did not recover after the preparation rejection")
	}
	client = f.newClient(dnsid.GenerateEd25519KeyProvider(), f.store)
	_, err = client.Create(context.Background(), "replica")
	requireKind(t, err, KeyMismatch)
	if !strings.Contains(err.Error(), "use this identity's current provider key; run one identity per cloud provider") || strings.Contains(err.Error(), "https://") {
		t.Fatalf("key mismatch lacks self-contained guidance: %v", err)
	}
}

func TestReadinessIsPublicAndBounded(t *testing.T) {
	for _, mode := range []struct {
		name      string
		kind      ErrorKind
		message   string
		publicURL string
	}{
		{name: "missing DNS", kind: Deadline},
		{name: "not ACTIVE", kind: Deadline, publicURL: "https://agent.example/status"},
		{name: "wrong key", kind: KeyMismatch, message: "signed current ku does not serve the provider key", publicURL: "https://agent.example/ku"},
		{name: "wrong log", kind: Integrity, message: "public identity bindings differ from saved publication", publicURL: "https://agent.example/status"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			f := newFixture(t)
			id, err := f.client.Create(context.Background(), "public")
			if err != nil {
				t.Fatal(err)
			}
			switch mode.name {
			case "missing DNS":
				f.dnsMissing = true
			case "not ACTIVE":
				f.setStatus(dnsid.AgentStateProvisioning)
			case "wrong key":
				successor := dnsid.GenerateEd25519KeyProvider()
				f.publish(successor, "governance.example", testLR, dnsid.AgentStateActive)
				// Isolate the provider/ku mismatch from core lifecycle-continuity checks.
				f.log.currentThumb, err = keyThumb(successor.JWK())
				if err != nil {
					t.Fatal(err)
				}
			case "wrong log":
				f.publish(f.operational, "governance.example", "c2sp-tlog:testnet:https://wrong.example#issuance_AAAAAAAAAAAAAAAAAAAAAA", dnsid.AgentStateActive)
			}
			timeout := 10 * time.Second
			if mode.kind == Deadline {
				timeout = time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_, err = id.Active(ctx)
			requireKind(t, err, mode.kind)
			if f.dnsCalls == 0 || (mode.publicURL != "" && !slices.Contains(f.publicURLs, mode.publicURL)) {
				t.Fatalf("public readiness was not checked: DNS=%d URLs=%v error=%v", f.dnsCalls, f.publicURLs, err)
			}
			if mode.kind == Deadline && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected readiness deadline: %v", err)
			}
			if mode.message != "" && !strings.Contains(err.Error(), mode.message) {
				t.Fatalf("wrong readiness failure: %v", err)
			}
			_, err = id.Sign([]byte("data"))
			requirePaused(t, err)
		})
	}
}

func TestIdentityManager_SigningPausedDuringIssuanceSubmission(t *testing.T) {
	f := newFixture(t)
	id, err := f.client.Create(context.Background(), "profile")
	if err != nil {
		t.Fatal(err)
	}
	f.registry.beforeSubmit = func() {
		manager, err := id.IdentityManager()
		if err != nil {
			t.Fatal(err)
		}
		_, err = jose.NewFromIdentityManagerKeyProvider(manager, jose.Config{}).CreateJWT(jose.JWTOptions{Audience: "recipient.example"})
		requirePaused(t, err)
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
}
