//go:build dnsid_foundry

package awskms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/foundry"
	awskms "github.com/dnsid-ai/dnsid-go/key/aws"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const (
	foundryTestLR     = "c2sp-tlog:testnet:https://log.example#issuance_AAAAAAAAAAAAAAAAAAAAAA"
	foundryTestOrg    = "11111111-1111-4111-8111-111111111111"
	foundryTestGI     = "governance.example"
	foundryTestDomain = "aws-kms-agent.example"
)

// foundryHarness provides local in-memory registry, DNS, HTTPS, and log doubles
// while running real Foundry validation, C2SP issuance countersigning, and
// AWS KMS signing.
type foundryHarness struct {
	mu          sync.Mutex
	t           *testing.T
	operational dnsid.KeyProvider
	entity      dnsid.KeyProvider
	logClient   *c2sptlog.Client
	store       *foundry.FileFoundryStore
	events      []dnsidlog.LogEvent
	record      string
	responses   map[string]json.RawMessage
	createCalls int
	createdJWK  json.RawMessage
	agentName   string
}

func newFoundryHarness(t *testing.T, operational dnsid.KeyProvider) *foundryHarness {
	t.Helper()
	logClient, err := c2sptlog.New(foundryTestLR)
	if err != nil {
		t.Fatal(err)
	}
	store, err := foundry.NewFileFoundryStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	h := &foundryHarness{
		t:           t,
		operational: operational,
		entity:      dnsid.GenerateES256KeyProvider(),
		logClient:   logClient,
		store:       store,
		responses:   map[string]json.RawMessage{},
	}
	h.publish()
	return h
}

func (h *foundryHarness) publish() {
	h.t.Helper()
	mgr, err := dnsid.NewIdentityManager(dnsid.Config{
		Identity: &dnsid.IdentityConfig{
			Domain:       foundryTestDomain,
			GovernanceID: foundryTestGI,
			LogRef:       foundryTestLR,
			StatusURL:    "https://" + foundryTestDomain + "/status",
			KeyURL:       "https://" + foundryTestDomain + "/ku",
			EntityKeyURL: "https://" + foundryTestGI + "/ek",
		},
	}, h.operational, dnsid.WithEntityKeyProvider(h.entity))
	if err != nil {
		h.t.Fatal(err)
	}
	rec, err := mgr.CreateTXTRecord()
	if err != nil {
		h.t.Fatal(err)
	}
	h.record = rec.Serialize()
	for url, kp := range map[string]dnsid.KeyProvider{
		"https://" + foundryTestGI + "/ek":     h.entity,
		"https://" + foundryTestDomain + "/ku": h.operational,
	} {
		set := jwk.NewSet()
		if err := set.AddKey(kp.JWK()); err != nil {
			h.t.Fatal(err)
		}
		data, err := json.Marshal(set)
		if err != nil {
			h.t.Fatal(err)
		}
		h.responses[url] = data
	}
	status := dnsid.AgentStatus{
		State:            dnsid.AgentStateActive,
		LastTransitionAt: time.Now().Add(-time.Minute).UTC().Truncate(time.Second),
	}
	data, err := json.Marshal(status)
	if err != nil {
		h.t.Fatal(err)
	}
	h.responses["https://"+foundryTestDomain+"/status"] = data
}

func (h *foundryHarness) newClient(loaded config.Loaded, provider dnsid.KeyProvider) *foundry.Client {
	h.t.Helper()
	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register("c2sp-tlog", func(string) dnsidlog.LogReader {
		return &foundryFakeLog{NoopLogReader: dnsidlog.NoopLogReader{Method: "fake"}, h: h}
	}); err != nil {
		h.t.Fatal(err)
	}
	loaded.Registry = config.Registry{RegistryURL: "https://registry.example"}
	loaded.Dnsid = dnsid.Config{Verification: dnsid.VerificationConfig{TrustedEntities: []dnsid.TrustedEntity{}}}
	client, err := foundry.New(loaded, foundry.Dependencies{
		Credential:     "test-credential",
		KeyProvider:    provider,
		RegistryClient: &foundryFakeRegistry{h: h},
		Store:          h.store,
		LogRegistry:    logs,
		DNSResolver:    foundryFakeDNS{h: h},
		HTTPSFetcher:   foundryFakeHTTPS{h: h},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return client
}

type foundryFakeDNS struct{ h *foundryHarness }

func (d foundryFakeDNS) FetchTXT(ctx context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if name != "_dnsid."+foundryTestDomain {
		return nil, "", fmt.Errorf("unexpected DNS name %q", name)
	}
	d.h.mu.Lock()
	rec := d.h.record
	d.h.mu.Unlock()
	return []dnsid.TXTRecordRData{{Value: rec, TTL: time.Hour}}, dnsid.DNSSECStateUnsigned, nil
}

type foundryFakeHTTPS struct{ h *foundryHarness }

func (f foundryFakeHTTPS) FetchJSON(ctx context.Context, url string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	f.h.mu.Lock()
	body, ok := f.h.responses[url]
	f.h.mu.Unlock()
	if !ok {
		return nil, nil, fmt.Errorf("unexpected public URL %q", url)
	}
	return append(json.RawMessage(nil), body...), nil, nil
}

type foundryFakeLog struct {
	dnsidlog.NoopLogReader
	h *foundryHarness
}

func (l *foundryFakeLog) Canonical(event dnsidlog.LogEvent) ([]byte, error) {
	return l.h.logClient.Canonical(event)
}

func (l *foundryFakeLog) RebuildHistory(context.Context, string) ([]dnsidlog.LogEvent, error) {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	return append([]dnsidlog.LogEvent(nil), l.h.events...), nil
}

func (l *foundryFakeLog) VerifyBilateralBinding(_ context.Context, input dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	if len(l.h.events) == 0 {
		return dnsidlog.BilateralBinding{}, fmt.Errorf("no accepted issuance")
	}
	ev := l.h.events[0]
	thumbBytes, err := input.EntityKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return dnsidlog.BilateralBinding{}, err
	}
	et := base64.RawURLEncoding.EncodeToString(thumbBytes)
	if ev.Domain != input.Domain || ev.GovernanceID != input.GovernanceID || et != ev.InitialEntityThumbprint {
		return dnsidlog.BilateralBinding{}, fmt.Errorf("bilateral binding mismatch")
	}
	return dnsidlog.BilateralBinding{
		InitialEntityThumbprint:      et,
		InitialOperationalThumbprint: ev.InitialOperationalThumbprint,
		Timestamp:                    ev.Timestamp,
	}, nil
}

func (l *foundryFakeLog) VerifyOperationalContinuity(_ context.Context, _ string, initial, current string) error {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	if len(l.h.events) == 0 {
		return errors.New("no issuance")
	}
	if initial != l.h.events[0].InitialOperationalThumbprint || current != l.h.events[0].InitialOperationalThumbprint {
		return dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "continuity mismatch", nil)
	}
	return nil
}

func (l *foundryFakeLog) VerifyGovernanceRelationship(context.Context, string, string) error {
	return nil
}

func (l *foundryFakeLog) KeyTimestamp(context.Context, string, string) (time.Time, error) {
	return time.Now().Add(-time.Minute), nil
}

func (l *foundryFakeLog) VerifyNonRevocation(context.Context, string, time.Time) (dnsidlog.LoggedStateEvidence, error) {
	return dnsidlog.LoggedStateEvidence{
		LogReference:  foundryTestLR,
		LoggedState:   dnsidlog.AgentStateActive,
		FreshnessTime: time.Now(),
	}, nil
}

type foundryFakeRegistry struct{ h *foundryHarness }

func (*foundryFakeRegistry) RegistryTarget() dnsid.RegistryConfig {
	return dnsid.RegistryConfig{RegistryURL: "https://registry.example", API: dnsid.RegistryAPIV1}
}

func (r *foundryFakeRegistry) GetOrganizationOnboarding(context.Context) (*dnsid.OrganizationOnboardingResponse, error) {
	var onboarding dnsid.OrganizationOnboardingResponse
	err := json.Unmarshal([]byte(
		`{"org_id":"`+foundryTestOrg+`","governance_domain":"`+foundryTestGI+`","gi":{"domain":"`+foundryTestGI+`","state":"verified","gate_authorized":true},"ek":{"status":"verified"}}`,
	), &onboarding)
	return &onboarding, err
}

func (r *foundryFakeRegistry) CreateLiveAgent(_ context.Context, input *dnsid.LiveAgentRegistrationInput, key string) (*dnsid.LiveProvisioningResponse, error) {
	rawJWK, err := json.Marshal(input.PublicKey)
	if err != nil {
		return nil, err
	}
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	r.h.createCalls++
	r.h.agentName = input.Name
	r.h.createdJWK = rawJWK
	return &dnsid.LiveProvisioningResponse{
		RequestID: key,
		AgentID:   "agent-id-aws",
		Status:    "VERIFIED",
		Domain:    foundryTestDomain,
	}, nil
}

func (r *foundryFakeRegistry) GetAgentStatus(context.Context, string) (*dnsid.AgentDetail, error) {
	r.h.mu.Lock()
	name := r.h.agentName
	r.h.mu.Unlock()
	return &dnsid.AgentDetail{
		ID:           "agent-id-aws",
		Domain:       foundryTestDomain,
		Name:         name,
		Status:       "VERIFIED",
		Managed:      "dnsid",
		DNSPublished: true,
		PublicationConfig: dnsid.PublicationConfig{
			PublishProfile: dnsid.DefaultPublishProfile,
			GovernanceID:   foundryTestGI,
			LogRef:         foundryTestLR,
			StatusURL:      "https://" + foundryTestDomain + "/status",
			KeyURL:         "https://" + foundryTestDomain + "/ku",
			EntityKeyURL:   "https://" + foundryTestGI + "/ek",
		},
	}, nil
}

func (*foundryFakeRegistry) PrepareKeyRotation(context.Context, string, *dnsid.KeyRotationPreparationRequest, string) (*dnsid.PreparedRegistryEvent, error) {
	return nil, errors.New("unexpected rotation")
}

func (r *foundryFakeRegistry) PrepareIssuance(ctx context.Context, domain, _ string) (*dnsid.PreparedRegistryEvent, error) {
	prepared, err := r.h.logClient.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      domain,
		GovernanceID:                foundryTestGI,
		Timestamp:                   time.Now().Add(-time.Minute).UTC().Truncate(time.Second),
		InitialEntityPublicKey:      r.h.entity.JWK(),
		InitialOperationalPublicKey: r.h.operational.JWK(),
	})
	if err != nil {
		return nil, err
	}
	prepared, err = r.h.logClient.SignPreparedEvent(ctx, prepared, c2sptlog.SignerEntity, r.h.entity)
	if err != nil {
		return nil, err
	}
	data, err := prepared.Bytes()
	return &dnsid.PreparedRegistryEvent{EntryBytes: data}, err
}

func (r *foundryFakeRegistry) SubmitPreparedEvent(ctx context.Context, _ string, data []byte, _ string, _ dnsid.SubmissionSearch) (*dnsid.SubmissionResult, error) {
	_, prepared, err := c2sptlog.ParsePreparedIssuance(data)
	if err != nil {
		return nil, err
	}
	if _, err := r.h.logClient.PreparedEntryBytes(ctx, prepared); err != nil {
		return nil, err
	}
	event, err := prepared.Event()
	if err != nil {
		return nil, err
	}
	r.h.mu.Lock()
	r.h.events = []dnsidlog.LogEvent{event}
	r.h.mu.Unlock()
	sum := sha256.Sum256(data)
	index := uint64(0)
	ref, err := c2sptlog.ParseReference(foundryTestLR)
	if err != nil {
		return nil, err
	}
	return &dnsid.SubmissionResult{
		State:     dnsid.SubmissionStateAccepted,
		LogRef:    string(ref.FinalEventRef(index)),
		Index:     &index,
		EntryHash: fmt.Sprintf("%x", sum[:]),
	}, nil
}

// arnKidProvider reproduces the pre-fix bug where JWK kid was the KMS ARN
// instead of the RFC 7638 thumbprint, proving Foundry rejects non-thumbprint kids.
type arnKidProvider struct {
	dnsid.KeyProvider
	arn string
}

func (p arnKidProvider) JWK(kid ...string) jwk.Key {
	k := p.KeyProvider.JWK(kid...)
	if k == nil {
		return nil
	}
	_ = k.Set(jwk.KeyIDKey, p.arn)
	return k
}

func (p arnKidProvider) ListKeyIds() []string { return []string{p.arn} }

// Mode: fake-only (local KMS/registry/DNS/HTTPS/log fakes; real Foundry Create,
// Live signing key validation, C2SP ISSUANCE countersigning, and AWS KMS provider).
func TestFoundryCreate_AWSKMSProvider(t *testing.T) {
	f := newFirstService(t)
	f.created = true
	_, pub := firstFixture(t)
	wantKid := firstThumb(pub)

	provider, err := awskms.Load(context.Background(), f, awskms.Config{
		State:     awskms.State{ActiveKeyID: firstARN},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	if state := provider.State(); state.ActiveKeyID != firstARN {
		t.Fatalf("State().ActiveKeyID = %q, want %q", state.ActiveKeyID, firstARN)
	}
	firstJWK(t, provider.JWK(), wantKid, pub)

	// Negative control: if JWK kid were the KMS ARN instead of the RFC 7638
	// thumbprint, Foundry Create must reject it before calling CreateLiveAgent.
	negHarness := newFoundryHarness(t, provider)
	negClient := negHarness.newClient(config.Loaded{}, arnKidProvider{KeyProvider: provider, arn: firstARN})
	_, negErr := negClient.Create(context.Background(), "arn-kid-agent")
	var fErr *foundry.Error
	if !errors.As(negErr, &fErr) || fErr.Kind != foundry.Integrity {
		t.Fatalf("ARN-kid Foundry Create err = %v, want *foundry.Error with Kind=%s", negErr, foundry.Integrity)
	}
	if negHarness.createCalls != 0 {
		t.Fatalf("ARN-kid Create reached CreateLiveAgent (%d calls), want 0", negHarness.createCalls)
	}

	// Positive path: AWS KMS provider with RFC 7638 thumbprint kid succeeds through
	// Foundry Create, Active (C2SP bilateral ISSUANCE countersigning), Sign, and IdentityManager.
	harness := newFoundryHarness(t, provider)
	client := harness.newClient(config.Loaded{}, provider)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	id, err := client.Create(ctx, "aws-kms-agent")
	if err != nil {
		t.Fatalf("Foundry Create with AWS KMS provider failed: %v", err)
	}
	if id.Domain() != foundryTestDomain {
		t.Fatalf("Domain = %q, want %q", id.Domain(), foundryTestDomain)
	}
	var sentJWK map[string]any
	if err := json.Unmarshal(harness.createdJWK, &sentJWK); err != nil {
		t.Fatal(err)
	}
	if sentJWK["kid"] != wantKid || sentJWK["kid"] == firstARN {
		t.Fatalf("CreateLiveAgent public JWK kid = %v, want RFC 7638 thumbprint %q", sentJWK["kid"], wantKid)
	}

	id, err = id.Active(ctx)
	if err != nil {
		t.Fatalf("Foundry Active with AWS KMS provider failed: %v", err)
	}
	if id.State() != dnsid.AgentStateActive {
		t.Fatalf("State = %q, want ACTIVE", id.State())
	}

	payload := []byte("foundry active signature via aws kms")
	rawSig, err := id.Sign(payload)
	if err != nil {
		t.Fatalf("Foundry Sign with AWS KMS provider failed: %v", err)
	}
	if !ed25519.Verify(pub, payload, rawSig) {
		t.Fatal("Foundry Sign signature did not verify against Ed25519 public key")
	}
	if ed25519.Verify(pub, append(append([]byte(nil), payload...), '!'), rawSig) {
		t.Fatal("Foundry Sign signature accepted tampered payload")
	}

	mgr, err := id.IdentityManager()
	if err != nil {
		t.Fatalf("IdentityManager failed: %v", err)
	}
	cur, err := mgr.GetKeySet().CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Kid() != wantKid {
		t.Fatalf("IdentityManager operational kid = %q, want %q", cur.Kid(), wantKid)
	}
	if f.signs < 2 {
		t.Fatalf("expected AWS KMS Sign calls for ISSUANCE countersignature and id.Sign, got %d", f.signs)
	}

	// State-reload + Foundry reopen round-trip: persist awskms.State (holding the
	// canonical KMS ARN), reload a fresh provider from it, reopen the completed
	// Foundry identity from the persisted FileFoundryStore, and verify signatures
	// carry the RFC 7638 thumbprint kid.
	savedState := provider.State()
	if savedState.ActiveKeyID != firstARN || len(savedState.PendingKeyIDs) != 0 || len(savedState.RetainedKeyIDs) != 0 {
		t.Fatalf("persisted awskms.State = %+v, want only ActiveKeyID=%q", savedState, firstARN)
	}
	reloaded, err := awskms.Load(ctx, f, awskms.Config{
		State:     savedState,
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatalf("awskms.Load from persisted State failed: %v", err)
	}
	if state := reloaded.State(); state.ActiveKeyID != firstARN {
		t.Fatalf("reloaded State().ActiveKeyID = %q, want %q", state.ActiveKeyID, firstARN)
	}
	firstJWK(t, reloaded.JWK(), wantKid, pub)

	createCallsBefore := harness.createCalls
	signsBefore := f.signs
	reopenClient := harness.newClient(config.Loaded{}, reloaded)
	reopenedID, err := reopenClient.Create(ctx, "aws-kms-agent")
	if err != nil {
		t.Fatalf("Foundry reopen after awskms.Load state reload failed: %v", err)
	}
	if harness.createCalls != createCallsBefore {
		t.Fatalf("Foundry reopen called CreateLiveAgent again (%d -> %d)", createCallsBefore, harness.createCalls)
	}
	if reopenedID.Domain() != foundryTestDomain || reopenedID.State() != dnsid.AgentStateActive {
		t.Fatalf("reopened identity = (%q, %q), want (%q, ACTIVE)", reopenedID.Domain(), reopenedID.State(), foundryTestDomain)
	}

	reopenPayload := []byte("foundry reopened signature via reloaded aws kms state")
	reopenedRawSig, err := reopenedID.Sign(reopenPayload)
	if err != nil {
		t.Fatalf("reopened Foundry Sign failed: %v", err)
	}
	if !ed25519.Verify(pub, reopenPayload, reopenedRawSig) {
		t.Fatal("reopened Foundry Sign signature did not verify against Ed25519 public key")
	}
	if ed25519.Verify(pub, append(append([]byte(nil), reopenPayload...), '!'), reopenedRawSig) {
		t.Fatal("reopened Foundry Sign signature accepted tampered payload")
	}

	reopenedMgr, err := reopenedID.IdentityManager()
	if err != nil {
		t.Fatalf("reopened IdentityManager failed: %v", err)
	}
	reopenedKeySig, err := reopenedMgr.KeyProvider().Sign(reopenPayload)
	firstSignature(t, reopenedKeySig, err, wantKid, reopenPayload, pub)
	if reopenedKeySig.Kid == firstARN {
		t.Fatalf("reopened KeySignature.Kid leaked KMS ARN %q", firstARN)
	}
	if f.signs != signsBefore+2 {
		t.Fatalf("reopened AWS KMS Sign calls = %d, want %d", f.signs-signsBefore, 2)
	}
}

// Mode: fake-only (loopback AWS KMS HTTP endpoint + local Foundry fakes).
// Exercises Foundry Create opening an aws-kms KeySource via the registered factory.
func TestFoundryCreate_AWSKMSConfigSource(t *testing.T) {
	private, public := firstFixture(t)
	wantKid := firstThumb(public)
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	var reads, signs atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			reads.Add(1)
			var in struct {
				KeyID string `json:"KeyId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.KeyID != firstARN {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId":             firstARN,
				"PublicKey":         der,
				"KeySpec":           "ECC_NIST_EDWARDS25519",
				"KeyUsage":          "SIGN_VERIFY",
				"SigningAlgorithms": []string{"ED25519_SHA_512"},
			})
		case "TrentService.Sign":
			signs.Add(1)
			var in struct {
				KeyID            string `json:"KeyId"`
				Message          []byte
				MessageType      string
				SigningAlgorithm string
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.KeyID != firstARN || in.MessageType != "RAW" || in.SigningAlgorithm != "ED25519_SHA_512" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId":            firstARN,
				"SigningAlgorithm": "ED25519_SHA_512",
				"Signature":        ed25519.Sign(private, in.Message),
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL_KMS":                server.URL,
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
		"AWS_ACCESS_KEY_ID":                   "test",
		"AWS_SECRET_ACCESS_KEY":               "test",
		"AWS_SESSION_TOKEN":                   "",
		"AWS_PROFILE":                         "",
		"AWS_EC2_METADATA_DISABLED":           "true",
		"AWS_CONFIG_FILE":                     filepath.Join(t.TempDir(), "missing"),
		"AWS_SHARED_CREDENTIALS_FILE":         filepath.Join(t.TempDir(), "missing"),
	} {
		t.Setenv(name, value)
	}

	// Build publication fixture using the same Ed25519 key before Foundry runs.
	f := newFirstService(t)
	f.created = true
	pubFixture, err := awskms.Load(context.Background(), f, awskms.Config{
		State:     awskms.State{ActiveKeyID: firstARN},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	harness := newFoundryHarness(t, pubFixture)
	loaded := config.Loaded{
		KeySource: config.KeySource{
			Provider: "aws-kms",
			KeyRef:   firstARN,
			Settings: map[string]string{"region": "us-east-1", "algorithm": "EdDSA"},
		},
	}
	client := harness.newClient(loaded, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := client.Create(ctx, "aws-config-agent")
	if err != nil {
		t.Fatalf("Foundry Create with aws-kms KeySource failed: %v", err)
	}
	id, err = id.Active(ctx)
	if err != nil {
		t.Fatalf("Foundry Active with aws-kms KeySource failed: %v", err)
	}
	payload := []byte("config-selected aws kms foundry payload")
	rawSig, err := id.Sign(payload)
	if err != nil {
		t.Fatalf("Foundry Sign failed: %v", err)
	}
	if !ed25519.Verify(public, payload, rawSig) || bytes.Equal(rawSig, make([]byte, len(rawSig))) {
		t.Fatal("Foundry Sign signature failed independent verification")
	}
	var sentJWK map[string]any
	if err := json.Unmarshal(harness.createdJWK, &sentJWK); err != nil {
		t.Fatal(err)
	}
	if sentJWK["kid"] != wantKid {
		t.Fatalf("CreateLiveAgent JWK kid = %v, want %q", sentJWK["kid"], wantKid)
	}
	if reads.Load() != 1 || signs.Load() < 2 {
		t.Fatalf("KMS calls: GetPublicKey=%d Sign=%d, want 1 and >=2", reads.Load(), signs.Load())
	}
}
