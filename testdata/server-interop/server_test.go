package interop_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/jose"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/dnsid-ai/server/components/auth/anonymous"
	"github.com/dnsid-ai/server/components/auth/token"
	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type resolver struct{ dns *dnsmemory.Provider }

func (d resolver) FetchTXT(_ context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	var records []dnsid.TXTRecordRData
	for _, r := range d.dns.Lookup(name) {
		if r.Type == "TXT" {
			records = append(records, dnsid.TXTRecordRData{Value: r.Value, TTL: r.TTL})
		}
	}
	return records, dnsid.DNSSECStateUnknown, nil
}

type fetcher struct{ client *http.Client }

func (f fetcher) FetchJSON(ctx context.Context, rawURL string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	response, err := f.client.Do(r)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d for %s: %s", response.StatusCode, rawURL, body)
	}
	return body, nil, nil
}

type issuanceStore struct{ path string }

func (s issuanceStore) CreateManagedIssuance(ctx context.Context, initial *c2sptlog.ManagedIssuanceState) (*c2sptlog.ManagedIssuanceState, error) {
	old, err := s.LoadManagedIssuance(ctx, initial.Domain)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if old != nil {
		return old, nil
	}
	return nil, s.PersistManagedIssuance(ctx, initial)
}
func (s issuanceStore) LoadManagedIssuance(_ context.Context, _ string) (*c2sptlog.ManagedIssuanceState, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var state c2sptlog.ManagedIssuanceState
	err = json.Unmarshal(data, &state)
	return &state, err
}
func (s issuanceStore) PersistManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) error {
	return save(s.path, state)
}
func save(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

func TestAlternateRegistrySDKLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var handler atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := handler.Load(); h != nil {
			h.(http.Handler).ServeHTTP(w, r)
		} else {
			http.Error(w, "starting", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	log, err := tessera.Open(ctx, tessera.Options{Dir: filepath.Join(t.TempDir(), "log"), Prefix: srv.URL + "/tlog", Scope: "testnet"})
	must(t, err)
	t.Cleanup(func() {
		closeCtx, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		must(t, log.Close(closeCtx))
	})
	store, err := sqlite.Open(sqlite.Memory)
	must(t, err)
	t.Cleanup(func() { must(t, store.Close()) })
	signer, err := signermemory.New()
	must(t, err)
	dns := dnsmemory.New("agents.example.test")
	r, err := registry.New(store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: srv.URL, Signer: signer, DNSProvider: dns, TransparencyLog: log})
	must(t, err)
	mount := func(auth server.Authenticator) {
		handler.Store(server.New(server.Deps{Registry: r, TransparencyLog: log, Authenticator: auth}))
	}
	mount(anonymous.Anonymous{})
	var posts atomic.Int64
	var loseResponse atomic.Bool
	var lostCancel context.CancelFunc
	baseTransport := srv.Client().Transport
	client := &http.Client{Timeout: 5 * time.Second, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.Path, "/v2/") && req.Header.Get("Idempotency-Key") != "" {
			t.Error("v2 request sent an idempotency header")
		}
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/events") {
			posts.Add(1)
		}
		response, err := baseTransport.RoundTrip(req)
		if err == nil && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/events") && loseResponse.Swap(false) {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			lostCancel()
			return nil, errors.New("simulated lost response after journaling")
		}
		return response, err
	})}
	api, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryAPI(dnsid.RegistryAPIV2), dnsid.WithRegistryHTTPClient(client))
	must(t, err)
	old, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(client))
	must(t, err)
	_, err = old.ListAgents(ctx, nil)
	var apiError *dnsid.RegistryAPIError
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusNotFound {
		t.Fatalf("old prefix: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "key.json")
	key, err := dnsid.LoadOrCreateLocalKeyProvider(keyPath, dnsid.JoseAlgEdDSA)
	must(t, err)
	registration, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: "agent.agents.example.test", Name: "interop", PublicKeyJWK: key.JWK()}, "")
	must(t, err)
	if registration.PublicationAuthority != dnsid.PublicationAuthorityRegistry || registration.ID == registration.Domain || registration.RegistryAPI != dnsid.RegistryAPIV2 || registration.OIDCIssuerURL != "" {
		t.Fatalf("registration: %+v", registration)
	}
	// A lost creation answer is recovered by replaying the same request, not a key.
	replayed, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: registration.Domain, Name: "interop", PublicKeyJWK: key.JWK()}, "")
	must(t, err)
	if replayed.ID != registration.ID || replayed.PublicationConfig != registration.PublicationConfig {
		t.Fatalf("replay changed bindings: %+v", replayed)
	}
	_, err = api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: registration.Domain, Name: "changed", PublicKeyJWK: key.JWK()}, "")
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusConflict || apiError.Code != "agent_exists" {
		t.Fatalf("changed creation replay: %v", err)
	}
	listed, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: "list.agents.example.test", PublicKeyJWK: key.JWK()}, "")
	must(t, err)
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 2; page++ {
		result, err := api.ListAgents(ctx, &dnsid.ListAgentsOptions{Limit: 1, Cursor: cursor})
		must(t, err)
		if len(result.Agents) != 1 {
			t.Fatalf("page %d: %+v", page, result)
		}
		item := result.Agents[0]
		want := registration
		if item.ID == listed.ID {
			want = listed
		}
		if seen[item.ID] || item.ID != want.ID || item.Domain != want.Domain || item.Status != "PROVISIONING" || item.CreatedAt.IsZero() || item.Environment != "" || !item.UpdatedAt.IsZero() {
			t.Fatalf("list item: %+v", item)
		}
		seen[item.ID] = true
		cursor = result.NextCursor
		if (page == 0) != (cursor != "") {
			t.Fatalf("page %d cursor=%q", page, cursor)
		}
	}
	_, err = api.CancelAgent(ctx, listed.Domain, listed.ID)
	must(t, err)
	policy, err := c2sptlog.ParsePolicy(log.PolicyDocument())
	must(t, err)
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: baseTransport})
	must(t, err)
	binding, err := c2sptlog.New(registration.PublicationConfig.LogRef, c2sptlog.WithPolicy(policy), c2sptlog.WithSource(source), c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
	must(t, err)
	var entity jwk.Key
	raw, err := signer.PublicJWK().MarshalJSON()
	must(t, err)
	entity, err = jwk.ParseKey(raw)
	must(t, err)

	issuance := issuanceStore{filepath.Join(t.TempDir(), "issuance.json")}
	blocked := false
	activation := c2sptlog.ManagedIssuanceActivationControllerFunc(func(_ context.Context, b bool) error { blocked = b; return nil })
	// The registry's background runner has not started, so the entry stays queued.
	pending, err := c2sptlog.BeginManagedIssuance(ctx, c2sptlog.ManagedIssuanceOptions{Domain: registration.Domain, GovernanceID: registration.PublicationConfig.GovernanceID, Client: binding, EntityPublicKey: entity, KeyProvider: key, RegistryClient: api, IdempotencyKey: "issuance", Store: issuance, ActivationControl: activation})
	if err != nil || pending == nil || pending.Submission.State != dnsid.SubmissionStateSubmitting || !blocked || posts.Load() != 1 {
		t.Fatalf("pending=%+v posts=%d err=%v", pending, posts.Load(), err)
	}
	pendingJSON, err := json.Marshal(pending)
	must(t, err)
	// Reopen the durable local key and operation; recovery must only read.
	key, err = dnsid.NewLocalKeyProvider(keyPath)
	must(t, err)
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); r.Run(runCtx, 10*time.Millisecond) }()
	t.Cleanup(func() { stop(); <-done })

	initialKeyJSON, err := os.ReadFile(keyPath)
	must(t, err)
	// Resume until the queued entry is logged; each resume only reads.
	var accepted *c2sptlog.ManagedIssuanceState
	for accepted == nil || accepted.Submission.State == dnsid.SubmissionStateSubmitting {
		time.Sleep(10 * time.Millisecond)
		accepted, err = c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: registration.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: key, RegistryClient: api, Store: issuance, ActivationControl: activation})
		must(t, err)
	}
	if accepted.Submission.State != dnsid.SubmissionStateAccepted || *accepted.Submission.Index != 0 || posts.Load() != 1 || !blocked {
		t.Fatalf("accepted=%+v posts=%d blocked=%v", accepted, posts.Load(), blocked)
	}
	// Route the server's agent/entity hostnames to its test TLS listener.
	target, err := url.Parse(srv.URL)
	must(t, err)
	public := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		copy := req.Clone(req.Context())
		u := *req.URL
		copy.URL = &u
		copy.Host = req.URL.Host
		copy.URL.Host = target.Host
		return baseTransport.RoundTrip(copy)
	})}
	logs := dnsidlog.NewLogRegistry()
	must(t, logs.Register(c2sptlog.Method, func(string) dnsidlog.LogReader { return binding }))
	p := registration.PublicationConfig
	manager, err := dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{Domain: registration.Domain, GovernanceID: p.GovernanceID, PublishProfile: p.PublishProfile, KeyURL: p.KeyURL, EntityKeyURL: p.EntityKeyURL, LogRef: p.LogRef, StatusURL: p.StatusURL}}, key, dnsid.WithDNSResolver(resolver{dns}), dnsid.WithHTTPSFetcher(fetcher{public}), dnsid.WithLogRegistry(logs))
	must(t, err)
	_, err = manager.AwaitRegistryManagedPublication(ctx, api, &dnsid.WaitForStatusOptions{PollInterval: 5 * time.Millisecond, Timeout: 30 * time.Second})
	must(t, err)
	_, err = c2sptlog.CompleteManagedIssuance(ctx, registration.Domain, issuance, activation)
	must(t, err)
	if blocked {
		t.Fatal("activation remained blocked")
	}
	checkSigning := func() {
		t.Helper()
		profile := jose.NewFromIdentityManager(manager, key, jose.Config{})
		compact, err := profile.CreateJWS([]byte("interop"))
		must(t, err)
		payload, _, err := profile.VerifyJWS(ctx, compact)
		must(t, err)
		if string(payload) != "interop" {
			t.Fatal("signed payload changed")
		}
	}
	checkSigning()
	rotationPath := filepath.Join(t.TempDir(), "rotation.json")
	paused := false
	stop()
	<-done
	loseResponse.Store(true)
	rotationStore := c2sptlog.ManagedKeyRotationStoreFunc(func(_ context.Context, value *c2sptlog.ManagedKeyRotationState) error {
		return save(rotationPath, value)
	})
	signing := c2sptlog.ApplicationSigningControllerFunc(func(_ context.Context, b bool) error { paused = b; return nil })
	rotationCtx, rotationCancel := context.WithCancel(ctx)
	lostCancel = rotationCancel
	defer rotationCancel()
	rotation, err := c2sptlog.RotateManagedOperationalKey(rotationCtx, c2sptlog.ManagedKeyRotationOptions{Domain: registration.Domain, Client: binding, KeyProvider: key, RegistryClient: api, IdempotencyKey: "rotation", Store: c2sptlog.ManagedKeyRotationStoreFunc(func(_ context.Context, value *c2sptlog.ManagedKeyRotationState) error {
		return save(rotationPath, value)
	}), ApplicationSigning: c2sptlog.ApplicationSigningControllerFunc(func(_ context.Context, b bool) error { paused = b; return nil }), Publication: manager})
	if !errors.As(err, &apiError) || apiError.Cause == nil || rotation == nil || rotation.Submission.State != dnsid.SubmissionStateIndeterminate || !paused {
		t.Fatalf("lost-response rotation=%+v paused=%v err=%v", rotation, paused, err)
	}
	runCtx2, stop2 := context.WithCancel(ctx)
	done2 := make(chan struct{})
	go func() { defer close(done2); r.Run(runCtx2, 10*time.Millisecond) }()
	t.Cleanup(func() { stop2(); <-done2 })
	for {
		status, err := api.GetAgentStatus(ctx, registration.Domain)
		must(t, err)
		if status.ChainHead != nil && status.ChainHead.Type == string(dnsidlog.LogEventKeyRotation) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	rotationJSON, err := os.ReadFile(rotationPath)
	must(t, err)
	must(t, json.Unmarshal(rotationJSON, &rotation))
	key, err = dnsid.NewLocalKeyProvider(keyPath)
	must(t, err)
	rotation, err = c2sptlog.ResumeManagedOperationalKeyRotation(ctx, c2sptlog.ResumeManagedKeyRotationOptions{Client: binding, Rotation: rotation, KeyProvider: key, RegistryClient: api, Store: rotationStore, ApplicationSigning: signing, Publication: manager})
	must(t, err)
	if !rotation.Activated || paused || posts.Load() != 2 || key.JWK(rotation.PreviousKid) != nil {
		t.Fatalf("rotation=%+v paused=%v posts=%d", rotation, paused, posts.Load())
	}
	checkSigning()
	history, err := binding.RebuildHistory(ctx, registration.Domain)
	must(t, err)
	if len(history) != 2 {
		t.Fatalf("duplicate lifecycle entries: %d", len(history))
	}
	// An old submitting recovery record must still confirm after rotation.
	must(t, os.WriteFile(issuance.path, pendingJSON, 0600))
	initialKeyPath := filepath.Join(t.TempDir(), "initial.json")
	must(t, os.WriteFile(initialKeyPath, initialKeyJSON, 0600))
	initialKey, err := dnsid.NewLocalKeyProvider(initialKeyPath)
	must(t, err)
	recovered, err := c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: registration.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: initialKey, RegistryClient: api, Store: issuance, ActivationControl: activation})
	must(t, err)
	historical := recovered.Submission
	must(t, err)
	if *historical.Index != 0 || posts.Load() != 2 {
		t.Fatalf("historical=%+v posts=%d", historical, posts.Load())
	}
	// Bytes behind a later head are not sent again.
	stale, err := api.SubmitPreparedEvent(ctx, registration.Domain, pending.EntryBytes, "issuance", nil)
	if err != nil || stale.State != dnsid.SubmissionStateIndeterminate || posts.Load() != 2 {
		t.Fatalf("stale bytes=%+v posts=%d err=%v", stale, posts.Load(), err)
	}
	_, err = api.RevokeAgent(ctx, registration.Domain, &dnsid.RevokeAgentRequest{AgentID: registration.ID, Reason: dnsid.RegistryRevocationReasonOwnerRequest})
	must(t, err)
	for {
		status, err := api.GetAgentStatus(ctx, registration.Domain)
		must(t, err)
		if status.ChainHead != nil && status.ChainHead.Type == string(dnsidlog.LogEventRevocation) && len(status.PendingEntries) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	history, err = binding.RebuildHistory(ctx, registration.Domain)
	must(t, err)
	if len(history) != 3 || history[2].Type != dnsidlog.LogEventRevocation {
		t.Fatalf("revocation history=%+v", history)
	}
	other := dnsid.GenerateEd25519KeyProvider()
	replacement, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: registration.Domain, PublicKeyJWK: other.JWK()}, "")
	must(t, err)
	if replacement.ID == registration.ID || replacement.PublicationConfig.LogRef == registration.PublicationConfig.LogRef {
		t.Fatal("replacement did not reuse the name with a fresh stream")
	}
	must(t, os.WriteFile(issuance.path, pendingJSON, 0600))
	recovered, err = c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: registration.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: initialKey, RegistryClient: api, Store: issuance, ActivationControl: activation})
	must(t, err)
	if recovered.Submission.State != dnsid.SubmissionStateAccepted || posts.Load() != 2 {
		t.Fatal("replacement recovery did not resolve the saved stream")
	}
	// Saved IDs cannot cancel or revoke a replacement.
	_, err = api.CancelAgent(ctx, registration.Domain, registration.ID)
	if err == nil {
		t.Fatal("cancelled replacement with old ID")
	}
	_, err = api.CancelAgent(ctx, replacement.Domain, replacement.ID)
	must(t, err)
	// The cancel deleted the replacement, so the name answers the earlier registration.
	status, err := api.GetRegistration(ctx, replacement.Domain)
	must(t, err)
	if status.ID != registration.ID || status.ProtocolStatus == nil || status.ProtocolStatus.RevocationReason == "" {
		t.Fatalf("after cancel=%+v", status)
	}
	// A second issued identity exercises retirement through the SDK.
	retireKey := dnsid.GenerateEd25519KeyProvider()
	retiring, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: "retire.agents.example.test", PublicKeyJWK: retireKey.JWK()}, "")
	must(t, err)
	rawPrepared, err := api.PrepareIssuance(ctx, retiring.Domain, "")
	must(t, err)
	retireBinding, prepared, err := c2sptlog.ParsePreparedIssuance(rawPrepared.EntryBytes)
	must(t, err)
	prepared, err = retireBinding.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, retireKey)
	must(t, err)
	retireBytes, err := retireBinding.PreparedEntryBytes(ctx, prepared)
	must(t, err)
	result, err := api.SubmitPreparedEvent(ctx, retiring.Domain, retireBytes, "", nil)
	must(t, err)
	if result.State != dnsid.SubmissionStateSubmitting {
		t.Fatalf("submit=%+v", result)
	}
	_, err = api.WaitForStatus(ctx, retiring.Domain, []string{"ACTIVE"}, &dnsid.WaitForStatusOptions{PollInterval: 5 * time.Millisecond, Timeout: 10 * time.Second})
	must(t, err)
	_, err = api.RetireAgent(ctx, retiring.Domain, &dnsid.RetireAgentRequest{AgentID: retiring.ID})
	must(t, err)
	_, err = api.WaitForStatus(ctx, retiring.Domain, []string{"RETIRED"}, &dnsid.WaitForStatusOptions{PollInterval: 5 * time.Millisecond, Timeout: 10 * time.Second})
	must(t, err)
	// Verify retirement evidence through the trusted public log reader.
	retireReader, err := c2sptlog.New(retiring.PublicationConfig.LogRef, c2sptlog.WithPolicy(policy), c2sptlog.WithSource(source), c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
	must(t, err)
	history, err = retireReader.RebuildHistory(ctx, retiring.Domain)
	must(t, err)
	if len(history) != 2 || history[1].Type != dnsidlog.LogEventRetirement {
		t.Fatalf("retirement history=%+v", history)
	}
	// Real token authentication uses the same SDK bearer transport.
	tokenDir := t.TempDir()
	auth, err := token.Open(tokenDir)
	must(t, err)
	mount(auth)
	_, err = api.GetAgentStatus(ctx, registration.Domain)
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous access to token deployment: %v", err)
	}
	credential, err := os.ReadFile(filepath.Join(tokenDir, token.UserFile))
	must(t, err)
	must(t, api.SetAuthToken(strings.TrimSpace(string(credential))))
	_, err = api.GetAgentStatus(ctx, registration.Domain)
	must(t, err)
}
