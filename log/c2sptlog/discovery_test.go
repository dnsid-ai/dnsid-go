package c2sptlog

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"golang.org/x/mod/sumdb/note"
)

type discoveryFixture struct {
	mu        sync.Mutex
	resources map[string][]byte
	requests  []string
	status    int
	prefix    string
	lr        string
	transport dnsid.TransportConfig
	publisher *dnsid.IdentityManager
	entity    dnsid.KeyProvider
	record    *dnsid.TXTRecord
	entry     []byte
	profile   TrustProfile
}

func newDiscoveryFixture(t *testing.T, bundles bool) *discoveryFixture {
	t.Helper()
	return newDiscoveryFixtureWithKeys(t, bundles, dnsid.GenerateEd25519KeyProvider(), dnsid.GenerateES256KeyProvider())
}

func newDiscoveryFixtureWithKeys(t *testing.T, bundles bool, entity, operational dnsid.KeyProvider) *discoveryFixture {
	t.Helper()
	f := &discoveryFixture{resources: make(map[string][]byte), status: http.StatusOK}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.URL.RequestURI())
		if r.Header.Get("Authorization") != "" {
			t.Error("registry credentials reached the log")
		}
		if r.URL.Path == "/log/dnsid-trust-profile" && f.status != http.StatusOK {
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(f.status)
			return
		}
		body, ok := f.resources[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	serverURL, _ := url.Parse(server.URL)
	f.prefix = "https://example.com:" + serverURL.Port() + "/log"
	f.lr = Method + ":public:" + f.prefix + "#instance-01"
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	f.transport = dnsid.TransportConfig{DNSServer: loopbackDNSServer(t), CABundlePath: caPath, PrivateAddressHosts: []string{"example.com"}}
	f.entity = entity
	var err error
	f.publisher, err = dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{
		Domain: "agent.example.com", GovernanceID: "example.com", LogRef: f.lr,
		EntityKeyURL: "https://example.com/ek", KeyURL: "https://agent.example.com/ku", StatusURL: "https://agent.example.com/status",
	}}, operational, dnsid.WithEntityKeyProvider(entity))
	if err != nil {
		t.Fatal(err)
	}
	f.record, err = f.publisher.CreateTXTRecord()
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(f.lr)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{Type: dnsidlog.LogEventIssuance, Domain: "agent.example.com", GovernanceID: "example.com", Timestamp: time.Now().UTC().Truncate(time.Second), InitialEntityPublicKey: entity.JWK(), InitialOperationalPublicKey: operational.JWK()})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = client.SignPreparedEvent(context.Background(), prepared, SignerEntity, entity)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = client.SignPreparedEvent(context.Background(), prepared, SignerOperationalCountersignature, operational)
	if err != nil {
		t.Fatal(err)
	}
	f.entry, err = client.PreparedEntryBytes(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	f.rekey(t, bundles, [][]byte{f.entry})
	return f
}

func (f *discoveryFixture) rekey(t *testing.T, bundles bool, entries [][]byte) {
	t.Helper()
	ref, _ := ParseReference(f.lr)
	origin, _ := ref.Origin()
	policy, resources := standardResourceFixture(t, entries, origin)
	profile := TrustProfile{Version: 1, Scope: ref.Scope, LogPrefix: f.prefix, PolicyDocument: string(policy), BundleVerifierKeys: []string{}}
	if bundles {
		secret, key, err := note.GenerateKey(rand.Reader, "dnsid-stream-bundle")
		if err != nil {
			t.Fatal(err)
		}
		profile.BundleVerifierKeys = []string{key}
		signer, err := note.NewSigner(secret)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(policy)
		object := map[string]any{
			"v": 1, "type": "dnsid-c2sp-stream-bundle", "fqdn": "agent.example.com", "lr": f.lr,
			"checkpoint":            base64.RawURLEncoding.EncodeToString(resources["/log/checkpoint"]),
			"complete_through_size": 1, "completeness_mode": "trusted-index", "expires": time.Now().Unix() + 300,
			"policy_hash": base64.RawURLEncoding.EncodeToString(hash[:]),
			"state":       map[string]any{"event_count": 1, "last_event_type": "ISSUANCE", "logged_state": "ACTIVE"},
			"events":      []any{map[string]any{"index": 0, "entry": base64.RawURLEncoding.EncodeToString(f.entry), "proof": ""}},
		}
		unsigned, err := canonicalJSON(object)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := signer.Sign(unsigned)
		if err != nil {
			t.Fatal(err)
		}
		object["sig"] = map[string]any{"alg": "EdDSA", "kid": fmt.Sprintf("%s+%08x", signer.Name(), signer.KeyHash()), "value": base64.RawURLEncoding.EncodeToString(signature)}
		resources["/log/streams/agent.example.com?format=bundle"], err = canonicalJSON(object)
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	resources["/log/dnsid-trust-profile"] = data
	f.mu.Lock()
	defer f.mu.Unlock()
	f.profile, f.resources = profile, resources
}

func (f *discoveryFixture) requestCount() (profiles, all int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, path := range f.requests {
		if path == "/log/dnsid-trust-profile" {
			profiles++
		}
	}
	return profiles, len(f.requests)
}

func (f *discoveryFixture) verifier(t *testing.T, registry *dnsidlog.LogRegistry, record *dnsid.TXTRecord, denied bool) *dnsid.IdentityManager {
	t.Helper()
	ek, _ := json.Marshal(f.publisher.GetEntityKeySet().Raw())
	ku, _ := json.Marshal(f.publisher.GetKeySet().Raw())
	status, _ := json.Marshal(dnsid.AgentStatus{State: dnsid.AgentStateActive, LastTransitionAt: time.Now().UTC()})
	cfg := dnsid.Config{}
	if denied {
		cfg.Verification.TrustedEntities = []dnsid.TrustedEntity{}
	}
	manager, err := dnsid.NewIdentityManager(cfg, nil,
		dnsid.WithDNSResolver(factoryDNSResolver{"_dnsid.agent.example.com": {{Value: record.Serialize(), TTL: time.Minute}}}),
		dnsid.WithHTTPSFetcher(factoryHTTPSFetcher{"https://example.com/ek": ek, "https://agent.example.com/ku": ku, "https://agent.example.com/status": status}),
		dnsid.WithLogRegistry(registry))
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func TestDiscovery_AuthenticatedRecordSnapshotRefreshAndAcceptance(t *testing.T) {
	for _, bundles := range []bool{false, true} {
		t.Run(fmt.Sprintf("bundles=%t", bundles), func(t *testing.T) {
			f := newDiscoveryFixture(t, bundles)
			store := NewMemoryTrustedC2spCheckpointStore()
			registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{Discovery: true, Transport: f.transport, MaxBundleLifetime: 10 * time.Minute, CheckpointMaxAge: 10 * time.Minute, TrustedCheckpointStore: store})
			if err != nil {
				t.Fatal(err)
			}
			if _, all := f.requestCount(); all != 0 {
				t.Fatal("constructor performed discovery I/O")
			}
			for _, signature := range []string{"", "AA"} {
				manager := f.verifier(t, registry, f.record.WithSignature(signature), false)
				if _, err := manager.VerifyDomain(context.Background(), "agent.example.com"); err == nil {
					t.Fatal("accepted unauthenticated record")
				}
				if _, all := f.requestCount(); all != 0 {
					t.Fatal("unauthenticated lr triggered discovery")
				}
			}
			manager := f.verifier(t, registry, f.record, false)
			if _, err := manager.VerifyDomain(context.Background(), "agent.example.com"); err != nil {
				t.Fatalf("VerifyDomain: %v", err)
			}
			if profiles, _ := f.requestCount(); profiles != 1 {
				t.Fatalf("profile snapshots = %d, want one per operation", profiles)
			}
			// Current HTTPS roots may change; checkpoint continuity must not reset.
			f.rekey(t, bundles, [][]byte{f.entry})
			verified, err := manager.RefreshDomain(context.Background(), "agent.example.com", dnsid.VerifyDomainOpts{})
			if err != nil {
				t.Fatalf("RefreshDomain with changed roots: %v", err)
			}
			if profiles, _ := f.requestCount(); profiles != 2 {
				t.Fatalf("refresh reused discovered roots: %d snapshots", profiles)
			}
			f.rekey(t, bundles, [][]byte{f.entry})
			if _, err := manager.VerifyLogEvidence(context.Background(), verified, time.Now()); err != nil {
				t.Fatalf("retained domain pinned old roots: %v", err)
			}
			if profiles, _ := f.requestCount(); profiles != 3 {
				t.Fatalf("operation-time check did not rediscover roots: %d snapshots", profiles)
			}
			denied := f.verifier(t, registry, f.record, true)
			if _, err := denied.VerifyDomain(context.Background(), "agent.example.com"); err == nil {
				t.Fatal("discovery bypassed trustedEntities")
			}
			ref, _ := ParseReference(f.lr)
			origin, _ := ref.Origin()
			previous, err := store.Load(origin)
			if err != nil || previous == nil || previous.TreeSize != 1 {
				t.Fatalf("checkpoint not retained: %v %v", previous, err)
			}
			f.rekey(t, false, nil)
			if _, err := manager.RefreshDomain(context.Background(), "agent.example.com", dnsid.VerifyDomainOpts{}); err == nil {
				t.Fatal("changed roots reset checkpoint continuity")
			}
			current, err := store.Load(origin)
			if err != nil || current == nil || !trustedCheckpointsEqual(*previous, *current) {
				t.Fatal("failed refresh changed trusted state")
			}
		})
	}
}

func TestDiscovery_RejectsInvalidOptionsAndReferencesWithoutIO(t *testing.T) {
	fetcher := &testBoundedFetcher{fetch: func(context.Context, string, int64) ([]byte, error) {
		t.Fatal("unexpected discovery I/O")
		return nil, nil
	}}
	for _, config := range []VerificationRegistryConfig{
		{}, {Discovery: true}, {Discovery: true, MaxBundleLifetime: -1},
		{Discovery: true, MaxBundleLifetime: time.Minute, PolicyDocument: []byte("policy")},
		{Discovery: true, MaxBundleLifetime: time.Minute, PolicyURL: "https://example.com/policy"},
		{Discovery: true, MaxBundleLifetime: time.Minute, TrustProfiles: []TrustProfile{}},
		{Discovery: true, MaxBundleLifetime: time.Minute, BundleVerifiers: []note.Verifier{}},
	} {
		config.ResourceFetcher = fetcher
		_, err := NewVerificationRegistry(context.Background(), config)
		var argumentErr *dnsid.ArgumentError
		if !errors.As(err, &argumentErr) {
			t.Fatalf("invalid config: %v", err)
		}
	}
	registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{Discovery: true, MaxBundleLifetime: time.Minute, ResourceFetcher: fetcher})
	if err != nil {
		t.Fatal(err)
	}
	for _, lr := range []string{"other:reference", Method + ":testnet:http://example.com#one", Method + ":private-team:http://example.com#one", Method + ":public:https://EXAMPLE.com#one", Method + ":public:https://example.com/#one"} {
		reader, err := registry.NewReader(lr)
		if err == nil {
			_, err = reader.RebuildHistory(context.Background(), "agent.example.com")
		}
		if err == nil {
			t.Fatalf("accepted %s", lr)
		}
	}
}

func TestDiscovery_RejectsInvalidProfilesWithoutEvidenceIO(t *testing.T) {
	valid := testTrustProfile(t, "public", "https://example.com:8443/log")
	for name, mutate := range map[string]func(map[string]any){
		"scope":               func(p map[string]any) { p["scope"] = "testnet" },
		"prefix":              func(p map[string]any) { p["log_prefix"] = "https://other.example/log" },
		"version":             func(p map[string]any) { p["version"] = 2 },
		"unknown credentials": func(p map[string]any) { p["credentials"] = "secret" },
		"unknown freshness":   func(p map[string]any) { p["max_age"] = 9999 },
		"invalid key":         func(p map[string]any) { p["bundle_verifier_keys"] = []string{"bad"} },
		"missing keys":        func(p map[string]any) { delete(p, "bundle_verifier_keys") },
		"null keys":           func(p map[string]any) { p["bundle_verifier_keys"] = nil },
		"public quorum none": func(p map[string]any) {
			p["tlog_policy"] = strings.Split(p["tlog_policy"].(string), "witness")[0] + "quorum none\n"
		},
	} {
		t.Run(name, func(t *testing.T) {
			data, _ := json.Marshal(valid)
			object, _ := decodeJSONObject(data)
			mutate(object)
			data, _ = json.Marshal(object)
			fetches := 0
			fetcher := &testBoundedFetcher{fetch: func(_ context.Context, endpoint string, maximum int64) ([]byte, error) {
				fetches++
				if endpoint != valid.LogPrefix+"/dnsid-trust-profile" || maximum != defaultMaxPolicyBytes {
					t.Fatalf("unexpected discovery request: %s (%d)", endpoint, maximum)
				}
				return data, nil
			}}
			registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{Discovery: true, MaxBundleLifetime: time.Minute, ResourceFetcher: fetcher})
			if err != nil {
				t.Fatal(err)
			}
			reader, _ := registry.NewReader(Method + ":public:" + valid.LogPrefix + "#one")
			_, err = reader.RebuildHistory(context.Background(), "agent.example.com")
			var verificationErr *dnsid.VerificationError
			if !errors.As(err, &verificationErr) || verificationErr.Transient() || fetches != 1 {
				t.Fatalf("invalid profile: %v, fetches=%d", err, fetches)
			}
		})
	}
}

func TestDiscovery_SafeHTTPSFailuresAndRequiredBundleKeys(t *testing.T) {
	f := newDiscoveryFixture(t, false)
	for _, status := range []int{http.StatusFound, http.StatusNotFound, http.StatusInternalServerError, http.StatusOK} {
		f.mu.Lock()
		f.status = status
		f.mu.Unlock()
		registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{Discovery: true, Transport: f.transport, MaxBundleLifetime: time.Minute, RequireStreamBundle: true})
		if err != nil {
			t.Fatal(err)
		}
		reader, _ := registry.NewReader(f.lr)
		_, err = reader.RebuildHistory(context.Background(), "agent.example.com")
		if err == nil {
			t.Fatalf("accepted profile HTTP %d without bundle keys", status)
		}
	}
	if _, all := f.requestCount(); all != 4 {
		t.Fatalf("profile failure followed a redirect or used fallback: %d requests", all)
	}
	for _, config := range []VerificationRegistryConfig{
		{Discovery: true, Transport: f.transport, MaxBundleLifetime: time.Minute, MaxPolicyBytes: 10},
		{Discovery: true, Transport: dnsid.TransportConfig{DNSServer: f.transport.DNSServer, CABundlePath: f.transport.CABundlePath}, MaxBundleLifetime: time.Minute},
	} {
		registry, err := NewVerificationRegistry(context.Background(), config)
		if err != nil {
			t.Fatal(err)
		}
		reader, _ := registry.NewReader(f.lr)
		if _, err := reader.RebuildHistory(context.Background(), "agent.example.com"); err == nil {
			t.Fatal("accepted oversized profile or unsafe destination")
		}
	}
}

func TestDiscovery_MigrationDiscoversExactPredecessorOnce(t *testing.T) {
	previous := newDiscoveryFixture(t, false)
	destination := newDiscoveryFixtureWithKeys(t, false, previous.entity, previous.publisher.KeyProvider())
	config := VerificationRegistryConfig{
		Discovery: true, Transport: previous.transport,
		MaxBundleLifetime: 10 * time.Minute, CheckpointMaxAge: 10 * time.Minute,
	}
	registry, err := NewVerificationRegistry(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	source, _ := registry.NewReader(previous.lr)
	prior, err := source.(*discoveryReader).RebuildHistoryThrough(context.Background(), "agent.example.com", dnsidlog.LogRef(previous.lr+"@0"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(destination.lr, WithMigrationVerifier(func(context.Context, dnsidlog.LogEvent) (MigrationVerificationResult, error) { return prior, nil }))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{Type: dnsidlog.LogEventMigration, Domain: "agent.example.com", Timestamp: time.Now().UTC().Truncate(time.Second), PreviousLog: previous.lr, NewLog: destination.lr, FinalEntryRef: previous.lr + "@0"})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = client.SignPreparedEvent(context.Background(), prepared, SignerEntity, previous.entity)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := client.PreparedEntryBytes(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	destination.rekey(t, false, [][]byte{entry})

	// The direct read above already admitted the predecessor in its own store.
	store := NewMemoryTrustedC2spCheckpointStore()
	config.TrustedCheckpointStore = store
	registry, err = NewVerificationRegistry(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	denied := destination.verifier(t, registry, destination.record, true)
	if _, err := denied.VerifyDomain(context.Background(), "agent.example.com"); !errors.Is(err, dnsid.ErrCounterpartyNotAccepted) {
		t.Fatalf("expected counterparty denial after migration verification, got %v", err)
	}
	if store.discoveredOrigins != 0 || len(store.checkpoints) != 0 {
		t.Fatal("denied migration retained discovery origins or checkpoints")
	}
	before, _ := previous.requestCount()
	beforeDestination, _ := destination.requestCount()
	reader, _ := registry.NewReader(destination.lr)
	history, err := reader.RebuildHistory(context.Background(), "agent.example.com")
	if err != nil || len(history) != 2 || history[1].Type != dnsidlog.LogEventMigration {
		t.Fatalf("discovered migration: %v (%d events)", err, len(history))
	}
	if profiles, _ := previous.requestCount(); profiles != before+1 {
		t.Fatalf("predecessor fetched %d profile snapshots", profiles-before)
	}
	if profiles, _ := destination.requestCount(); profiles != beforeDestination+1 {
		t.Fatalf("destination fetched %d profile snapshots", profiles-beforeDestination)
	}
	if store.discoveredOrigins != 2 || len(store.checkpoints) != 2 {
		t.Fatal("approved migration did not admit both origins")
	}
}

func TestDiscovery_ConcurrentReadersShareOneOperationProfile(t *testing.T) {
	f := newDiscoveryFixture(t, false)
	registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{Discovery: true, Transport: f.transport, MaxBundleLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	reader, _ := registry.NewReader(f.lr)
	discovery := reader.(*discoveryReader)
	op := &discoveryOperation{owner: discovery.owner, profiles: make(map[trustSelector]TrustProfile)}
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := op.client(context.Background(), discovery.ref); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if profiles, _ := f.requestCount(); profiles != 1 {
		t.Fatalf("concurrent operation fetched %d snapshots", profiles)
	}
}

func TestDiscovery_BoundsRetainedSelectorsAndRejectsOriginCollision(t *testing.T) {
	store := NewMemoryTrustedC2spCheckpointStore()
	first := TrustedC2spCheckpoint{Origin: "example.com/log", RootHash: merkleRoot(nil), WitnessTime: time.Now().UTC(), DiscoveryScope: "public"}
	if installed, err := store.CompareAndSwap(first.Origin, nil, first); err != nil || !installed {
		t.Fatalf("install checkpoint: %v", err)
	}
	second := first
	second.DiscoveryScope = "testnet"
	if _, err := store.CompareAndSwap(first.Origin, &first, second); err == nil {
		t.Fatal("accepted two scopes for one checkpoint origin")
	}
	for i := 1; i < maxDiscoveredOrigins; i++ {
		candidate := first
		candidate.Origin = fmt.Sprintf("log-%d.example", i)
		if installed, err := store.CompareAndSwap(candidate.Origin, nil, candidate); err != nil || !installed {
			t.Fatalf("install discovery origin: %v", err)
		}
	}
	if installed, err := store.CompareAndSwap(first.Origin, &first, first); err != nil || !installed {
		t.Fatal("retained selector failed at capacity")
	}
	second.Origin = "new.example"
	if _, err := store.CompareAndSwap(second.Origin, nil, second); err == nil || len(store.checkpoints) != maxDiscoveredOrigins {
		t.Fatal("origin limit evicted a continuity binding")
	}
}
