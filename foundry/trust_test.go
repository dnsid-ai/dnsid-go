//go:build dnsid_foundry

package foundry

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"golang.org/x/mod/sumdb/note"
)

func TestLogTrustIsCheckedBeforeCountersigningWithoutScanning(t *testing.T) {
	f := newFixture(t)
	loaded := config.Loaded{Registry: f.client.loaded.Registry, LogTrust: config.LogTrust{Managed: true}}
	deps := f.client.deps
	deps.LogRegistry = nil
	client, err := New(loaded, deps)
	if err != nil {
		t.Fatal(err)
	}
	id, err := client.Create(context.Background(), "trust")
	if err != nil {
		t.Fatal(err)
	}
	// The embedded catalog does not authorize the fake's testnet/log.example stream.
	_, err = id.Active(context.Background())
	requireKind(t, err, Integrity)
	if len(f.registry.submissions) != 0 || f.log.historyCalls != 0 {
		t.Fatal("untrusted log was countersigned or blindly scanned")
	}
}

func TestLazyLogTrustConstructionDoesNotFetchPolicy(t *testing.T) {
	registry, trust, err := newLazyLogRegistry(config.Loaded{LogTrust: config.LogTrust{PolicyURL: "https://unreachable.invalid/policy"}})
	if err != nil {
		t.Fatal(err)
	}
	if trust.resolved != nil {
		t.Fatal("policy fetched during construction")
	}
	reader, err := registry.NewReader(testLR)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.(*lazyLogReader); !ok {
		t.Fatal("manager did not receive a configured deferred trust reader")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := reader.RebuildHistory(ctx, testDomain); err == nil {
		t.Fatal("trust fetch ignored cancellation")
	}
	if trust.resolved != nil {
		t.Fatal("cancelled policy resolution was cached")
	}
}

func TestNoStateReplicaAfterRotationRecoversCurrentKey(t *testing.T) {
	for _, scenario := range []string{"verified rotation", "rejected preparation", "unrelated key", "wrong signed ku"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			id, err := f.client.Create(context.Background(), "rotated-replica")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := id.Active(context.Background()); err != nil {
				t.Fatal(err)
			}
			original := f.document("rotated-replica")
			successor := dnsid.GenerateEd25519KeyProvider()
			currentThumb, err := keyThumb(successor.JWK())
			if err != nil {
				t.Fatal(err)
			}
			f.publish(successor, "governance.example", testLR, dnsid.AgentStateActive)
			if scenario != "unrelated key" {
				f.log.currentThumb = currentThumb
				f.log.events = append(f.log.events, dnsidlog.LogEvent{Type: dnsidlog.LogEventKeyRotation, Domain: testDomain, NewOperationalPublicKey: successor.JWK(), NewOperationalThumbprint: currentThumb})
			}
			if scenario == "wrong signed ku" {
				f.publish(f.operational, "governance.example", testLR, dnsid.AgentStateActive)
			}
			// Server rotation replaces the stored key used for caller-key replay.
			f.registry.initial, err = json.Marshal(successor.JWK())
			if err != nil {
				t.Fatal(err)
			}
			f.registry.status = "provider_deferred"
			f.registry.statuses = []string{"READY"}
			if scenario == "rejected preparation" {
				f.registry.statuses = []string{"VERIFIED"}
			}
			store, err := NewFileFoundryStore(filepath.Join(t.TempDir(), "replica"))
			if err != nil {
				t.Fatal(err)
			}
			f.store = store
			client := f.newClient(successor, store)
			replica, err := client.Create(context.Background(), "rotated-replica")
			if err != nil {
				t.Fatal(err)
			}
			_, err = replica.Sign([]byte("data"))
			requirePaused(t, err)
			_, err = replica.Active(context.Background())
			switch scenario {
			case "unrelated key":
				requireKind(t, err, Integrity)
			case "wrong signed ku":
				requireKind(t, err, Integrity)
			default:
				if err != nil {
					t.Fatal(err)
				}
				saved := f.document("rotated-replica")
				if !sameJSON(saved.InitialPublicKey, original.InitialPublicKey) || !sameJSON(saved.CurrentPublicKey, saved.CreationInput.PublicKey) || !sameJSON(saved.CurrentPublicKey, f.registry.initial) || saved.RequestID == original.RequestID || !saved.Issuance.Recovered {
					t.Fatal("recovery lost initial, current, or creation key bindings")
				}
				if _, err := replica.Sign([]byte("data")); err != nil {
					t.Fatal(err)
				}
				reopened, err := client.Create(context.Background(), "rotated-replica")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := reopened.Sign([]byte("data")); err != nil {
					t.Fatal(err)
				}
			}
			preparations := 1
			if scenario == "rejected preparation" {
				preparations++
			}
			if f.log.historyCalls != 1 || f.registry.prepareCalls != preparations || len(f.registry.submissions) != 1 {
				t.Fatal("recovery prepared or submitted another ISSUANCE")
			}
		})
	}
}

func testPolicyDocument(t *testing.T, origin string) []byte {
	t.Helper()
	_, key, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf("log %s\nquorum none\n", key))
}

func testTrustProfile(t *testing.T, prefix string) c2sptlog.TrustProfile {
	t.Helper()
	origin := strings.TrimPrefix(prefix, "https://")
	return c2sptlog.TrustProfile{
		Version:            1,
		Scope:              "testnet",
		LogPrefix:          prefix,
		PolicyDocument:     string(testPolicyDocument(t, origin)),
		BundleVerifierKeys: []string{},
	}
}

func requireArgumentError(t *testing.T, err error) {
	t.Helper()
	var argErr *dnsid.ArgumentError
	if !errors.As(err, &argErr) {
		t.Fatalf("error = %T %[1]v, want *dnsid.ArgumentError", err)
	}
}

func TestNewDefaultsToManagedLogTrustWhenOmitted(t *testing.T) {
	f := newFixture(t)
	loaded := config.Loaded{Registry: f.client.loaded.Registry}
	deps := f.client.deps
	deps.LogRegistry = nil

	client, err := New(loaded, deps)
	if err != nil {
		t.Fatalf("New with omitted LogTrust failed: %v", err)
	}
	if loaded.LogTrust.Managed || hasTrust(loaded.LogTrust) {
		t.Fatalf("New mutated caller's Loaded.LogTrust: %+v", loaded.LogTrust)
	}
	id, err := client.Create(context.Background(), "default-trust")
	if err != nil {
		t.Fatalf("Create with default managed trust failed: %v", err)
	}
	saved := f.document("default-trust")
	wantTrust := json.RawMessage(`{"managed":true}`)
	if !sameJSON(saved.LogTrust, wantTrust) {
		t.Fatalf("saved LogTrust = %s, want %s", saved.LogTrust, wantTrust)
	}
	exported, err := saved.Export()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(exported), `"logTrust":{"managed":true}`) {
		t.Fatalf("exported recovery document missing default managed logTrust: %s", exported)
	}

	// Verify the lazy registry resolves the real embedded managed verification catalog.
	resolved, err := id.trust.get(context.Background())
	if err != nil {
		t.Fatalf("resolving default managed log registry: %v", err)
	}
	for _, ref := range []string{
		"c2sp-tlog:public:https://log.dnsid.ai#issuance_AAAAAAAAAAAAAAAAAAAAAA",
		"c2sp-tlog:public:https://log.knownsystems.ai#issuance_AAAAAAAAAAAAAAAAAAAAAA",
	} {
		reader, err := resolved.NewReader(ref)
		if err != nil {
			t.Fatalf("managed reader for %s: %v", ref, err)
		}
		if _, ok := reader.(*c2sptlog.Client); !ok {
			t.Fatalf("managed reader for %s = %T, want *c2sptlog.Client", ref, reader)
		}
	}

	// The embedded managed catalog must reject the fake testnet/log.example stream
	// before countersigning or scanning history.
	_, err = id.Active(context.Background())
	requireKind(t, err, Integrity)
	if len(f.registry.submissions) != 0 || f.log.historyCalls != 0 {
		t.Fatal("untrusted log was countersigned or blindly scanned under default managed trust")
	}

	// Reopening with omitted LogTrust or explicit Managed: true matches saved binding.
	for _, reopenTrust := range []config.LogTrust{{}, {Managed: true}} {
		reopenClient, err := New(config.Loaded{Registry: f.client.loaded.Registry, LogTrust: reopenTrust}, deps)
		if err != nil {
			t.Fatalf("New reopen (%+v): %v", reopenTrust, err)
		}
		if _, err := reopenClient.Create(context.Background(), "default-trust"); err != nil {
			t.Fatalf("Create reopen (%+v): %v", reopenTrust, err)
		}
	}

	// Reopening with any conflicting explicit policy fails offline with Integrity.
	profile := testTrustProfile(t, "https://tlog.example/log")
	policyDoc := testPolicyDocument(t, "tlog.example/log")
	for name, conflict := range map[string]config.LogTrust{
		"policyUrl":        {PolicyURL: "https://policy.example/other"},
		"discovery":        {Discovery: true},
		"profiles":         {Profiles: []c2sptlog.TrustProfile{profile}},
		"managed+profiles": {Managed: true, Profiles: []c2sptlog.TrustProfile{profile}},
		"policyDocument":   {PolicyDocument: policyDoc},
	} {
		t.Run("conflict/"+name, func(t *testing.T) {
			otherClient, err := New(config.Loaded{Registry: f.client.loaded.Registry, LogTrust: conflict}, deps)
			if err != nil {
				t.Fatalf("New(%s): %v", name, err)
			}
			_, err = otherClient.Create(context.Background(), "default-trust")
			requireKind(t, err, Integrity)
		})
	}
}

func TestNewPreservesExplicitLogTrustVariants(t *testing.T) {
	p1 := testTrustProfile(t, "https://tlog1.example/log")
	p2 := testTrustProfile(t, "https://tlog2.example/log")
	policyDoc := testPolicyDocument(t, "tlog.example/log")

	variants := []struct {
		name  string
		trust config.LogTrust
	}{
		{name: "discovery", trust: config.LogTrust{Discovery: true}},
		{name: "single profile", trust: config.LogTrust{Profiles: []c2sptlog.TrustProfile{p1}}},
		{name: "multiple profiles", trust: config.LogTrust{Profiles: []c2sptlog.TrustProfile{p1, p2}}},
		{name: "managed plus profile", trust: config.LogTrust{Managed: true, Profiles: []c2sptlog.TrustProfile{p1}}},
		{name: "policy document", trust: config.LogTrust{PolicyDocument: append([]byte(nil), policyDoc...)}},
		{name: "policy URL", trust: config.LogTrust{PolicyURL: "https://policy.example/p"}},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			deps := f.client.deps
			deps.LogRegistry = nil

			wantTrust, err := trustSnapshot(tc.trust)
			if err != nil {
				t.Fatal(err)
			}
			loaded := config.Loaded{Registry: f.client.loaded.Registry, LogTrust: tc.trust}
			client, err := New(loaded, deps)
			if err != nil {
				t.Fatalf("New(%s): %v", tc.name, err)
			}
			// Mutate caller-owned slices after New to verify snapshot isolation.
			if len(loaded.LogTrust.Profiles) > 0 {
				loaded.LogTrust.Profiles[0].Scope = "mutated"
			}
			if len(loaded.LogTrust.PolicyDocument) > 0 {
				loaded.LogTrust.PolicyDocument[0] = 'X'
			}

			if _, err := client.Create(context.Background(), "explicit-"+tc.name); err != nil {
				t.Fatalf("Create(%s): %v", tc.name, err)
			}
			saved := f.document("explicit-" + tc.name)
			if !sameJSON(saved.LogTrust, wantTrust) {
				t.Fatalf("saved LogTrust = %s, want %s", saved.LogTrust, wantTrust)
			}
			// Reopening with omitted LogTrust defaults to {"managed":true} and must conflict.
			defaultClient, err := New(config.Loaded{Registry: f.client.loaded.Registry}, deps)
			if err != nil {
				t.Fatal(err)
			}
			_, err = defaultClient.Create(context.Background(), "explicit-"+tc.name)
			requireKind(t, err, Integrity)
		})
	}
}

func TestNewRejectsInvalidTrustBeforeDiscovery(t *testing.T) {
	f := newFixture(t)
	profile := testTrustProfile(t, "https://tlog.example/log")
	policyDoc := testPolicyDocument(t, "tlog.example/log")

	invalidCases := map[string]config.LogTrust{
		"empty profiles":           {Profiles: []c2sptlog.TrustProfile{}},
		"managed empty profiles":   {Managed: true, Profiles: []c2sptlog.TrustProfile{}},
		"invalid profile":          {Profiles: []c2sptlog.TrustProfile{{}}},
		"empty policyDocument":     {PolicyDocument: []byte{}},
		"blank policyDocument":     {PolicyDocument: []byte(" \t\n ")},
		"blank policyUrl":          {PolicyURL: "   "},
		"plaintext policyUrl":      {PolicyURL: "http://policy.example"},
		"userinfo policyUrl":       {PolicyURL: "https://user@policy.example/p"},
		"fragment policyUrl":       {PolicyURL: "https://policy.example/p#frag"},
		"empty fragment policyUrl": {PolicyURL: "https://policy.example/p#"},
		"padded policyUrl":         {PolicyURL: "https://policy.example/p "},
		"discovery with managed":   {Discovery: true, Managed: true},
		"discovery with profiles":  {Discovery: true, Profiles: []c2sptlog.TrustProfile{profile}},
		"discovery with policyUrl": {Discovery: true, PolicyURL: "https://policy.example"},
		"discovery with policyDoc": {Discovery: true, PolicyDocument: policyDoc},
		"managed with policyUrl":   {Managed: true, PolicyURL: "https://policy.example"},
		"managed with policyDoc":   {Managed: true, PolicyDocument: policyDoc},
		"profiles with policyUrl":  {Profiles: []c2sptlog.TrustProfile{profile}, PolicyURL: "https://policy.example"},
		"policyDoc with policyUrl": {PolicyDocument: policyDoc, PolicyURL: "https://policy.example"},
	}

	for name, trust := range invalidCases {
		t.Run(name, func(t *testing.T) {
			_, err := New(
				config.Loaded{Registry: f.client.loaded.Registry, LogTrust: trust},
				Dependencies{KeyProvider: f.operational, RegistryClient: f.registry, Store: f.store},
			)
			requireArgumentError(t, err)
		})
	}
	if f.registry.createCalls != 0 {
		t.Fatal("constructor created an identity")
	}
}

func TestNewInjectedLogRegistryIgnoresLogTrustAndOmitsFromRecovery(t *testing.T) {
	for name, trust := range map[string]config.LogTrust{
		"omitted":  {},
		"invalid":  {PolicyURL: "not a URL"},
		"explicit": {Discovery: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			client, err := New(
				config.Loaded{Registry: f.client.loaded.Registry, LogTrust: trust},
				f.client.deps,
			)
			if err != nil {
				t.Fatalf("New with injected LogRegistry (%s): %v", name, err)
			}
			if _, err := client.Create(context.Background(), "injected-"+name); err != nil {
				t.Fatalf("Create with injected LogRegistry (%s): %v", name, err)
			}
			saved := f.document("injected-" + name)
			if len(saved.LogTrust) != 0 {
				t.Fatalf("saved LogTrust = %s, want omitted", saved.LogTrust)
			}
			exported, err := saved.Export()
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(exported), `"logTrust"`) {
				t.Fatalf("exported recovery document included logTrust: %s", exported)
			}
			// Reopening without injected LogRegistry resolves to {"managed":true} and conflicts.
			deps := f.client.deps
			deps.LogRegistry = nil
			noRegistry, err := New(config.Loaded{Registry: f.client.loaded.Registry}, deps)
			if err != nil {
				t.Fatal(err)
			}
			_, err = noRegistry.Create(context.Background(), "injected-"+name)
			requireKind(t, err, Integrity)
		})
	}

	t.Run("reopen saved managed doc preserves logTrust", func(t *testing.T) {
		f := newFixture(t)
		depsNoLog := f.client.deps
		depsNoLog.LogRegistry = nil
		defaultClient, err := New(config.Loaded{Registry: f.client.loaded.Registry}, depsNoLog)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := defaultClient.Create(context.Background(), "saved-managed"); err != nil {
			t.Fatal(err)
		}
		initial := f.document("saved-managed")
		if !sameJSON(initial.LogTrust, json.RawMessage(`{"managed":true}`)) {
			t.Fatalf("initial LogTrust = %s, want {\"managed\":true}", initial.LogTrust)
		}

		// Reopening with an injected LogRegistry bypasses logTrust comparison and
		// preserves the saved logTrust member across subsequent Active/Save rewrites.
		injectedClient, err := New(config.Loaded{Registry: f.client.loaded.Registry, LogTrust: config.LogTrust{PolicyURL: "not a URL"}}, f.client.deps)
		if err != nil {
			t.Fatal(err)
		}
		reopened, err := injectedClient.Create(context.Background(), "saved-managed")
		if err != nil {
			t.Fatalf("Create reopen with injected LogRegistry failed: %v", err)
		}
		if _, err := reopened.Active(context.Background()); err != nil {
			t.Fatalf("Active with injected LogRegistry failed: %v", err)
		}
		rewritten := f.document("saved-managed")
		if rewritten.Phase != "complete" {
			t.Fatalf("rewritten Phase = %q, want complete", rewritten.Phase)
		}
		if !sameJSON(rewritten.LogTrust, json.RawMessage(`{"managed":true}`)) {
			t.Fatalf("rewritten LogTrust = %s, want {\"managed\":true}", rewritten.LogTrust)
		}
		exported, err := rewritten.Export()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(exported), `"logTrust":{"managed":true}`) {
			t.Fatalf("exported rewritten recovery document lost logTrust: %s", exported)
		}
		// Subsequent reopen without injected LogRegistry still matches the preserved binding.
		if _, err := defaultClient.Create(context.Background(), "saved-managed"); err != nil {
			t.Fatalf("reopen without injected LogRegistry after rewrite failed: %v", err)
		}
	})
}

func TestCreateEnvironmentPathDefaultsAndDeploymentFileRejectsInvalidLogTrust(t *testing.T) {
	// Deployment file invalid LogTrust objects fail with ArgumentError without falling back.
	for _, doc := range []string{
		`{"logTrust":null}`,
		`{"logTrust":{}}`,
		`{"logTrust":{"managed":false}}`,
		`{"logTrust":{"discovery":false}}`,
		`{"logTrust":{"profiles":[]}}`,
		`{"logTrust":{"policyUrl":"   "}}`,
	} {
		path := filepath.Join(t.TempDir(), "deployment.json")
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := config.LoadDeploymentFile(path)
		requireArgumentError(t, err)
	}

	// Deployment file omitting logTrust loads zero LogTrust and defaults cleanly in New.
	omittedPath := filepath.Join(t.TempDir(), "omitted.json")
	if err := os.WriteFile(omittedPath, []byte(`{"registry":{"registryUrl":"https://registry.example"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadDeploymentFile(omittedPath)
	if err != nil {
		t.Fatal(err)
	}
	if hasTrust(loaded.LogTrust) {
		t.Fatalf("LoadDeploymentFile defaulted LogTrust: %+v", loaded.LogTrust)
	}
	f := newFixture(t)
	deps := f.client.deps
	deps.LogRegistry = nil
	if _, err := New(loaded, deps); err != nil {
		t.Fatalf("New from omitted deployment file: %v", err)
	}

	// Zero-config environment path via top-level foundry.Create defaults to managed trust.
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, "key.jwk")
	if _, err := dnsid.LoadOrCreateLocalKeyProvider(keyPath, dnsid.JoseAlgEdDSA); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer env-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/org/onboarding":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"org_id":"` + testOrg + `","governance_domain":"governance.example","gi":{"domain":"governance.example","state":"verified","gate_authorized":true},"ek":{"status":"verified"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent":
			reqID := r.Header.Get("Idempotency-Key")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotency-Key", reqID)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"id":"ag-env-1","domain":"env-agent.example","status":"VERIFIED","request_id":%q}`, reqID)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	for _, name := range []string{
		"DNSID_DOMAIN", "DNSID_GOVERNANCE_ID", "DNSID_STATUS_URL", "DNSID_LOG_REF",
		"DNSID_EK_URL", "DNSID_KU_URL", "DNSID_PUBLISH_PROFILE", "DNSID_CAPABILITIES_URL",
		"DNSID_DNSSEC_MODE", "DNSID_DNS_SERVER", "DNSID_CA_BUNDLE", "DNSID_PRIVATE_HOSTS",
		"DNSID_LOG_POLICY_URL", "DNSID_LOG_POLICY_FILE", "DNSID_LOG_TRUST_PROFILE_FILE",
		"DNSID_REGISTRY_API", "DNSID_CONFIG_DIR",
	} {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	t.Setenv("DNSID_REGISTRY_URL", server.URL)
	t.Setenv("DNSID_API_KEY", "env-secret")
	t.Setenv("DNSID_KEY_STORE", keyPath)

	id, err := Create(context.Background(), "env-default")
	if err != nil {
		t.Fatalf("Create via env path failed: %v", err)
	}
	if id.Domain() != "env-agent.example" {
		t.Fatalf("Domain() = %q, want env-agent.example", id.Domain())
	}
	key := OperationKey{RegistryURL: server.URL, OrganizationID: testOrg, Name: "env-default"}
	doc, err := readDocument(filepath.Join(home, ".dnsid", "foundry", key.digest()+".json"))
	if err != nil {
		t.Fatalf("reading env-created recovery doc: %v", err)
	}
	if !sameJSON(doc.LogTrust, json.RawMessage(`{"managed":true}`)) {
		t.Fatalf("env-created LogTrust = %s, want {\"managed\":true}", doc.LogTrust)
	}
}

func TestLoaderAndCoreConstructDoNotApplyFoundryDefault(t *testing.T) {
	loaded, err := config.LoadEnvironment(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if hasTrust(loaded.LogTrust) {
		t.Fatalf("LoadEnvironment applied default LogTrust: %+v", loaded.LogTrust)
	}
	f := newFixture(t)
	f.publish(f.operational, "governance.example", "c2sp-tlog:public:https://log.dnsid.ai#issuance_AAAAAAAAAAAAAAAAAAAAAA", dnsid.AgentStateActive)
	manager, err := config.Construct(context.Background(), loaded, config.Dependencies{
		DNSResolver:  fakeDNS{f},
		HTTPSFetcher: fakeHTTPS{f},
	})
	if err != nil {
		t.Fatalf("Construct with omitted LogTrust failed: %v", err)
	}
	_, err = manager.VerifyDomain(context.Background(), testDomain)
	var verErr *dnsid.VerificationError
	if !errors.As(err, &verErr) || verErr.Code() != dnsid.VerificationCodeLogError || !strings.Contains(err.Error(), `no LogReader registered for method "c2sp-tlog"`) {
		t.Fatalf("VerifyDomain error = %T %[1]v, want unregistered c2sp-tlog VerificationError", err)
	}
}
