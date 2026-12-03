package dnsid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type publicationHistoryReader struct {
	dnsidlog.LogReader
	events []dnsidlog.LogEvent
}

func (r publicationHistoryReader) RebuildHistory(context.Context, string) ([]dnsidlog.LogEvent, error) {
	return r.events, nil
}

func TestPublicationKey_AcceptsVerifiedSuccessor(t *testing.T) {
	initial, current, entity := GenerateES256KeyProvider(), GenerateES256KeyProvider(), GenerateES256KeyProvider()
	initialThumb, _ := (&JWK{key: initial.JWK()}).Thumbprint()
	currentThumb, _ := (&JWK{key: current.JWK()}).Thumbprint()
	entityThumb, _ := (&JWK{key: entity.JWK()}).Thumbprint()
	const domain = "agent.example"
	history := []dnsidlog.LogEvent{
		{Type: dnsidlog.LogEventIssuance, Domain: domain, GovernanceID: domain, Timestamp: time.Now().Add(-time.Minute), InitialOperationalPublicKey: initial.JWK(), InitialOperationalThumbprint: initialThumb, InitialEntityPublicKey: entity.JWK(), InitialEntityThumbprint: entityThumb},
		{Type: dnsidlog.LogEventKeyRotation, Domain: domain, Timestamp: time.Now().Add(-time.Second), PreviousOperationalThumbprint: initialThumb, NewOperationalPublicKey: current.JWK(), NewOperationalThumbprint: currentThumb},
	}
	verified := &VerifiedDomain{domain: domain, record: &TXTRecord{Version: DefaultPublishProfile}, keySet: NewJWKS(mustJWKSet(t, current.JWK())), logReader: publicationHistoryReader{events: history}}
	manager := &IdentityManager{keys: initial}
	if err := manager.verifyPublicationKey(context.Background(), verified); err != nil {
		t.Fatal(err)
	}
	manager.keys = GenerateES256KeyProvider()
	if err := manager.verifyPublicationKey(context.Background(), verified); err == nil {
		t.Fatal("accepted a key outside the verified chain")
	}
}

func TestRegistryTarget_ResolvedConstruction(t *testing.T) {
	for _, api := range []RegistryAPI{"", RegistryAPIV1, RegistryAPIV2} {
		client, err := NewRegistryClientWithOptions("https://registry.example/", WithRegistryAPI(api))
		if err != nil {
			t.Fatal(err)
		}
		want := api
		if want == "" {
			want = RegistryAPIV1
		}
		if target := client.RegistryTarget(); target.RegistryURL != "https://registry.example" || target.API != want || client.API() != want || target.Validate() != nil {
			t.Fatalf("target=%+v", target)
		}
	}
	if _, err := NewRegistryClientWithOptions("", WithRegistryAPI(RegistryAPIV2)); err == nil {
		t.Fatal("v2 accepted an omitted URL")
	}
	client, err := NewRegistryClient("")
	if err != nil || client.RegistryTarget() != (RegistryConfig{RegistryURL: DefaultRegistryURL, API: RegistryAPIV1}) {
		t.Fatalf("client=%+v err=%v", client, err)
	}
	for _, target := range []RegistryConfig{{}, {RegistryURL: "https://registry.example", API: "unknown"}} {
		if target.Validate() == nil {
			t.Fatalf("accepted unresolved target %+v", target)
		}
	}
}

func TestRegistryAPIV2_ValidatesAcknowledgmentHash(t *testing.T) {
	entry := []byte(`{"lr":"c2sp-tlog:public:https://log.example#s","seq":1}`)
	sum := sha256.Sum256(entry)
	for _, hash := range []string{"", "wrong", hex.EncodeToString(sum[:])} {
		t.Run(hash, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					json.NewEncoder(w).Encode(map[string]any{"fqdn": "agent.example", "stream_id": "s", "state": "PROVISIONING", "last_transition_at": "2026-01-01T00:00:00Z", "record": map[string]string{"lr": "c2sp-tlog:public:https://log.example#s"}})
					return
				}
				w.WriteHeader(http.StatusAccepted)
				json.NewEncoder(w).Encode(map[string]string{"state": "queued", "entry_hash": hash})
			}))
			defer server.Close()
			client, err := NewRegistryClientWithOptions(server.URL, WithRegistryAPI(RegistryAPIV2))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.SubmitPreparedEvent(context.Background(), "agent.example", entry, "operation", nil)
			if hash == hex.EncodeToString(sum[:]) {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err != nil || result.State != SubmissionStateIndeterminate {
					t.Fatalf("accepted hash %q: %v", hash, err)
				}
			}
		})
	}
}

func TestAwaitRegistryManagedPublication_RejectsInstanceChanges(t *testing.T) {
	for _, field := range []string{"id", "stream", "url", "api", "publication"} {
		t.Run(field, func(t *testing.T) {
			cfg := IdentityConfig{Domain: "agent.example", GovernanceID: "agent.example", LogRef: "testlog:original", KeyURL: "https://agent.example/ku", EntityKeyURL: "https://agent.example/ek", StatusURL: "https://agent.example/status"}
			manager, err := NewIdentityManager(Config{Identity: &cfg}, GenerateES256KeyProvider())
			if err != nil {
				t.Fatal(err)
			}
			original := AgentRegistration{ID: "original", Domain: cfg.Domain, RegistryURL: "https://registry.example", RegistryAPI: RegistryAPIV2, PublicationAuthority: PublicationAuthorityRegistry, RegistryStatus: "PENDING", PublicationConfig: PublicationConfig{PublishProfile: DefaultPublishProfile, GovernanceID: cfg.GovernanceID, LogRef: cfg.LogRef, KeyURL: cfg.KeyURL, EntityKeyURL: cfg.EntityKeyURL, StatusURL: cfg.StatusURL}}
			replacement := original
			replacement.RegistryStatus, replacement.DNSPublished = RegistryStatusReady, true
			switch field {
			case "id":
				replacement.ID = "replacement"
			case "stream":
				replacement.PublicationConfig.LogRef = "testlog:replacement"
			case "url":
				replacement.RegistryURL = "https://other.example"
			case "api":
				replacement.RegistryAPI = RegistryAPIV1
			case "publication":
				replacement.PublicationConfig.KeyURL = "https://agent.example/other-ku"
			}
			reader := &sequenceRegistrationReader{registrations: []*AgentRegistration{&original, &replacement}}
			_, err = manager.AwaitRegistryManagedPublication(context.Background(), reader, &WaitForStatusOptions{PollInterval: time.Nanosecond, Timeout: time.Second})
			var invalid *ValidationError
			if !errors.As(err, &invalid) || reader.calls != 2 {
				t.Fatalf("calls=%d err=%v", reader.calls, err)
			}
		})
	}
}

func TestAwaitRegistryManagedPublication_RejectsUnrelatedVerifiedPublication(t *testing.T) {
	for _, field := range []string{"key", "stream", "key URL"} {
		t.Run(field, func(t *testing.T) {
			const domain = "agent.example"
			fixture := newCoalescingFixture(t, []string{domain}, nil)
			cfg := IdentityConfig{Domain: domain, GovernanceID: domain, LogRef: "testlog:agent", KeyURL: "https://" + domain + "/ku.json", EntityKeyURL: "https://" + domain + "/ek.json", StatusURL: "https://" + domain + "/status"}
			if field == "stream" {
				cfg.LogRef = "testlog:original"
			}
			if field == "key URL" {
				cfg.KeyURL = "https://" + domain + "/original-ku"
			}
			manager, err := NewIdentityManager(Config{Identity: &cfg}, GenerateES256KeyProvider(), WithDNSResolver(fixture.dns), WithHTTPSFetcher(fixture.https), WithLogRegistry(fixture.manager.logRegistry))
			if err != nil {
				t.Fatal(err)
			}
			reader := &sequenceRegistrationReader{registrations: []*AgentRegistration{{ID: "original", Domain: domain, RegistryURL: "https://registry.example", RegistryAPI: RegistryAPIV2, PublicationAuthority: PublicationAuthorityRegistry, RegistryStatus: RegistryStatusReady, DNSPublished: true, PublicationConfig: PublicationConfig{PublishProfile: DefaultPublishProfile, GovernanceID: cfg.GovernanceID, LogRef: cfg.LogRef, KeyURL: cfg.KeyURL, EntityKeyURL: cfg.EntityKeyURL, StatusURL: cfg.StatusURL}}}}
			if _, err := manager.AwaitRegistryManagedPublication(context.Background(), reader, nil); err == nil {
				t.Fatal("accepted unrelated public evidence")
			}
		})
	}
}
