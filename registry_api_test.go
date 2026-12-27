package dnsid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRegistryAPI_Selection(t *testing.T) {
	for _, api := range []RegistryAPI{"", RegistryAPIV1, RegistryAPIV2} {
		t.Run(string(api), func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != api.prefix()+"/agent/agent.example.test/status" {
					t.Errorf("path = %s", r.URL.Path)
				}
				if api == RegistryAPIV2 {
					a := registryV2TestAgent()
					a.Head = &RegistryChainHead{EntryHash: strings.Repeat("a", 64), LogRef: "unchanged@0"}
					json.NewEncoder(w).Encode(a)
				} else {
					json.NewEncoder(w).Encode(AgentDetail{Domain: "agent.example.test", ChainHead: &RegistryChainHead{Type: "ISSUANCE", EventID: "event", Index: 0, LogRef: "unchanged@0"}})
				}
			}))
			defer srv.Close()
			client, err := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(api))
			if err != nil {
				t.Fatal(err)
			}
			detail, err := client.GetAgentStatus(context.Background(), "agent.example.test")
			if err != nil || calls != 1 || detail.ChainHead == nil || detail.ChainHead.LogRef != "unchanged@0" {
				t.Fatalf("detail=%+v calls=%d err=%v", detail, calls, err)
			}
		})
	}
	if _, err := NewRegistryClientWithOptions("https://registry.example", WithRegistryAPI("v3")); err == nil {
		t.Fatal("accepted unknown contract")
	}
}

func TestRegistryAPIV2_UnsupportedCallsDoNotSendRequests(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	c, err := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(RegistryAPIV2))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	operations := []func() error{
		func() error { _, e := c.CreateLiveAgent(ctx, nil, "key"); return e },
		func() error { _, e := c.GetOrganizationOnboarding(ctx); return e },
		func() error { _, e := c.SetGovernanceDomain(ctx, "gov.example"); return e },
		func() error { _, e := c.GetGovernanceDomainVerification(ctx); return e },
		func() error { _, e := c.RestartGovernanceDomainVerification(ctx); return e },
		func() error { _, e := c.CheckEKDelegation(ctx); return e },
		func() error { _, e := c.GetIdentityRecord(ctx, "agent.example.test", nil); return e },
		func() error { _, e := c.SubmitSignature(ctx, "agent.example.test", nil); return e },

		func() error { return c.UnregisterAgent(ctx, "agent.example.test") },
		func() error {
			_, e := c.CreateAgentWithIdempotencyKey(ctx, &CreateAgentRequest{PublicKey: map[string]string{"kty": "OKP"}}, "key")
			return e
		},
	}
	for _, call := range operations {
		var unsupported *UnsupportedRegistry
		if err := call(); !errors.As(err, &unsupported) {
			t.Fatalf("expected unsupported contract, got %v", err)
		}
	}
	for _, req := range []*CreateAgentRequest{
		{GovernanceDomain: "example.test"}, {RootDomain: "example.test"}, {ZoneID: "zone"}, {Tier: "live"}, {Environment: "production"}, {Metadata: map[string]any{"x": true}},
	} {
		req.PublicKey = map[string]string{"kty": "OKP"}
		var unsupported *UnsupportedRegistry
		if _, err := c.CreateAgent(ctx, req); !errors.As(err, &unsupported) {
			t.Fatalf("expected selector rejection, got %v", err)
		}
	}
	if calls != 0 {
		t.Fatalf("sent %d unsupported requests", calls)
	}
}

func TestRegistryAPIV2_CreationRequiresPreparedEntry(t *testing.T) {
	data, err := json.Marshal(registryV2TestAgent())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (registryV2{}).created(data); err == nil || got == nil || got.ID == "" {
		t.Fatalf("missing preparation should fail with recovery facts: %+v, %v", got, err)
	}
}

func TestRegistryAPIV2_AnonymousRegistrationRecovery(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("unexpected credential or creation replay key")
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(struct {
			v2Agent
			Entry []byte `json:"issuance_entry"`
		}{registryV2TestAgent(), []byte("exact bytes")})
	}))
	defer srv.Close()
	c, _ := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(RegistryAPIV2))
	_, err := c.RegisterAgent(context.Background(), &AgentRegistrationInput{Domain: "AGENT.Example.Test.", Name: " Agent ", PublicKeyJWK: map[string]string{"kty": "OKP"}}, "")
	var recovery *RegistrationError
	if !errors.As(err, &recovery) || calls != 2 || string(recovery.Creation.IssuanceEntry) != "exact bytes" || recovery.Creation.IssuanceIdempotencyKey != "" || recovery.Creation.ID != "agent.example.test" || recovery.RegistryAPI != RegistryAPIV2 || recovery.RegistryURL != srv.URL {
		t.Fatalf("recovery=%+v calls=%d err=%v", recovery, calls, err)
	}
	var request struct {
		Domain string `json:"fqdn"`
		Name   string `json:"display_name"`
	}
	if err := json.Unmarshal(recovery.Request, &request); err != nil || request.Domain != "agent.example.test" || request.Name != "Agent" {
		t.Fatalf("request=%s err=%v", recovery.Request, err)
	}
}

func TestRegistryAPI_DoesNotFollowRedirectOrFallback(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Redirect(w, r, "/api/v1/agent/agent.example.test/status", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(RegistryAPIV2), WithAuthToken("token"))
	_, err := c.GetAgentStatus(context.Background(), "agent.example.test")
	var apiErr *RegistryAPIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func registryV2TestAgent() v2Agent {
	p := registrationTestConfig()
	return v2Agent{FQDN: "agent.example.test", StreamID: "agent.example.test", State: "PROVISIONING", Transition: time.Now(), Record: v2Record{V: p.PublishProfile, GI: p.GovernanceID, KU: p.KeyURL, EK: p.EntityKeyURL, LR: p.LogRef, SU: p.StatusURL, CU: p.CapabilitiesURL}}
}
