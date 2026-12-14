package dnsid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPRegistryClient_LiveCreationAndConvergence(t *testing.T) {
	key := GenerateEd25519KeyProvider().JWK()
	other := GenerateEd25519KeyProvider().JWK()
	for _, tc := range []struct {
		name      string
		status    int
		key, echo string
		invalid   bool
	}{
		{"single", 201, "", "", false},
		{"keyed", 201, "create", "create", false},
		{"missing echo", 201, "create", "", true},
		{"wrong echo", 201, "create", "other", true},
		{"conflicting IDs", 201, "create", "create", true},
		{"bad encoding", 201, "", "", true},
		{"named", 200, "create", "", false},
		{"single-key JWKS", 200, "create", "", false},
		{"conflicting echo", 200, "create", "other", true},
		{"conflicting request", 200, "create", "", true},
		{"unnamed", 200, "create", "", true},
		{"wrong name", 200, "create", "", true},
		{"no domain", 200, "create", "", true},
		{"wrong key", 200, "create", "", true},
		{"multiple keys", 200, "create", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := &LiveAgentRegistrationInput{Name: "Agent ", PublicKey: key}
			if tc.name == "unnamed" {
				input.Name = ""
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Idempotency-Key") != tc.key || (tc.key == "" && r.Header.Values("Idempotency-Key") != nil) {
					t.Error("unexpected registration header")
				}
				if tc.echo != "" {
					w.Header().Set("Idempotency-Key", tc.echo)
				}
				body := map[string]any{"id": "agent", "name": input.Name, "public_key": key, "domain": "Agent.Example.", "status": "VERIFIED",
					"issuance_entry": []byte(" { }\n"), "issuance_idempotency_key": "submit", "oidc_issuer_url": "https://issuer.example", "publication_config": PublicationConfig{GovernanceID: "example.test"}}
				switch tc.name {
				case "conflicting IDs":
					body["agent_id"] = "other"
				case "bad encoding":
					body["issuance_entry"] = "***"
				case "single-key JWKS":
					body["public_key"] = map[string]any{"keys": []any{key}}
				case "conflicting request":
					body["request_id"] = "other"
				case "wrong name":
					body["name"] = "Agent"
				case "no domain":
					delete(body, "domain")
				case "wrong key":
					body["public_key"] = other
				case "multiple keys":
					body["public_key"] = map[string]any{"keys": []any{key, other}}
				}
				w.WriteHeader(tc.status)
				json.NewEncoder(w).Encode(body)
			}))
			defer srv.Close()
			client, _ := NewRegistryClient(srv.URL)
			got, err := client.CreateLiveAgent(t.Context(), input, tc.key)
			if tc.invalid {
				if err == nil {
					t.Fatal("accepted invalid response")
				}
				return
			}
			if err != nil || got.AgentID != "agent" || got.Domain != "agent.example" || got.RequestID != tc.echo ||
				string(got.IssuanceEntry) != " { }\n" || got.IssuanceIdempotencyKey != "submit" || got.OIDCIssuerURL != "https://issuer.example" ||
				got.PublicationConfig == nil || got.PublicationConfig.GovernanceID != "example.test" {
				t.Fatalf("got %+v, err %v", got, err)
			}
		})
	}
}

func TestHTTPRegistryClient_LiveReplayDomain(t *testing.T) {
	key := GenerateEd25519KeyProvider().JWK()
	for _, test := range []struct {
		name, wireDomain, want string
		invalid, includeDomain bool
		legacyChallenge        bool
	}{
		{name: "absent"},
		{name: "null", includeDomain: true},
		{name: "empty", includeDomain: true, wireDomain: ""},
		{name: "replay", wireDomain: "Agent.Example.", want: "agent.example"},
		{name: "invalid", wireDomain: "invalid domain", invalid: true},
		// Servers inside the release window may still send a retired challenge.
		{name: "ignores legacy challenge", wireDomain: "agent.example", want: "agent.example", legacyChallenge: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				response := map[string]any{"request_id": "replay-key", "agent_id": "agent-id", "status": "provisioning"}
				if test.name == "null" {
					response["domain"] = nil
				} else if test.includeDomain || test.wireDomain != "" {
					response["domain"] = test.wireDomain
				}
				if test.legacyChallenge {
					response["status"] = "challenge_pending"
					response["challenge"] = "nonce"
					response["challenge_message"] = "not-a-transcript"
				}
				w.Header().Set("Idempotency-Key", "replay-key")
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			client, err := NewRegistryClient(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.CreateLiveAgent(context.Background(), &LiveAgentRegistrationInput{Name: "exact ", PublicKey: key}, "replay-key")
			if test.invalid {
				if err == nil {
					t.Fatal("accepted invalid domain")
				}
				if response == nil || response.RequestID != "replay-key" || response.AgentID != "agent-id" {
					t.Fatalf("validation discarded creation facts: %+v", response)
				}
				return
			}
			if err != nil || response.Domain != test.want {
				t.Fatalf("response=%+v err=%v", response, err)
			}
		})
	}
}
