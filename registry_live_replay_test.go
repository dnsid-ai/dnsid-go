package dnsid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
