//go:build dnsid_foundry

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func TestCheckTarget(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"http://localhost:8080", true},
		{"http://127.0.0.1:8080", true},
		{"http://[::1]:8080", true},
		{"https://api.dev.dnsid.ai", true},
		{"https://api.dnsid.ai", false},
		{"http://api.dev.dnsid.ai", false},
		{"https://api.dev.dnsid.ai.evil.example", false},
		{"https://user:password@api.dev.dnsid.ai", false},
	} {
		t.Run(tc.url, func(t *testing.T) {
			if err := checkTarget(tc.url); (err == nil) != tc.ok {
				t.Fatalf("accepted=%t, want %t", err == nil, tc.ok)
			}
		})
	}
}

func TestProofGuard(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	guard := &proofGuard{base: server.Client().Transport}
	client := &http.Client{Transport: guard}
	for _, path := range []string{"/api/v1/agent/example.test/proof", "/api/v1/agent/example.test/proof/reissue"} {
		if response, err := client.Post(server.URL+path, "application/json", nil); err == nil {
			response.Body.Close()
			t.Fatalf("deprecated request was allowed: %s", path)
		}
	}
	if calls != 0 || guard.rejected != 2 {
		t.Fatalf("forwarded=%d rejected=%d", calls, guard.rejected)
	}
	if err := guard.check(0); err == nil {
		t.Fatal("a swallowed proof error must still fail the run")
	}
	response, err := client.Post(server.URL+"/api/v1/agent/example.test/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if calls != 1 || guard.challenges != 1 || response.StatusCode != http.StatusAccepted {
		t.Fatalf("ordinary challenge was not forwarded: calls=%d challenges=%d status=%d", calls, guard.challenges, response.StatusCode)
	}
	clean := &proofGuard{base: server.Client().Transport, challenges: 1}
	if err := clean.check(1); err != nil {
		t.Fatal(err)
	}
	if err := clean.check(0); err == nil {
		t.Fatal("ordinary challenge calls must fail the Live-only expectation")
	}
}

func TestChallengeOmitsUnsupportedTier(t *testing.T) {
	requests := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		requests <- body
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	client, err := dnsid.NewRegistryClientWithOptions(server.URL, dnsid.WithRegistryHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	if err := challenge(t.Context(), client, t.TempDir(), "smoke"); err == nil {
		t.Fatal("fixture rejection must stop registration")
	}
	body := <-requests
	if _, present := body["tier"]; present {
		t.Fatal("non-Live registration must omit tier: v1 only accepts live or omitted")
	}
	if body["environment"] != "sandbox" || body["managed"] != true || body["public_key"] == nil {
		t.Fatal("sandbox registration lost its environment, custody or operational key")
	}
}

func TestRunRequiresOptIn(t *testing.T) {
	t.Setenv("DNSID_SMOKE_ALLOW_CREATE", "")
	if err := run(t.Context(), []string{"create", "missing.json", t.TempDir(), "smoke"}); err == nil {
		t.Fatal("runner accepted a mutation without opt-in")
	}
}
