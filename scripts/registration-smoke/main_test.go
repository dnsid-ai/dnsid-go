//go:build dnsid_foundry

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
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

func TestRunRequiresOptIn(t *testing.T) {
	t.Setenv("DNSID_SMOKE_ALLOW_CREATE", "")
	if err := run(t.Context(), []string{"create", "missing.json", t.TempDir(), "smoke"}); err == nil {
		t.Fatal("runner accepted a mutation without opt-in")
	}
}
