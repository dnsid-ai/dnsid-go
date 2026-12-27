package dnsid

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHTTPRegistryClient_GetOrganizationOnboarding(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/org/onboarding" || r.Method != http.MethodGet || (r.Header.Get("Authorization") != "Bearer token" && r.Header.Get("Authorization") != "Bearer wrong") {
			t.Errorf("unexpected onboarding request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "Bearer wrong" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"FORBIDDEN"}`))
			return
		}
		_, _ = w.Write([]byte(`{"org_id":"org-1","governance_domain":"account.example","gi":{"domain":"account.example","state":"verified","gate_authorized":true},"ek":{"status":"verified"},"name":"Account"}`))
	}))
	defer server.Close()
	client, err := NewRegistryClientWithOptions(server.URL, WithRegistryHTTPClient(server.Client()), WithAuthToken("token"))
	if err != nil {
		t.Fatal(err)
	}
	view, err := client.GetOrganizationOnboarding(context.Background())
	if err != nil || view.OrganizationID != "org-1" || view.GI == nil || !view.GI.GateAuthorized || view.EK.Status != "verified" {
		t.Fatalf("onboarding: %#v %v", view, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.GetOrganizationOnboarding(ctx); err == nil || calls.Load() != 1 {
		t.Fatal("onboarding ignored cancellation")
	}
	if err := client.SetAuthToken("wrong"); err != nil {
		t.Fatal(err)
	}
	_, err = client.GetOrganizationOnboarding(context.Background())
	var api *RegistryAPIError
	if !errors.As(err, &api) || api.StatusCode != http.StatusForbidden || calls.Load() != 2 {
		t.Fatalf("authorization error lost or anonymous fallback: %v", err)
	}
}

// onboardingViewJSON mirrors the server's OrgOnboardingView for a pending gi.
const onboardingViewJSON = `{"org_id":"org-1","name":"Account","lifecycle_state":"onboarding","governance_domain":"gov.example","gi":{"domain":"gov.example","state":"pending","verification_token":"tok123","verification_strategy":"dns","verification_prefix":"_workos-challenge","gate_authorized":false,"gate_reason":"not_verified"},"ek":{"cname_host":"dnsid.gov.example","expected_target":"ek.registry.example","status":"pending"},"ek_host":{"state":"pending"},"entity_key":{"state":"pending","reason":"gi_unverified"},"governance_domain_editable":true,"future":"ignored"}`

func onboardingWriteServer(t *testing.T, want func(r *http.Request, body string)) (*HTTPRegistryClient, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("missing admin credential on %s %s", r.Method, r.URL.Path)
		}
		data, _ := io.ReadAll(r.Body)
		want(r, string(data))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/org/governance-domain/verification" {
			_, _ = w.Write([]byte(`{"domain":"gov.example","state":"verified","verification_token":"tok123","verification_strategy":"dns","gate_authorized":true}`))
			return
		}
		_, _ = w.Write([]byte(onboardingViewJSON))
	}))
	t.Cleanup(server.Close)
	client, err := NewRegistryClientWithOptions(server.URL, WithRegistryHTTPClient(server.Client()), WithAuthToken("token"))
	if err != nil {
		t.Fatal(err)
	}
	return client, &calls
}

func TestHTTPRegistryClient_SetGovernanceDomainSendsDomainAndReturnsTXT(t *testing.T) {
	client, calls := onboardingWriteServer(t, func(r *http.Request, body string) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/org/governance-domain" || body != `{"domain":"gov.example"}` {
			t.Errorf("unexpected request: %s %s %s", r.Method, r.URL.Path, body)
		}
	})
	view, err := client.SetGovernanceDomain(context.Background(), "gov.example")
	if err != nil || calls.Load() != 1 {
		t.Fatalf("set: %v calls=%d", err, calls.Load())
	}
	name, value, ok := view.GI.TXTRecord()
	if !ok || name != "_workos-challenge.gov.example" || value != "verification_token=tok123" {
		t.Fatalf("txt: %q %q %v", name, value, ok)
	}
	if view.LifecycleState != "onboarding" || view.EK.CNAMEHost != "dnsid.gov.example" || view.EK.ExpectedTarget != "ek.registry.example" ||
		view.EntityKey.Reason != "gi_unverified" || !view.GovernanceDomainEditable || view.GI.GateReason != "not_verified" {
		t.Fatalf("view: %#v", view)
	}
}

func TestHTTPRegistryClient_SetGovernanceDomainRejectsBlankWithoutRequest(t *testing.T) {
	client, calls := onboardingWriteServer(t, func(*http.Request, string) {})
	for _, domain := range []string{"", "  ", " gov.example", "gov.example\n"} {
		var arg *ArgumentError
		if _, err := client.SetGovernanceDomain(context.Background(), domain); !errors.As(err, &arg) {
			t.Fatalf("%q: expected argument error, got %v", domain, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("sent %d requests for invalid domains", calls.Load())
	}
}

func TestHTTPRegistryClient_OnboardingChecksUseTheirEndpoints(t *testing.T) {
	var got []string
	client, _ := onboardingWriteServer(t, func(r *http.Request, body string) {
		got = append(got, r.Method+" "+r.URL.Path+" "+body)
	})
	ctx := context.Background()
	verification, err := client.GetGovernanceDomainVerification(ctx)
	if err != nil || !verification.GateAuthorized || verification.State != "verified" {
		t.Fatalf("verification: %#v %v", verification, err)
	}
	if _, err := client.RestartGovernanceDomainVerification(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckEKDelegation(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /api/v1/org/governance-domain/verification ",
		"POST /api/v1/org/governance-domain/verification ",
		"POST /api/v1/org/ek-delegation/check ",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("requests:\n got %q\nwant %q", got, want)
	}
}

func TestHTTPRegistryClient_GetGovernanceDomainVerificationConflict(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"CONFLICT","message":"select a governance domain before checking verification"}`))
	}))
	defer server.Close()
	client, err := NewRegistryClientWithOptions(server.URL, WithRegistryHTTPClient(server.Client()), WithAuthToken("token"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.GetGovernanceDomainVerification(context.Background())
	var api *RegistryAPIError
	if !errors.As(err, &api) || api.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 registry error, got %v", err)
	}
}

func TestOrganizationGovernanceDomainVerification_TXTRecord(t *testing.T) {
	for _, test := range []struct {
		in        *OrganizationGovernanceDomainVerification
		name, val string
		ok        bool
	}{
		{in: nil},
		{in: &OrganizationGovernanceDomainVerification{Domain: "gov.example"}},
		{in: &OrganizationGovernanceDomainVerification{VerificationToken: "t"}},
		{in: &OrganizationGovernanceDomainVerification{Domain: "gov.example", VerificationToken: "t"}, name: "gov.example", val: "verification_token=t", ok: true},
		{in: &OrganizationGovernanceDomainVerification{Domain: "gov.example", VerificationToken: "t", VerificationPrefix: "_p"}, name: "_p.gov.example", val: "verification_token=t", ok: true},
	} {
		name, val, ok := test.in.TXTRecord()
		if name != test.name || val != test.val || ok != test.ok {
			t.Fatalf("%#v: got %q %q %v", test.in, name, val, ok)
		}
	}
}

func TestIsEKDelegationPending(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/org/ek-delegation/check" {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"CONFLICT","message":"CNAME delegation: cname_missing"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"FORBIDDEN","message":"org admin required"}`))
	}))
	defer server.Close()
	client, err := NewRegistryClientWithOptions(server.URL, WithRegistryHTTPClient(server.Client()), WithAuthToken("token"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CheckEKDelegation(context.Background())
	if !IsEKDelegationPending(err) {
		t.Fatalf("409 should be pending, got %v", err)
	}
	_, err = client.RestartGovernanceDomainVerification(context.Background())
	if err == nil || IsEKDelegationPending(err) {
		t.Fatalf("403 must not be pending, got %v", err)
	}
	if IsEKDelegationPending(nil) || IsEKDelegationPending(errors.New("dial tcp: refused")) {
		t.Fatal("nil and transport errors are not pending")
	}
}
