package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/jose"
)

func TestExchangeOIDCToken_DPoP(t *testing.T) {
	kp := dnsid.GenerateES256KeyProvider()
	var requests atomic.Int32
	var firstProof string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(DiscoveryDocument{Issuer: issuer, TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/jwks", DPoPSigningAlgValuesSupported: json.RawMessage(`["ES256"]`)})
		case "/token":
			n := requests.Add(1)
			if r.FormValue("grant_type") != grantJWTBearer || r.FormValue("assertion") == "" || r.FormValue("audience") != "api" {
				t.Error("lost grant")
			}
			nonce := ""
			if n > 1 {
				nonce = "retry"
			}
			p, err := jose.VerifyDPoPProof(r.Context(), jose.VerifyDPoPProofOptions{Purpose: jose.DPoPTokenEndpoint, Method: r.Method, URI: issuer + r.URL.Path, Headers: r.Header, ExpectedNonce: nonce, CheckAndRecord: func(context.Context, string, time.Time) (bool, error) { return true, nil }})
			if err != nil || p.JKT != kp.ListKeyIds()[0] {
				t.Errorf("wrong proof: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if n == 1 {
				firstProof = r.Header.Get("DPoP")
				w.Header().Set("DPoP-Nonce", "retry")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"use_dpop_nonce"}`)
				return
			}
			if firstProof == r.Header.Get("DPoP") {
				t.Error("reused proof")
			}
			w.Header().Set("DPoP-Nonce", "next")
			fmt.Fprint(w, `{"access_token":"opaque==","token_type":"dPoP"}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer ts.Close()
	p := New(nil, "example.org", dnsid.GenerateEd25519KeyProvider(), Config{})
	p.SetUnsafeHTTPClientForTesting(ts.Client())
	o := OIDCTokenExchangeOptions{Issuer: ts.URL, Audience: "api", DPoP: &OIDCDPoPOptions{Signer: jose.DPoPSigner{KeyProvider: kp}}}
	_, err := p.GetOIDCToken(t.Context(), o)
	var challenge *TokenExchangeError
	if !errors.As(err, &challenge) || challenge.Code != "use_dpop_nonce" || challenge.DPoPNonce == nil || requests.Load() != 1 {
		t.Fatalf("missing challenge: %v", err)
	}
	o.DPoP.Nonce = challenge.DPoPNonce
	o.DPoP.Signer.ExpectedJKT = challenge.DPoPJKT
	tr, err := p.GetOIDCToken(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if tr.AccessToken != "opaque==" || tr.DPoPJKT != kp.ListKeyIds()[0] || tr.DPoPNonce == nil || tr.DPoPNonce.Value != "next" || tr.DPoPNonce.Issuer != ts.URL || requests.Load() != 2 {
		t.Fatal("wrong binding, nonce or request count")
	}
	o.DPoP.Nonce = &DPoPNonce{Issuer: "https://other.example", Value: "wrong"}
	if _, err := p.GetOIDCToken(t.Context(), o); err == nil || requests.Load() != 2 {
		t.Fatal("cross-issuer nonce accepted")
	}
}

func TestExchangeOIDCToken_DPoPRejections(t *testing.T) {
	for _, tc := range []struct {
		name, algs string
		status     int
		body       string
		nonces     int
	}{
		{"unsupported", `["ES256"]`, 0, "", 0}, {"malformed", `["EdDSA",null]`, 0, "", 0}, {"null", `null`, 0, "", 0},
		{"downgrade", "", 200, `{"access_token":"a","token_type":"Bearer"}`, 0},
		{"bad token", "", 200, `{"access_token":"a b","token_type":"DPoP"}`, 0},
		{"missing nonce", "", 400, `{"error":"use_dpop_nonce"}`, 0},
		{"wrong status", "", 401, `{"error":"use_dpop_nonce"}`, 1},
		{"duplicate nonce", "", 200, `{"access_token":"a","token_type":"DPoP"}`, 2},
		{"redirect", "", 307, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issuer := "https://" + r.Host
				if r.URL.Path == "/.well-known/openid-configuration" {
					json.NewEncoder(w).Encode(DiscoveryDocument{Issuer: issuer, TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/jwks", DPoPSigningAlgValuesSupported: json.RawMessage(tc.algs)})
					return
				}
				if tc.status == 0 || r.URL.Path != "/token" {
					t.Error("unexpected token request")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				for range tc.nonces {
					w.Header().Add("DPoP-Nonce", "nonce")
				}
				w.Header().Set("Location", "/redirected")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer ts.Close()
			p := New(nil, "example.org", dnsid.GenerateEd25519KeyProvider(), Config{})
			p.SetUnsafeHTTPClientForTesting(ts.Client())
			_, err := p.ExchangeOIDCToken(t.Context(), OIDCTokenExchangeOptions{Issuer: ts.URL, Audience: "api", DPoP: &OIDCDPoPOptions{Signer: jose.DPoPSigner{KeyProvider: dnsid.GenerateEd25519KeyProvider()}}})
			var challenge *TokenExchangeError
			if err == nil || errors.As(err, &challenge) {
				t.Fatalf("expected validation failure, got %v", err)
			}
		})
	}
}

func TestVerifyOIDCToken_RejectsConfirmation(t *testing.T) {
	const issuer = "https://issuer.example"
	p := New(nil, "", nil, Config{AllowedIssuers: []string{issuer}})
	for _, cnf := range []string{`null`, `{"jkt":"bound"}`} {
		token := b64([]byte(`{"alg":"RS256"}`)) + "." + b64([]byte(`{"cnf":`+cnf+`}`)) + ".AA"
		_, err := p.VerifyOIDCToken(t.Context(), token, VerifyOIDCTokenOptions{Issuer: issuer, Audience: "api"})
		if err == nil || err.Error() != "dnsid: cnf requires proof of possession" {
			t.Fatalf("unexpected result: %v", err)
		}
	}
}
