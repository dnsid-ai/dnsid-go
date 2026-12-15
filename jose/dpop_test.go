package jose

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/joseutil"
)

const proofURI = "https://example.org/resource"

func acceptProof(context.Context, string, time.Time) (bool, error) { return true, nil }

func TestDPoP_IndependentVectors(t *testing.T) {
	// Node crypto, IEEE P1363 signatures, synctest epoch.
	data, err := os.ReadFile("../testdata/dpop.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ Alg, Token, JKT, Input, Signature string }
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors) != 2 {
		t.Fatalf("invalid vectors: %v", err)
	}
	for _, v := range vectors {
		t.Run(v.Alg, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := http.Header{}
				h.Set("DPoP", v.Input+"."+v.Signature)
				h.Set("Authorization", "dpOp   "+v.Token)
				calls := 0
				o := VerifyDPoPProofOptions{Purpose: DPoPProtectedResource, Method: http.MethodGet, URI: proofURI, Headers: h, CheckAndRecord: acceptProof,
					ValidateToken: func(_ context.Context, token string) (DPoPTokenEvidence, error) {
						calls++
						if token != v.Token {
							t.Fatal("token changed")
						}
						return DPoPTokenEvidence{v.JKT, time.Now().Add(time.Hour)}, nil
					}}
				p, err := VerifyDPoPProof(t.Context(), o)
				if err != nil {
					t.Fatal(err)
				}
				if p.JKT != v.JKT || p.Header["alg"] != v.Alg {
					t.Fatal("wrong proof key")
				}
				for _, auth := range []string{"", "Bearer " + v.Token, "DPoP\t" + v.Token, "DPoP other", "DPoP token, DPoP other", "DPoP a=b"} {
					h.Set("Authorization", auth)
					if _, err := VerifyDPoPProof(t.Context(), o); err == nil {
						t.Fatal("accepted malformed or mismatched credential")
					}
				}
				h.Set("Authorization", "DPoP "+v.Token)
				time.Sleep(120 * time.Second)
				if _, err := VerifyDPoPProof(t.Context(), o); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Nanosecond)
				if _, err := VerifyDPoPProof(t.Context(), o); err == nil || calls != 2 {
					t.Fatal("expired proof reached token validation")
				}
			})
		})
	}
}

func proofPair(t *testing.T, kp dnsid.KeyProvider) (CreateDPoPProofOptions, VerifyDPoPProofOptions) {
	t.Helper()
	o := CreateDPoPProofOptions{Purpose: DPoPStandalone, Method: http.MethodGet, URI: proofURI, Signer: DPoPSigner{KeyProvider: kp}}
	p, err := CreateDPoPProof(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("DPoP", p.Compact)
	return o, VerifyDPoPProofOptions{Purpose: o.Purpose, Method: o.Method, URI: o.URI, Headers: h, CheckAndRecord: acceptProof}
}

func TestDPoP_ReplayRace(t *testing.T) {
	for _, kp := range []dnsid.KeyProvider{dnsid.GenerateEd25519KeyProvider(), dnsid.GenerateES256KeyProvider()} {
		_, o := proofPair(t, kp)
		var seen sync.Map
		o.CheckAndRecord = func(_ context.Context, key string, end time.Time) (bool, error) {
			_, loaded := seen.LoadOrStore(key, end)
			return !loaded, nil
		}
		var wg sync.WaitGroup
		var successes atomic.Int32
		for range 12 {
			wg.Go(func() {
				p, err := VerifyDPoPProof(t.Context(), o)
				if err != nil {
					return
				}
				successes.Add(1)
				issued, _ := joseutil.NumericDate(p.Claims["iat"])
				end, _ := seen.Load(p.JKT + ":" + p.Claims["jti"].(string))
				if end != issued.Add(125*time.Second) || p.JKT != kp.ListKeyIds()[0] || hasField(p.JWK, "kid") || len(p.Header) != 3 {
					t.Error("wrong retention, key or header")
				}
			})
		}
		wg.Wait()
		if successes.Load() != 1 {
			t.Fatalf("accepted %d times", successes.Load())
		}
	}
}

func TestDPoP_ProofValidation(t *testing.T) {
	kp := dnsid.GenerateEd25519KeyProvider()
	_, o := proofPair(t, kp)
	compact := o.Headers.Get("DPoP")
	_, header, payload, _ := joseutil.Compact(compact)
	o.CheckAndRecord = func(context.Context, string, time.Time) (bool, error) {
		t.Fatal("invalid proof consumed replay state")
		return false, nil
	}
	reject := func(s string) {
		t.Helper()
		o.Headers.Set("DPoP", s)
		if _, err := VerifyDPoPProof(t.Context(), o); err == nil {
			t.Fatal("invalid proof accepted")
		}
	}
	for _, s := range []string{"", compact + "=", compact + ", " + compact, strings.Repeat("x", 8193), compact[:len(compact)-86] + strings.Repeat("A", 86)} {
		reject(s)
	}
	for _, name := range []string{"DPoP", "Authorization"} {
		o.Headers[name] = []string{""}
		reject(compact)
		delete(o.Headers, name)
	}
	o.Method = "get"
	reject(compact)
	o.Method = http.MethodGet
	o.URI += "/"
	reject(compact)
	o.URI = proofURI
	o.ExpectedNonce = "required"
	reject(compact)
	o.ExpectedNonce = ""
	o.Policy.MaxProofBytes = len(compact) - 1
	reject(compact)
	o.Policy.MaxProofBytes = len(compact)
	o.Policy.Algorithms = []dnsid.JoseAlg{dnsid.JoseAlgES256}
	reject(compact)
	o.Policy = DPoPPolicy{}
	for _, tc := range []struct {
		object, name string
		value        any
	}{
		{"header", "alg", "none"}, {"header", "alg", "ES256"}, {"header", "typ", "JWT"}, {"header", "b64", true}, {"header", "crit", nil},
		{"key", "d", nil}, {"key", "k", "private"}, {"key", "use", "enc"}, {"key", "key_ops", []string{"sign"}}, {"key", "alg", "ES256"}, {"key", "x", "AAAA"},
		{"claims", "iat", true}, {"claims", "iat", "123"}, {"claims", "iat", 1}, {"claims", "jti", strings.Repeat("é", 65)}, {"claims", "nonce", nil}, {"claims", "ath", ""}, {"claims", "htu", proofURI + "?q"}, {"claims", "htm", nil},
	} {
		t.Run(tc.object+"/"+tc.name, func(t *testing.T) {
			p, _ := decodeDPoP(header, payload)
			m := map[string]map[string]any{"header": p.Header, "key": p.JWK, "claims": p.Claims}
			m[tc.object][tc.name] = tc.value
			h, _ := json.Marshal(p.Header)
			b, _ := json.Marshal(p.Claims)
			reject(signDPoPParts(t, kp, h, b))
		})
	}
	reject(signDPoPParts(t, kp, header, append([]byte(`{"htm":"GET",`), payload[1:]...)))
	o.CheckAndRecord = nil
	reject(compact)
}

func signDPoPParts(t *testing.T, kp dnsid.KeyProvider, h, b []byte) string {
	t.Helper()
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(b)
	sig, err := kp.Sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc.EncodeToString(sig.Signature)
}

func TestDPoP_ProfileChecksAndRotation(t *testing.T) {
	kp := dnsid.GenerateES256KeyProvider()
	o, v := proofPair(t, kp)
	o.URI = "HTTPS://EXAMPLE.ORG:443/a/../%72esource?x#f"
	o.Signer.Policy = DPoPPolicy{RawPath: true, AllowedHeaders: []string{"x5c"}, AllowedClaims: []string{"digest", "ath"}, BeforeSignature: func(_ context.Context, p DPoPProof) (time.Time, error) {
		if len(p.Header) != 4 || len(p.JWK) != 4 || p.Claims["digest"] != "ok" || p.Claims["htu"] != "https://example.org/a/../%72esource" {
			return time.Time{}, errors.New("profile mismatch")
		}
		p.JWK["x"] = "changed"
		p.Claims["digest"] = "changed"
		return time.Time{}, nil
	}}
	o.Signer.ExtraHeaders = map[string]any{"x5c": []string{"leaf"}}
	o.Signer.ExtraClaims = map[string]any{"digest": "ok", "ath": "bad"}
	if _, err := CreateDPoPProof(t.Context(), o); err == nil {
		t.Fatal("reserved extension")
	}
	delete(o.Signer.ExtraClaims, "ath")
	p, err := CreateDPoPProof(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	v.Headers.Set("DPoP", p.Compact)
	v.Policy = o.Signer.Policy
	committed := false
	v.CheckAndRecord = func(_ context.Context, key string, _ time.Time) (bool, error) {
		committed = true
		return key == "profile-id", nil
	}
	if _, err := VerifyDPoPProof(t.Context(), v); err == nil || committed {
		t.Fatal("raw paths collapsed")
	}
	v.URI = o.URI
	trust := false
	v.Policy.AfterSignature = func(_ context.Context, r DPoPRequestProof) (time.Time, error) {
		if !trust || r.Claims["digest"] != "ok" || r.JKT != p.JKT {
			return time.Time{}, errors.New("untrusted")
		}
		r.Claims["digest"] = "changed"
		return time.Time{}, nil
	}
	v.Policy.ReplayKey = func(_ context.Context, r DPoPRequestProof) (string, error) {
		if r.Claims["digest"] != "ok" {
			t.Fatal("hook mutation leaked")
		}
		return "profile-id", nil
	}
	if _, err := VerifyDPoPProof(t.Context(), v); err == nil || committed {
		t.Fatal("failed trust consumed entry")
	}
	trust = true
	if _, err := VerifyDPoPProof(t.Context(), v); err != nil || !committed {
		t.Fatal(err)
	}
	kid, err := kp.GenerateKey(dnsid.JoseAlgES256)
	if err != nil {
		t.Fatal(err)
	}
	o.Signer.Policy.BeforeSignature = func(context.Context, DPoPProof) (time.Time, error) { return time.Time{}, kp.Activate(kid) }
	if _, err := CreateDPoPProof(t.Context(), o); err == nil {
		t.Fatal("mismatched signer")
	}
	o.Signer.Policy.BeforeSignature = nil
	o.Signer.ExpectedJKT = p.JKT
	if _, err := CreateDPoPProof(t.Context(), o); err == nil {
		t.Fatal("credential silently rebound")
	}
}

func TestDPoP_RefreshBinding(t *testing.T) {
	kp := dnsid.GenerateEd25519KeyProvider()
	original := kp.ListKeyIds()[0]
	o := CreateDPoPProofOptions{Purpose: DPoPTokenEndpoint, Method: http.MethodPost, URI: proofURI, Nonce: "issued"}
	h := http.Header{}
	h.Set("Authorization", "Basic YTpi")
	v := VerifyDPoPProofOptions{Purpose: o.Purpose, Method: o.Method, URI: o.URI, Headers: h, CheckAndRecord: acceptProof}
	v.ValidateNonce = func(_ context.Context, n string) (time.Time, error) {
		if n != "issued" {
			return time.Time{}, errors.New("stale nonce")
		}
		return time.Now().Add(time.Minute), nil
	}
	v.Policy.AfterSignature = func(_ context.Context, p DPoPRequestProof) (time.Time, error) {
		if p.JKT != original {
			return time.Time{}, errors.New("refresh key mismatch")
		}
		return time.Time{}, nil
	}
	if _, err := VerifyDPoPProof(t.Context(), v); err == nil {
		t.Fatal("missing proof")
	}
	var previous string
	for _, provider := range []dnsid.KeyProvider{kp, kp, dnsid.GenerateEd25519KeyProvider()} {
		o.Signer.KeyProvider = provider
		proof, err := CreateDPoPProof(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		if proof.Compact == previous {
			t.Fatal("reused proof")
		}
		previous = proof.Compact
		h.Set("DPoP", proof.Compact)
		if _, err := VerifyDPoPProof(t.Context(), v); (err == nil) != (provider == kp) {
			t.Fatalf("refresh binding: %v", err)
		}
	}
}

func TestDPoP_SizeAndSkewBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kp := dnsid.GenerateEd25519KeyProvider()
		_, o := proofPair(t, kp)
		_, header, payload, _ := joseutil.Compact(o.Headers.Get("DPoP"))
		p, _ := decodeDPoP(header, payload)
		p.Claims["iat"] = time.Now().Unix() + 30
		p.Claims["jti"] = strings.Repeat("é", 64)
		payload, _ = json.Marshal(p.Claims)
		// JSON whitespace changes the compact size without changing the claims.
		enc := base64.RawURLEncoding
		for enc.EncodedLen(len(header))%4 != 0 {
			header = append(header, ' ')
		}
		payloadSize := (8192 - 88 - enc.EncodedLen(len(header))) * 3 / 4
		payload = append(payload, strings.Repeat(" ", payloadSize-len(payload))...)
		compact := signDPoPParts(t, kp, header, payload)
		if len(compact) != 8192 {
			t.Fatal(len(compact))
		}
		o.Headers.Set("DPoP", compact)
		if _, err := VerifyDPoPProof(t.Context(), o); err != nil {
			t.Fatal(err)
		}
		zero := time.Duration(0)
		o.Policy.FutureSkew = &zero
		if _, err := VerifyDPoPProof(t.Context(), o); err == nil {
			t.Fatal("zero skew ignored")
		}
		o.Policy.FutureSkew = nil
		o.Headers.Set("DPoP", signDPoPParts(t, kp, header, append(payload, ' ')))
		if _, err := VerifyDPoPProof(t.Context(), o); err == nil {
			t.Fatal("oversized proof")
		}
	})
}

func TestDPoP_Deadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, o := proofPair(t, dnsid.GenerateEd25519KeyProvider())
		zero := time.Duration(0)
		o.Policy.ReplayGrace = &zero
		o.Policy.FutureSkew = &zero
		now := time.Now()
		o.Policy.AfterSignature = func(context.Context, DPoPRequestProof) (time.Time, error) { return now.Add(time.Second), nil }
		stored := false
		o.CheckAndRecord = func(_ context.Context, _ string, until time.Time) (bool, error) {
			stored = true
			if !until.Equal(now.Add(120 * time.Second)) {
				t.Fatal("zero grace ignored")
			}
			time.Sleep(time.Second)
			return true, nil
		}
		if _, err := VerifyDPoPProof(t.Context(), o); err == nil || !stored {
			t.Fatal("expired evidence accepted after store")
		}
		o.Policy.AfterSignature = nil
		o.CheckAndRecord = func(context.Context, string, time.Time) (bool, error) { return true, errors.New("unavailable") }
		if _, err := VerifyDPoPProof(t.Context(), o); err == nil {
			t.Fatal("store failure ignored")
		}
	})
}

func TestDPoP_Target(t *testing.T) {
	for input, want := range map[string]string{"HTTPS://EXAMPLE.ORG:443": "https://example.org/", "https://Example.org/a/../%72esource?x=1#f": proofURI, "https://a/B%2fc//%7e": "https://a/B%2Fc//~", "https://[::1]:8443/a": "https://[::1]:8443/a"} {
		if got, err := dpopTarget(input, false); err != nil || got != want {
			t.Errorf("%s: %q %v", input, got, err)
		}
	}
	for _, input := range []string{"http://example.org", "/path", "https://user@example.org", "https://example.org:65536", "https://example.org/%xx", "https://example.org/\\x"} {
		if _, err := dpopTarget(input, false); err == nil {
			t.Error(input)
		}
	}
}

func TestDPoP_Resource(t *testing.T) {
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, proofURI, nil)
	h := http.Header{}
	h.Set("WWW-Authenticate", `Bearer realm="foo, DPoP error=bad", DPoP error="use_dpop_nonce", algs="EdDSA"`)
	h.Set("DPoP-Nonce", "issued")
	resp := &http.Response{Request: req, StatusCode: http.StatusUnauthorized, Header: h}
	state, err := ReadDPoPResourceResponse(resp, nil)
	if err != nil || state.Error != "use_dpop_nonce" || state.Nonce != "issued" || len(state.Algorithms) != 1 {
		t.Fatal(err)
	}
	kp := dnsid.GenerateEd25519KeyProvider()
	s := DPoPSigner{KeyProvider: kp, ExpectedJKT: kp.ListKeyIds()[0]}
	for _, name := range []string{"authorization", "DPOP"} {
		req.Header[name] = nil
		if _, err := AttachDPoPProof(req, s, "token", state); err == nil {
			t.Fatal("overwrote credentials")
		}
		delete(req.Header, name)
	}
	signed, err := AttachDPoPProof(req, s, "token", state)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Header) != 0 || signed.Header.Get("Authorization") != "DPoP token" {
		t.Fatal("bad request headers")
	}
	evidence := DPoPTokenEvidence{JKT: "other", ValidUntil: time.Now().Add(time.Minute)}
	v := VerifyDPoPProofOptions{Purpose: DPoPProtectedResource, Method: req.Method, URI: proofURI, Headers: signed.Header, ExpectedNonce: state.Nonce, CheckAndRecord: acceptProof, ValidateToken: func(context.Context, string) (DPoPTokenEvidence, error) { return evidence, nil }}
	if _, err := VerifyDPoPProof(t.Context(), v); err == nil {
		t.Fatal("unbound token")
	}
	evidence.JKT = s.ExpectedJKT
	if _, err := VerifyDPoPProof(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	evidence.ValidUntil = time.Now()
	if _, err := VerifyDPoPProof(t.Context(), v); err == nil {
		t.Fatal("expired evidence")
	}
	resp.StatusCode = http.StatusOK
	h.Set("DPoP-Nonce", "next")
	state, err = ReadDPoPResourceResponse(resp, state)
	if err != nil || state.Nonce != "next" {
		t.Fatal(err)
	}
	h.Add("DPoP-Nonce", "duplicate")
	if _, err := ReadDPoPResourceResponse(resp, state); err == nil {
		t.Fatal("duplicate nonce")
	}
	req.URL.Host = "other.org"
	req.Host = req.URL.Host
	if _, err := AttachDPoPProof(req, s, "token", state); err == nil {
		t.Fatal("nonce sent to wrong origin")
	}
}
