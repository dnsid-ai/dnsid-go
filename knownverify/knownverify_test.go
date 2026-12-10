package knownverify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/httpsig"
	"github.com/dnsid-ai/dnsid-go/knownverify"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type stubResolver struct {
	fn func(ctx context.Context, domain string) (*dnsid.VerifiedDomain, error)
}

func (s stubResolver) VerifyDomain(ctx context.Context, domain string) (*dnsid.VerifiedDomain, error) {
	return s.fn(ctx, domain)
}

type stubOptionsResolver struct {
	stubResolver
	optsFn func(ctx context.Context, domain string, opts dnsid.VerifyDomainOpts) (*dnsid.VerifiedDomain, error)
}

func (s stubOptionsResolver) VerifyDomainWithOptions(ctx context.Context, domain string, opts dnsid.VerifyDomainOpts) (*dnsid.VerifiedDomain, error) {
	return s.optsFn(ctx, domain, opts)
}

type stubHTTPVerifier struct {
	called atomic.Int64
	fn     func(ctx context.Context, req *http.Request) (*dnsid.VerifiedDomain, error)
}

func (s *stubHTTPVerifier) VerifyHTTPRequest(ctx context.Context, req *http.Request) (*dnsid.VerifiedDomain, error) {
	s.called.Add(1)
	return s.fn(ctx, req)
}

type switchableDNSResolver struct {
	mu      sync.RWMutex
	records map[string][]dnsid.TXTRecordRData
	state   dnsid.DNSSECState
	err     error
}

func (r *switchableDNSResolver) FetchTXT(_ context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.err != nil {
		return nil, r.state, r.err
	}
	return r.records[name], r.state, nil
}

type fixtureHTTPSFetcher map[string]json.RawMessage

func (f fixtureHTTPSFetcher) FetchJSON(_ context.Context, rawURL string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	body, ok := f[rawURL]
	if !ok {
		return nil, nil, dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "missing fixture", nil)
	}
	return body, nil, nil
}

type acceptAllLogReader struct {
	dnsidlog.NoopLogReader
}

func (acceptAllLogReader) VerifyBilateralBinding(context.Context, dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	return dnsidlog.BilateralBinding{InitialOperationalThumbprint: "op-thumb"}, nil
}

func (acceptAllLogReader) VerifyOperationalContinuity(context.Context, string, string, string) error {
	return nil
}

type publishedFixture struct {
	txtValue string
	fetcher  fixtureHTTPSFetcher
	logs     *dnsidlog.LogRegistry
	opKey    *dnsid.LocalKeyProvider
	opKID    string
}

func buildRealPublishedDomainFixture(t *testing.T, domain string, flags ...string) publishedFixture {
	t.Helper()
	entityPub, entityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opPub, opPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opKID := "ku-1"
	jwksFor := func(kid string, pub ed25519.PublicKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"kid": kid,
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	gi := "example.com"
	ekURL := "https://" + gi + "/.well-known/dnsid-ek.json"
	kuURL := "https://" + domain + "/.well-known/jwks.json"
	suURL := "https://" + domain + "/status"
	lr := "c2sp-tlog:public:https://log.example.com#stream-1"

	rec := &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: gi,
		EntityKeyURI: ekURL,
		KeyURI:       kuURL,
		LogRef:       lr,
		StatusURI:    suURL,
		Flags:        flags,
	}
	sig := ed25519.Sign(entityPriv, rec.CanonicalContent())
	signed := rec.WithSignature(base64.RawURLEncoding.EncodeToString(sig))

	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register("c2sp-tlog", func(string) dnsidlog.LogReader {
		return acceptAllLogReader{}
	}); err != nil {
		t.Fatal(err)
	}
	fetcher := fixtureHTTPSFetcher{
		ekURL: jwksFor("ek-1", entityPub),
		kuURL: jwksFor(opKID, opPub),
		suURL: json.RawMessage(`{"state":"ACTIVE","lastTransitionAt":"2026-04-01T00:00:00Z"}`),
	}
	opKey := newTestKeyProvider(t, opKID, opPriv)
	return publishedFixture{
		txtValue: signed.Serialize(),
		fetcher:  fetcher,
		logs:     logs,
		opKey:    opKey,
		opKID:    opKID,
	}
}

func newTestKeyProvider(t *testing.T, kid string, priv ed25519.PrivateKey) *dnsid.LocalKeyProvider {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	raw, err := json.Marshal(map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"alg": "EdDSA",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(pub),
		"d":   base64.RawURLEncoding.EncodeToString(priv.Seed()),
	})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), kid+".json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := dnsid.NewLocalKeyProvider(p)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestNew_ValidationAndConfigSnapshot(t *testing.T) {
	t.Run("nil resolver rejected with ArgumentError", func(t *testing.T) {
		v, err := knownverify.New(nil, knownverify.Config{})
		var argErr *dnsid.ArgumentError
		if v != nil || !errors.As(err, &argErr) {
			t.Fatalf("New(nil) = (%v, %v), want *ArgumentError", v, err)
		}
	})

	t.Run("invalid gate modes rejected with ArgumentError", func(t *testing.T) {
		for _, mode := range []knownverify.GateMode{"permissive", "STRICT", "OPTIONAL", " strict "} {
			v, err := knownverify.New(stubResolver{}, knownverify.Config{Mode: mode})
			var argErr *dnsid.ArgumentError
			if v != nil || !errors.As(err, &argErr) {
				t.Fatalf("New(%q) = (%v, %v), want *ArgumentError", mode, v, err)
			}
		}
	})

	t.Run("empty mode defaults to GateModeStrict", func(t *testing.T) {
		v, err := knownverify.New(stubResolver{}, knownverify.Config{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if v.Mode() != knownverify.GateModeStrict {
			t.Fatalf("Mode() = %q, want %q", v.Mode(), knownverify.GateModeStrict)
		}
	})

	t.Run("mutating caller Config after New does not change verifier behavior", func(t *testing.T) {
		cfg := knownverify.Config{Mode: knownverify.GateModeStrict}
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "no record", nil)
		}}
		v, err := knownverify.New(resolver, cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cfg.Mode = knownverify.GateModeOptional
		cfg.OnUnregistered = func(knownverify.UnregisteredEvent) {
			t.Error("mutated OnUnregistered must not run")
		}
		out, err := v.VerifyDomain(context.Background(), "agent.example.com")
		if out != nil || !errors.Is(err, knownverify.ErrUnregistered) {
			t.Fatalf("VerifyDomain = (%v, %v), want ErrUnregistered", out, err)
		}
	})
}

func TestUnregisteredError_MethodsAndNilSafety(t *testing.T) {
	// Sentinel Error() omits empty parens and includes permanent RegistrationURL.
	if got := knownverify.ErrUnregistered.Error(); got != "knownverify: caller is UNREGISTERED; register at "+knownverify.RegistrationURL {
		t.Fatalf("ErrUnregistered.Error() = %q", got)
	}
	if knownverify.ErrUnregistered.RegistrationURL() != knownverify.RegistrationURL {
		t.Fatalf("ErrUnregistered.RegistrationURL() = %q", knownverify.ErrUnregistered.RegistrationURL())
	}
	if knownverify.ErrUnregistered.Transient() {
		t.Fatal("ErrUnregistered.Transient() = true, want false")
	}

	var nilErr *knownverify.UnregisteredError
	if nilErr.Error() != "<nil>" || nilErr.RegistrationURL() != "" || nilErr.Reason() != "" ||
		nilErr.Subject() != "" || nilErr.Unwrap() != nil || nilErr.Transient() || nilErr.Is(knownverify.ErrUnregistered) {
		t.Fatal("nil *UnregisteredError methods did not return safe zero values")
	}

	// Nil and zero-value Verifier fail closed with ArgumentError.
	var nilVerifier *knownverify.Verifier
	if nilVerifier.Mode() != "" {
		t.Fatalf("nil Verifier.Mode() = %q, want empty", nilVerifier.Mode())
	}
	for _, call := range []func(*knownverify.Verifier) (*knownverify.Outcome, error){
		func(v *knownverify.Verifier) (*knownverify.Outcome, error) {
			return v.VerifyDomain(context.Background(), "agent.example.com")
		},
		func(v *knownverify.Verifier) (*knownverify.Outcome, error) {
			return v.VerifyDomainWithOptions(context.Background(), "agent.example.com", dnsid.VerifyDomainOpts{})
		},
		func(v *knownverify.Verifier) (*knownverify.Outcome, error) {
			return v.VerifyHTTPRequest(context.Background(), httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil))
		},
	} {
		for _, target := range []*knownverify.Verifier{nilVerifier, {}} {
			var argErr *dnsid.ArgumentError
			if out, err := call(target); out != nil || !errors.As(err, &argErr) {
				t.Fatalf("uninitialized verifier returned (%v, %v), want *ArgumentError", out, err)
			}
		}
	}

	// Verify UnregisteredError.Error() with subject+reason vs reason-only and Is() mismatch behavior.
	resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
		return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "nx", nil)
	}}
	kv, err := knownverify.New(resolver, knownverify.Config{
		Mode:         knownverify.GateModeStrict,
		HTTPVerifier: &stubHTTPVerifier{},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, domErr := kv.VerifyDomain(context.Background(), "agent.example.com")
	if !strings.Contains(domErr.Error(), `"agent.example.com"`) || !strings.Contains(domErr.Error(), string(knownverify.ReasonRecordNotFound)) || !strings.Contains(domErr.Error(), knownverify.RegistrationURL) {
		t.Fatalf("unexpected domain UnregisteredError.Error(): %q", domErr.Error())
	}
	_, httpErr := kv.VerifyHTTPRequest(context.Background(), httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil))
	if !strings.Contains(httpErr.Error(), string(knownverify.ReasonMissingHTTPSignature)) || !strings.Contains(httpErr.Error(), knownverify.RegistrationURL) {
		t.Fatalf("unexpected HTTP UnregisteredError.Error(): %q", httpErr.Error())
	}
	if errors.Is(domErr, httpErr) {
		t.Fatal("domain UnregisteredError must not match HTTP UnregisteredError with different reason")
	}
	if knownverify.ErrUnregistered.Is(domErr) {
		t.Fatal("sentinel ErrUnregistered must not match a specific UnregisteredError with non-empty reason/subject")
	}
	if errors.Is(domErr, errors.New("unrelated")) {
		t.Fatal("UnregisteredError must not match unrelated error")
	}
}

func TestVerifyDomain_StrictAndOptionalClassification(t *testing.T) {
	t.Run("verified domain succeeds in both modes without invoking observer", func(t *testing.T) {
		wantVD := &dnsid.VerifiedDomain{}
		var gotCtx context.Context
		resolver := stubResolver{fn: func(ctx context.Context, _ string) (*dnsid.VerifiedDomain, error) {
			gotCtx = ctx
			return wantVD, nil
		}}
		type ctxKey struct{}
		wantCtx := context.WithValue(context.Background(), ctxKey{}, "trace-1")
		for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
			calls := 0
			v, err := knownverify.New(resolver, knownverify.Config{
				Mode:           mode,
				OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
			})
			if err != nil {
				t.Fatalf("New(%s): %v", mode, err)
			}
			out, err := v.VerifyDomain(wantCtx, "agent.example.com")
			if err != nil {
				t.Fatalf("mode %s: unexpected error: %v", mode, err)
			}
			if gotCtx != wantCtx {
				t.Fatalf("mode %s: caller ctx was not forwarded unchanged", mode)
			}
			if out.Status != knownverify.StatusVerified || !out.Allowed || out.VerifiedDomain != wantVD ||
				out.RegistrationURL != "" || out.Reason != "" || out.Subject != "" {
				t.Fatalf("mode %s: got %+v", mode, out)
			}
			if calls != 0 {
				t.Fatalf("mode %s: observer calls = %d, want 0", mode, calls)
			}
		}
	})

	t.Run("nil VerifiedDomain with nil error fails closed", func(t *testing.T) {
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, nil
		}}
		v, err := knownverify.New(resolver, knownverify.Config{Mode: knownverify.GateModeOptional})
		if err != nil {
			t.Fatal(err)
		}
		var ve *dnsid.VerificationError
		if out, err := v.VerifyDomain(context.Background(), "agent.example.com"); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeRecordInvalid {
			t.Fatalf("got (%v, %v), want VerificationCodeRecordInvalid", out, err)
		}
	})

	t.Run("RecordNotFound in strict mode returns UnregisteredError and invokes observer", func(t *testing.T) {
		underlying := dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "no txt record", nil)
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, underlying
		}}
		var gotEvents []knownverify.UnregisteredEvent
		v, err := knownverify.New(resolver, knownverify.Config{
			Mode:           knownverify.GateModeStrict,
			OnUnregistered: func(ev knownverify.UnregisteredEvent) { gotEvents = append(gotEvents, ev) },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		out, err := v.VerifyDomain(context.Background(), "Missing.Example.COM.")
		if out != nil {
			t.Fatalf("expected nil outcome in strict mode, got %+v", out)
		}
		if !errors.Is(err, knownverify.ErrUnregistered) {
			t.Fatalf("errors.Is(err, ErrUnregistered) = false for %v", err)
		}
		var unreg *knownverify.UnregisteredError
		if !errors.As(err, &unreg) {
			t.Fatalf("errors.As(err, &unreg) = false for %v", err)
		}
		if unreg.RegistrationURL() != knownverify.RegistrationURL ||
			unreg.Reason() != knownverify.ReasonRecordNotFound ||
			unreg.Subject() != "missing.example.com" ||
			unreg.Transient() ||
			!errors.Is(err, underlying) {
			t.Fatalf("unexpected UnregisteredError: url=%q reason=%q subject=%q transient=%v unwrap=%v",
				unreg.RegistrationURL(), unreg.Reason(), unreg.Subject(), unreg.Transient(), unreg.Unwrap())
		}
		if len(gotEvents) != 1 || gotEvents[0] != (knownverify.UnregisteredEvent{
			Subject:         "missing.example.com",
			Reason:          knownverify.ReasonRecordNotFound,
			RegistrationURL: knownverify.RegistrationURL,
			Mode:            knownverify.GateModeStrict,
		}) {
			t.Fatalf("events = %+v", gotEvents)
		}
	})

	t.Run("unnormalizable domain omits Subject rather than logging raw input", func(t *testing.T) {
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "no record", nil)
		}}
		var gotEvent knownverify.UnregisteredEvent
		v, err := knownverify.New(resolver, knownverify.Config{
			Mode:           knownverify.GateModeOptional,
			OnUnregistered: func(ev knownverify.UnregisteredEvent) { gotEvent = ev },
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := v.VerifyDomain(context.Background(), "bad\r\nheader-injection")
		if err != nil {
			t.Fatal(err)
		}
		if out.Subject != "" || gotEvent.Subject != "" {
			t.Fatalf("expected empty subject for invalid domain, got out=%q event=%q", out.Subject, gotEvent.Subject)
		}
	})

	t.Run("non-RecordNotFound errors propagate unchanged in both strict and optional modes", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
		}{
			{"DNSResolution", dnsid.NewVerificationError(dnsid.VerificationCodeDNSResolution, true, "dns timeout", nil)},
			{"DNSSECFailed", dnsid.NewVerificationError(dnsid.VerificationCodeDNSSECFailed, false, "bogus", nil)},
			{"RecordInvalid", dnsid.NewVerificationError(dnsid.VerificationCodeRecordInvalid, false, "bad txt", nil)},
			{"SignatureInvalid", dnsid.NewVerificationError(dnsid.VerificationCodeSignatureInvalid, false, "bad sig", nil)},
			{"KeyNotFound", dnsid.NewVerificationError(dnsid.VerificationCodeKeyNotFound, false, "no kid", nil)},
			{"JWKSUnavailable", dnsid.NewVerificationError(dnsid.VerificationCodeJWKSUnavailable, true, "jwks down", nil)},
			{"StatusUnavailable", dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "status down", nil)},
			{"TLSError", dnsid.NewVerificationError(dnsid.VerificationCodeTLSError, false, "bad cert", nil)},
			{"FetchPolicyDenied", dnsid.NewVerificationError(dnsid.VerificationCodeFetchPolicyDenied, false, "private ip", nil)},
			{"HTTPError", dnsid.NewVerificationError(dnsid.VerificationCodeHTTPError, true, "http 503", nil)},
			{"StatusNotActive_REVOKED", dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "revoked", nil, dnsid.WithAgentState(dnsid.AgentStateRevoked))},
			{"StatusNotActive_RETIRED", dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "retired", nil, dnsid.WithAgentState(dnsid.AgentStateRetired))},
			{"LogError_TerminalState", dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, false, "terminal", nil)},
			{"LogError_ChainContinuity", dnsid.NewVerificationError(dnsid.VerificationCodeChainContinuity, false, "chain", nil)},
			{"KeyAgeExceeded", dnsid.NewVerificationError(dnsid.VerificationCodeKeyAgeExceeded, false, "stale", nil)},
			{"LogError", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "log fail", nil)},
			{"CounterpartyNotAccepted", dnsid.NewVerificationError(dnsid.VerificationCodeCounterpartyNotAccepted, false, "denied", nil)},
			{"ArgumentError", dnsid.NewArgumentError("empty domain", nil)},
			{"ValidationError", &dnsid.ValidationError{Message: "invalid label"}},
			{"ContextCanceled", context.Canceled},
			{"ContextDeadlineExceeded", context.DeadlineExceeded},
			{"RecordNotFoundWrappedWithCanceled", fmt.Errorf("%w: %w", context.Canceled, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "canceled", nil))},
		}
		for _, tc := range cases {
			for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
				t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
					calls := 0
					resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
						return nil, tc.err
					}}
					v, err := knownverify.New(resolver, knownverify.Config{
						Mode:           mode,
						OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
					})
					if err != nil {
						t.Fatal(err)
					}
					out, err := v.VerifyDomain(context.Background(), "agent.example.com")
					if out != nil {
						t.Fatalf("expected nil outcome, got %+v", out)
					}
					if errors.Is(err, knownverify.ErrUnregistered) {
						t.Fatalf("error %s was misclassified as ErrUnregistered", tc.name)
					}
					if !errors.Is(err, tc.err) {
						t.Fatalf("got %v, want %v", err, tc.err)
					}
					var wantVE, gotVE *dnsid.VerificationError
					if errors.As(tc.err, &wantVE) {
						if !errors.As(err, &gotVE) || gotVE != wantVE || gotVE.AgentState() != wantVE.AgentState() || gotVE.Transient() != wantVE.Transient() {
							t.Fatalf("verification error modified: got %+v, want %+v", gotVE, wantVE)
						}
					}
					if calls != 0 {
						t.Fatalf("observer calls = %d, want 0", calls)
					}
				})
			}
		}
	})

	t.Run("panicking OnUnregistered propagates in both strict and optional modes", func(t *testing.T) {
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "nx", nil)
		}}
		for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
			v, err := knownverify.New(resolver, knownverify.Config{
				Mode:           mode,
				OnUnregistered: func(knownverify.UnregisteredEvent) { panic("observer boom") },
			})
			if err != nil {
				t.Fatal(err)
			}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_, _ = v.VerifyDomain(context.Background(), "agent.example.com")
			}()
			if recovered != "observer boom" {
				t.Fatalf("mode %s: panic = %v, want %q", mode, recovered, "observer boom")
			}
		}
	})
}

func TestVerifyDomainWithOptions_ForwardingAndMTLS(t *testing.T) {
	t.Run("forwards exact ctx and VerifyDomainOpts to options-capable resolver", func(t *testing.T) {
		wantVD := &dnsid.VerifiedDomain{}
		wantCert := &x509.Certificate{Raw: []byte("cert")}
		wantOpts := dnsid.VerifyDomainOpts{VerifiedPeerCertificateChains: [][]*x509.Certificate{{wantCert}}}
		var gotOpts dnsid.VerifyDomainOpts
		resolver := stubOptionsResolver{
			optsFn: func(_ context.Context, _ string, opts dnsid.VerifyDomainOpts) (*dnsid.VerifiedDomain, error) {
				gotOpts = opts
				return wantVD, nil
			},
		}
		kv, err := knownverify.New(resolver, knownverify.Config{Mode: knownverify.GateModeStrict})
		if err != nil {
			t.Fatal(err)
		}
		out, err := kv.VerifyDomainWithOptions(context.Background(), "agent.example.com", wantOpts)
		if err != nil || out.Status != knownverify.StatusVerified || out.VerifiedDomain != wantVD {
			t.Fatalf("got (%+v, %v), want VERIFIED", out, err)
		}
		if len(gotOpts.VerifiedPeerCertificateChains) != 1 || gotOpts.VerifiedPeerCertificateChains[0][0] != wantCert {
			t.Fatalf("opts not forwarded: %+v", gotOpts)
		}
	})

	t.Run("RecordNotFound via VerifyDomainWithOptions honors strict and optional modes", func(t *testing.T) {
		resolver := stubOptionsResolver{
			optsFn: func(context.Context, string, dnsid.VerifyDomainOpts) (*dnsid.VerifiedDomain, error) {
				return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "nx", nil)
			},
		}
		strictKV, _ := knownverify.New(resolver, knownverify.Config{Mode: knownverify.GateModeStrict})
		if out, err := strictKV.VerifyDomainWithOptions(context.Background(), "missing.example.com", dnsid.VerifyDomainOpts{}); out != nil || !errors.Is(err, knownverify.ErrUnregistered) {
			t.Fatalf("strict got (%v, %v), want ErrUnregistered", out, err)
		}
		optKV, _ := knownverify.New(resolver, knownverify.Config{Mode: knownverify.GateModeOptional})
		out, err := optKV.VerifyDomainWithOptions(context.Background(), "missing.example.com", dnsid.VerifyDomainOpts{})
		if err != nil || out.Status != knownverify.StatusUnregistered || !out.Allowed || out.RegistrationURL != knownverify.RegistrationURL {
			t.Fatalf("optional got (%+v, %v), want UNREGISTERED allowed", out, err)
		}
	})

	t.Run("real IdentityManager fl=mtls fails closed without peer cert and fallback resolver enforces fl=mtls via dnsid.VerifyIdentity", func(t *testing.T) {
		domain := "mtls.example.com"
		fix := buildRealPublishedDomainFixture(t, domain, string(dnsid.PolicyFlagMTLS))
		dnsRes := &switchableDNSResolver{
			records: map[string][]dnsid.TXTRecordRData{
				"_dnsid." + domain: {{Value: fix.txtValue, TTL: time.Minute}},
			},
			state: dnsid.DNSSECStateUnsigned,
		}
		mgr, err := dnsid.NewVerifier(
			dnsid.WithDNSResolver(dnsRes),
			dnsid.WithHTTPSFetcher(fix.fetcher),
			dnsid.WithLogRegistry(fix.logs),
		)
		if err != nil {
			t.Fatal(err)
		}
		kv, err := knownverify.New(mgr, knownverify.Config{Mode: knownverify.GateModeOptional})
		if err != nil {
			t.Fatal(err)
		}
		var ve *dnsid.VerificationError
		if out, err := kv.VerifyDomainWithOptions(context.Background(), domain, dnsid.VerifyDomainOpts{}); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeTLSError {
			t.Fatalf("real IdentityManager fl=mtls without peer cert: got (%v, %v), want TLSError", out, err)
		}

		// Fallback IdentityResolver without VerifyDomainWithOptions also enforces fl=mtls via dnsid.VerifyIdentity.
		fallback := stubResolver{fn: func(ctx context.Context, d string) (*dnsid.VerifiedDomain, error) {
			return mgr.VerifyDomain(ctx, d)
		}}
		fallbackKV, err := knownverify.New(fallback, knownverify.Config{Mode: knownverify.GateModeOptional})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := fallbackKV.VerifyDomainWithOptions(context.Background(), domain, dnsid.VerifyDomainOpts{}); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeTLSError {
			t.Fatalf("fallback resolver fl=mtls without peer cert: got (%v, %v), want TLSError", out, err)
		}
	})
}

func TestVerifyDomain_RealSDKOutcomesAndNoNegativeCaching(t *testing.T) {
	domain := "agent.example.com"
	fix := buildRealPublishedDomainFixture(t, domain)

	t.Run("NXDOMAIN and NODATA become UNREGISTERED while timeout/SERVFAIL/DNSSEC stay errors", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			mode     dnsid.DNSSECMode
			state    dnsid.DNSSECState
			dnsErr   error
			wantUnrg bool
			wantCode dnsid.VerificationCode
		}{
			{"nodata", dnsid.DNSSECModeAuto, dnsid.DNSSECStateUnsigned, nil, true, dnsid.VerificationCodeRecordNotFound},
			{"nxdomain", dnsid.DNSSECModeAuto, dnsid.DNSSECStateUnsigned, &net.DNSError{IsNotFound: true, Err: "no such host"}, true, dnsid.VerificationCodeRecordNotFound},
			{"timeout", dnsid.DNSSECModeAuto, dnsid.DNSSECStateUnsigned, &net.DNSError{IsTimeout: true, Err: "i/o timeout"}, false, dnsid.VerificationCodeDNSResolution},
			{"servfail", dnsid.DNSSECModeAuto, dnsid.DNSSECStateUnsigned, &net.DNSError{IsTemporary: true, Err: "server misbehaving"}, false, dnsid.VerificationCodeDNSResolution},
			{"dnssec_failed_on_nxdomain", dnsid.DNSSECModeRequired, dnsid.DNSSECStateFailed, &net.DNSError{IsNotFound: true}, false, dnsid.VerificationCodeDNSSECFailed},
			{"dnssec_unsigned_on_nxdomain_under_required", dnsid.DNSSECModeRequired, dnsid.DNSSECStateUnsigned, &net.DNSError{IsNotFound: true}, false, dnsid.VerificationCodeDNSSECFailed},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dnsRes := &switchableDNSResolver{state: tc.state, err: tc.dnsErr}
				mgr, err := dnsid.NewIdentityManager(
					dnsid.Config{Verification: dnsid.VerificationConfig{DNSSECMode: tc.mode}},
					nil,
					dnsid.WithDNSResolver(dnsRes),
					dnsid.WithHTTPSFetcher(fix.fetcher),
					dnsid.WithLogRegistry(fix.logs),
				)
				if err != nil {
					t.Fatal(err)
				}
				kv, err := knownverify.New(mgr, knownverify.Config{Mode: knownverify.GateModeStrict})
				if err != nil {
					t.Fatal(err)
				}
				_, err = kv.VerifyDomain(context.Background(), domain)
				if tc.wantUnrg {
					if !errors.Is(err, knownverify.ErrUnregistered) {
						t.Fatalf("got %v, want ErrUnregistered", err)
					}
				} else {
					if errors.Is(err, knownverify.ErrUnregistered) {
						t.Fatalf("got ErrUnregistered for %s", tc.name)
					}
					var ve *dnsid.VerificationError
					if !errors.As(err, &ve) || ve.Code() != tc.wantCode {
						t.Fatalf("got %v, want code %s", err, tc.wantCode)
					}
				}
			})
		}
	})

	t.Run("no negative caching after subsequent publication", func(t *testing.T) {
		dnsRes := &switchableDNSResolver{
			records: map[string][]dnsid.TXTRecordRData{},
			state:   dnsid.DNSSECStateUnsigned,
		}
		mgr, err := dnsid.NewVerifier(
			dnsid.WithDNSResolver(dnsRes),
			dnsid.WithHTTPSFetcher(fix.fetcher),
			dnsid.WithLogRegistry(fix.logs),
		)
		if err != nil {
			t.Fatal(err)
		}
		kv, err := knownverify.New(mgr, knownverify.Config{Mode: knownverify.GateModeStrict})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kv.VerifyDomain(context.Background(), domain); !errors.Is(err, knownverify.ErrUnregistered) {
			t.Fatalf("before publish: got %v, want ErrUnregistered", err)
		}

		dnsRes.mu.Lock()
		dnsRes.records["_dnsid."+domain] = []dnsid.TXTRecordRData{{Value: fix.txtValue, TTL: time.Minute}}
		dnsRes.mu.Unlock()

		out, err := kv.VerifyDomain(context.Background(), domain)
		if err != nil {
			t.Fatalf("after publish: unexpected error: %v", err)
		}
		if out.Status != knownverify.StatusVerified || !out.Allowed || out.VerifiedDomain == nil {
			t.Fatalf("after publish: got %+v", out)
		}
	})
}

func TestVerifyHTTPRequest_UnsignedPartialSignedAndEdgeCases(t *testing.T) {
	t.Run("missing HTTPVerifier or nil request returns ArgumentError", func(t *testing.T) {
		kv, err := knownverify.New(stubResolver{}, knownverify.Config{})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
		var argErr *dnsid.ArgumentError
		if out, err := kv.VerifyHTTPRequest(context.Background(), req); out != nil || !errors.As(err, &argErr) {
			t.Fatalf("missing HTTPVerifier: got (%v, %v), want *ArgumentError", out, err)
		}

		kvWithHTTP, err := knownverify.New(stubResolver{}, knownverify.Config{HTTPVerifier: &stubHTTPVerifier{}})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := kvWithHTTP.VerifyHTTPRequest(context.Background(), nil); out != nil || !errors.As(err, &argErr) {
			t.Fatalf("nil req: got (%v, %v), want *ArgumentError", out, err)
		}
	})

	t.Run("canceled or expired context on unsigned request fails with ctx.Err() even in optional mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			ctx  func() (context.Context, context.CancelFunc)
			want error
		}{
			{
				name: "canceled",
				ctx: func() (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					return ctx, cancel
				},
				want: context.Canceled,
			},
			{
				name: "deadline_exceeded",
				ctx: func() (context.Context, context.CancelFunc) {
					return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				},
				want: context.DeadlineExceeded,
			},
		} {
			for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
				t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
					calls := 0
					httpStub := &stubHTTPVerifier{}
					kv, err := knownverify.New(stubResolver{}, knownverify.Config{
						Mode:           mode,
						HTTPVerifier:   httpStub,
						OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
					})
					if err != nil {
						t.Fatal(err)
					}
					ctx, cancel := tc.ctx()
					defer cancel()
					req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
					out, err := kv.VerifyHTTPRequest(ctx, req)
					if out != nil || !errors.Is(err, tc.want) || errors.Is(err, knownverify.ErrUnregistered) {
						t.Fatalf("got (%v, %v), want %v", out, err, tc.want)
					}
					if calls != 0 || httpStub.called.Load() != 0 {
						t.Fatalf("observer=%d httpStub=%d, want 0/0", calls, httpStub.called.Load())
					}
				})
			}
		}
	})

	t.Run("unsigned, OWS-only, nil-header, and multi-value blank headers become UNREGISTERED without calling HTTPVerifier", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			header http.Header
		}{
			{"empty_headers", http.Header{}},
			{"nil_headers", nil},
			{"ows_only", http.Header{"Signature": {"  \t "}, "Signature-Input": {" "}}},
			{"multi_value_blank", http.Header{"Signature": {"", "  ", "\t"}, "Signature-Input": {"", " "}}},
		} {
			for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
				t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
					httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
						t.Fatal("HTTPVerifier must not be called for unsigned requests")
						return nil, nil
					}}
					var events []knownverify.UnregisteredEvent
					kv, err := knownverify.New(stubResolver{}, knownverify.Config{
						Mode:           mode,
						HTTPVerifier:   httpStub,
						OnUnregistered: func(ev knownverify.UnregisteredEvent) { events = append(events, ev) },
					})
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
					req.Header = tc.header

					out, err := kv.VerifyHTTPRequest(context.Background(), req)
					if httpStub.called.Load() != 0 {
						t.Fatalf("httpStub.called = %d, want 0", httpStub.called.Load())
					}
					if len(events) != 1 || events[0].Reason != knownverify.ReasonMissingHTTPSignature ||
						events[0].RegistrationURL != knownverify.RegistrationURL || events[0].Subject != "" || events[0].Mode != mode {
						t.Fatalf("events = %+v", events)
					}
					if mode == knownverify.GateModeStrict {
						var unreg *knownverify.UnregisteredError
						if out != nil || !errors.As(err, &unreg) || unreg.Reason() != knownverify.ReasonMissingHTTPSignature ||
							unreg.RegistrationURL() != knownverify.RegistrationURL || unreg.Transient() {
							t.Fatalf("strict got (%v, %v)", out, err)
						}
					} else {
						if err != nil || out.Status != knownverify.StatusUnregistered || !out.Allowed ||
							out.Reason != knownverify.ReasonMissingHTTPSignature || out.RegistrationURL != knownverify.RegistrationURL {
							t.Fatalf("optional got (%+v, %v)", out, err)
						}
					}
				})
			}
		}
	})

	t.Run("non-OWS whitespace, non-canonical header keys, oversized blank headers, and partial headers delegate and fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			header http.Header
		}{
			{"non_ows_cr", http.Header{"Signature": {"\r"}}},
			{"non_ows_lf", http.Header{"Signature": {"\n"}}},
			{"non_ows_nbsp", http.Header{"Signature": {"\u00a0"}}},
			{"non_ows_bom", http.Header{"Signature": {"\ufeff"}}},
			{"non_canonical_lowercase_sig", http.Header{"signature": {"sig1=:AAAA:"}}},
			{"non_canonical_mixed_sig_input", http.Header{"signature-input": {`sig1=("@method");keyid="a.example.com#k1"`}}},
			{"partial_ows_signature_with_input", http.Header{"Signature": {"   \t"}, "Signature-Input": {`sig1=("@method");keyid="a.example.com#k1"`}}},
			{"multi_value_blank_and_present", http.Header{"Signature": {"", "sig1=:AAAA:"}}},
			{"oversized_ows_header", http.Header{"Signature": {strings.Repeat(" ", 17<<10)}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wantErr := dnsid.NewVerificationError(dnsid.VerificationCodeMalformedToken, false, "bad headers", nil)
				httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
					return nil, wantErr
				}}
				calls := 0
				kv, err := knownverify.New(stubResolver{}, knownverify.Config{
					Mode:           knownverify.GateModeOptional,
					HTTPVerifier:   httpStub,
					OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
				})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
				req.Header = tc.header
				out, err := kv.VerifyHTTPRequest(context.Background(), req)
				var gotVE *dnsid.VerificationError
				if out != nil || !errors.As(err, &gotVE) || gotVE != wantErr || errors.Is(err, knownverify.ErrUnregistered) {
					t.Fatalf("got (%v, %v), want %v", out, err, wantErr)
				}
				if httpStub.called.Load() != 1 || calls != 0 {
					t.Fatalf("httpStub=%d observer=%d, want 1/0", httpStub.called.Load(), calls)
				}
			})
		}

		// Custom HTTPVerifier erroneously succeeding on partial headers still fails closed.
		badStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
			return &dnsid.VerifiedDomain{}, nil
		}}
		kv, _ := knownverify.New(stubResolver{}, knownverify.Config{Mode: knownverify.GateModeOptional, HTTPVerifier: badStub})
		req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
		req.Header.Set("Signature", "sig1=:AAAA:")
		var ve *dnsid.VerificationError
		if out, err := kv.VerifyHTTPRequest(context.Background(), req); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeMalformedToken {
			t.Fatalf("partial header with buggy stub: got (%v, %v), want MalformedToken", out, err)
		}
	})

	t.Run("real httpsig.Profile E2E: valid signed, RecordNotFound, partial, forged, and multi-signature non-masking", func(t *testing.T) {
		domain := "agent.example.com"
		fix := buildRealPublishedDomainFixture(t, domain)
		dnsRes := &switchableDNSResolver{
			records: map[string][]dnsid.TXTRecordRData{
				"_dnsid." + domain: {{Value: fix.txtValue, TTL: time.Minute}},
			},
			state: dnsid.DNSSECStateUnsigned,
		}
		mgr, err := dnsid.NewVerifier(
			dnsid.WithDNSResolver(dnsRes),
			dnsid.WithHTTPSFetcher(fix.fetcher),
			dnsid.WithLogRegistry(fix.logs),
		)
		if err != nil {
			t.Fatal(err)
		}
		signerProf := httpsig.New(mgr, domain, fix.opKey, httpsig.Config{})
		verifierProf := httpsig.New(mgr, "", nil, httpsig.Config{})
		kvOpt, err := knownverify.New(mgr, knownverify.Config{
			Mode:         knownverify.GateModeOptional,
			HTTPVerifier: verifierProf,
		})
		if err != nil {
			t.Fatal(err)
		}

		// 1. Valid real signed HTTP request -> VERIFIED.
		validReq, err := signerProf.CreateSignedHTTPRequest(
			httptest.NewRequest(http.MethodGet, "https://partner.example/resource", nil),
			httpsig.SigningOptions{},
		)
		if err != nil {
			t.Fatal(err)
		}
		out, err := kvOpt.VerifyHTTPRequest(context.Background(), validReq)
		if err != nil || out.Status != knownverify.StatusVerified || !out.Allowed || out.VerifiedDomain == nil {
			t.Fatalf("valid signed request: got (%+v, %v)", out, err)
		}

		// 2. Forged signature on valid domain -> SignatureInvalid (never UNREGISTERED in optional mode).
		forgedReq := validReq.Clone(context.Background())
		forgedReq.Header.Set("Signature", "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:")
		var ve *dnsid.VerificationError
		if out, err := kvOpt.VerifyHTTPRequest(context.Background(), forgedReq); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeSignatureInvalid {
			t.Fatalf("forged signed request: got (%v, %v), want SignatureInvalid", out, err)
		}

		// 3. Partial header -> MalformedToken (never UNREGISTERED in optional mode).
		partialReq := validReq.Clone(context.Background())
		partialReq.Header.Del("Signature-Input")
		if out, err := kvOpt.VerifyHTTPRequest(context.Background(), partialReq); out != nil || !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeMalformedToken {
			t.Fatalf("partial request: got (%v, %v), want MalformedToken", out, err)
		}

		// 4. Signed request from unregistered domain -> UNREGISTERED with extracted Subject.
		_, unregPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		unregKey := newTestKeyProvider(t, "k1", unregPriv)
		unregSigner := httpsig.New(mgr, "newagent.example.com", unregKey, httpsig.Config{})
		unregReq, err := unregSigner.CreateSignedHTTPRequest(
			httptest.NewRequest(http.MethodGet, "https://partner.example/resource", nil),
			httpsig.SigningOptions{},
		)
		if err != nil {
			t.Fatal(err)
		}
		out, err = kvOpt.VerifyHTTPRequest(context.Background(), unregReq)
		if err != nil || out.Status != knownverify.StatusUnregistered || !out.Allowed ||
			out.Reason != knownverify.ReasonRecordNotFound || out.Subject != "newagent.example.com" ||
			out.RegistrationURL != knownverify.RegistrationURL {
			t.Fatalf("unregistered signed request: got (%+v, %v)", out, err)
		}

		// 5. Multi-signature request combining forged registered signature + unregistered signature
		// MUST fail closed (never downgraded to UNREGISTERED in optional mode).
		multiReq := httptest.NewRequest(http.MethodGet, "https://partner.example/resource", nil)
		multiReq.Header.Set("Signature",
			"sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:, "+
				"sig2=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==:")
		now := time.Now().Unix()
		multiReq.Header.Set("Signature-Input", fmt.Sprintf(
			`sig1=("@method" "@authority" "@target-uri");created=%d;keyid="%s#%s";alg="ed25519";tag="dnsid-http-sig-v1", `+
				`sig2=("@method" "@authority" "@target-uri");created=%d;keyid="newagent.example.com#k1";alg="ed25519";tag="dnsid-http-sig-v1"`,
			now, domain, fix.opKID, now))
		for i := 0; i < 10; i++ {
			out, err := kvOpt.VerifyHTTPRequest(context.Background(), multiReq)
			if out != nil || err == nil || errors.Is(err, knownverify.ErrUnregistered) {
				t.Fatalf("iter %d: multi-signature request MUST fail closed, got (%+v, %v)", i, out, err)
			}
		}

		// 6. Multi-'#' keyid omits Subject cleanly.
		multiHashStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "nx", nil)
		}}
		kvMH, _ := knownverify.New(stubResolver{}, knownverify.Config{Mode: knownverify.GateModeOptional, HTTPVerifier: multiHashStub})
		mhReq := httptest.NewRequest(http.MethodGet, "https://partner.example/resource", nil)
		mhReq.Header.Set("Signature", "sig1=:AAAA:")
		mhReq.Header.Set("Signature-Input", `sig1=("@method");keyid="agent.example.com#k1#extra"`)
		out, err = kvMH.VerifyHTTPRequest(context.Background(), mhReq)
		if err != nil || out.Status != knownverify.StatusUnregistered || out.Subject != "" {
			t.Fatalf("multi-# keyid: got (%+v, %v), want empty Subject", out, err)
		}
	})
}

func TestConformanceVectors(t *testing.T) {
	fixturePath := os.Getenv("KNOWN_VERIFIER_VECTORS_PATH")
	if fixturePath == "" {
		fixturePath = filepath.Join("..", "testdata", "knownverify", "known-verifier.json")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read conformance vectors %s: %v", fixturePath, err)
	}

	type underlyingSpec struct {
		Kind          string `json:"kind"`
		Domain        string `json:"domain"`
		Code          string `json:"code"`
		AgentState    string `json:"agentState"`
		ErrorCategory string `json:"errorCategory"`
		HTTPStatus    int    `json:"httpStatus"`
		Transient     bool   `json:"transient"`
		Message       string `json:"message"`
	}
	type headerRepeatSpec struct {
		Char  string `json:"char"`
		Count int    `json:"count"`
	}
	type expectSpec struct {
		Kind               string `json:"kind"`
		Status             string `json:"status"`
		Allowed            bool   `json:"allowed"`
		Reason             string `json:"reason"`
		RegistrationURL    string `json:"registrationUrl"`
		Subject            string `json:"subject"`
		Code               string `json:"code"`
		AgentState         string `json:"agentState"`
		ErrorCategory      string `json:"errorCategory"`
		HTTPStatus         int    `json:"httpStatus"`
		Transient          *bool  `json:"transient"`
		ObserverCalls      int    `json:"observerCalls"`
		ObserverCallsDelta int    `json:"observerCallsDelta"`
		ObserverCallsTotal int    `json:"observerCallsTotal"`
	}
	type fixture struct {
		RegistrationURL string `json:"registrationUrl"`
		DomainCases     []struct {
			ID                  string         `json:"id"`
			Mode                string         `json:"mode"`
			Domain              string         `json:"domain"`
			Canceled            bool           `json:"canceled"`
			OnUnregisteredError bool           `json:"onUnregisteredError"`
			Underlying          underlyingSpec `json:"underlying"`
			Expect              expectSpec     `json:"expect"`
		} `json:"domainCases"`
		HTTPCases []struct {
			ID                  string                      `json:"id"`
			Mode                string                      `json:"mode"`
			Canceled            bool                        `json:"canceled"`
			OnUnregisteredError bool                        `json:"onUnregisteredError"`
			Headers             map[string]string           `json:"headers"`
			HeaderEntries       [][2]string                 `json:"headerEntries"`
			HeaderRepeat        map[string]headerRepeatSpec `json:"headerRepeat"`
			Underlying          underlyingSpec              `json:"underlying"`
			Expect              expectSpec                  `json:"expect"`
		} `json:"httpCases"`
		SequenceCases []struct {
			ID     string `json:"id"`
			Mode   string `json:"mode"`
			Domain string `json:"domain"`
			Steps  []struct {
				Underlying underlyingSpec `json:"underlying"`
				Expect     expectSpec     `json:"expect"`
			} `json:"steps"`
		} `json:"sequenceCases"`
		ConstructorCases []struct {
			ID                  string `json:"id"`
			Mode                string `json:"mode"`
			ResolverPresent     bool   `json:"resolverPresent"`
			HTTPVerifierPresent *bool  `json:"httpVerifierPresent"`
			Operation           string `json:"operation"`
			Expect              struct {
				Kind string `json:"kind"`
			} `json:"expect"`
		} `json:"constructorCases"`
	}

	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal %s: %v", fixturePath, err)
	}
	if f.RegistrationURL != knownverify.RegistrationURL {
		t.Fatalf("fixture registrationUrl = %q, want %q", f.RegistrationURL, knownverify.RegistrationURL)
	}

	codeMap := map[string]dnsid.VerificationCode{
		"RecordNotFound":          dnsid.VerificationCodeRecordNotFound,
		"DNSResolution":           dnsid.VerificationCodeDNSResolution,
		"DNSSECFailed":            dnsid.VerificationCodeDNSSECFailed,
		"RecordInvalid":           dnsid.VerificationCodeRecordInvalid,
		"SignatureInvalid":        dnsid.VerificationCodeSignatureInvalid,
		"KeyNotFound":             dnsid.VerificationCodeKeyNotFound,
		"JWKSUnavailable":         dnsid.VerificationCodeJWKSUnavailable,
		"StatusUnavailable":       dnsid.VerificationCodeStatusUnavailable,
		"StatusNotActive":         dnsid.VerificationCodeStatusNotActive,
		"KeyAgeExceeded":          dnsid.VerificationCodeKeyAgeExceeded,
		"LogError":                dnsid.VerificationCodeLogError,
		"CounterpartyNotAccepted": dnsid.VerificationCodeCounterpartyNotAccepted,
		"TLSError":                dnsid.VerificationCodeTLSError,
		"FetchPolicyDenied":       dnsid.VerificationCodeFetchPolicyDenied,
		"HTTPError":               dnsid.VerificationCodeHTTPError,
	}
	hookSentinel := errors.New("observer hook failed")
	modeOf := func(s string) knownverify.GateMode {
		switch s {
		case "STRICT":
			return knownverify.GateModeStrict
		case "OPTIONAL":
			return knownverify.GateModeOptional
		default:
			return knownverify.GateMode(s)
		}
	}
	buildUnderlying := func(u underlyingSpec) (*dnsid.VerifiedDomain, error) {
		switch u.Kind {
		case "verified":
			return &dnsid.VerifiedDomain{}, nil
		case "verification_error":
			code, ok := codeMap[u.Code]
			if !ok {
				t.Fatalf("unknown verification code %q", u.Code)
			}
			var opts []dnsid.VerificationErrorOption
			if u.AgentState != "" {
				opts = append(opts, dnsid.WithAgentState(dnsid.AgentState(u.AgentState)))
			}
			if u.HTTPStatus != 0 {
				opts = append(opts, dnsid.WithHTTPStatus(u.HTTPStatus))
			}
			if u.ErrorCategory == "TERMINAL_STATE" {
				code = dnsid.VerificationCodeTerminalState
			}
			return nil, dnsid.NewVerificationError(code, u.Transient, u.Message, nil, opts...)
		case "argument_error":
			return nil, dnsid.NewArgumentError(u.Message, nil)
		case "validation_error":
			return nil, &dnsid.ValidationError{Message: u.Message}
		case "deadline_exceeded":
			return nil, context.DeadlineExceeded
		case "canceled":
			return nil, context.Canceled
		default:
			t.Fatalf("unknown underlying kind %q", u.Kind)
			return nil, nil
		}
	}
	assertResult := func(t *testing.T, out *knownverify.Outcome, err error, panicVal any, exp expectSpec, events []knownverify.UnregisteredEvent, wantMode knownverify.GateMode) {
		t.Helper()
		if exp.Kind == "passthrough_hook_error" {
			panicErr, ok := panicVal.(error)
			if !ok || !errors.Is(panicErr, hookSentinel) {
				t.Fatalf("hook panic = %v (out=%v, err=%v), want %v", panicVal, out, err, hookSentinel)
			}
			return
		}
		if panicVal != nil {
			t.Fatalf("unexpected panic: %v", panicVal)
		}
		switch exp.Kind {
		case "outcome":
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(out.Status) != exp.Status || out.Allowed != exp.Allowed {
				t.Fatalf("got %+v, want status=%s allowed=%v", out, exp.Status, exp.Allowed)
			}
			if exp.Status == "VERIFIED" {
				if out.VerifiedDomain == nil || out.RegistrationURL != "" || out.Reason != "" || out.Subject != "" {
					t.Fatalf("VERIFIED outcome leaked unregistered fields: %+v", out)
				}
			} else {
				if out.VerifiedDomain != nil || out.RegistrationURL != exp.RegistrationURL ||
					string(out.Reason) != exp.Reason || out.Subject != exp.Subject {
					t.Fatalf("UNREGISTERED outcome = %+v, want url=%q reason=%q subject=%q",
						out, exp.RegistrationURL, exp.Reason, exp.Subject)
				}
				if len(events) > 0 {
					last := events[len(events)-1]
					if last.RegistrationURL != exp.RegistrationURL || string(last.Reason) != exp.Reason ||
						last.Subject != exp.Subject || last.Mode != wantMode {
						t.Fatalf("UnregisteredEvent = %+v", last)
					}
				}
			}
		case "unregistered_error":
			var unreg *knownverify.UnregisteredError
			if out != nil || !errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &unreg) {
				t.Fatalf("got (%v, %v), want *UnregisteredError", out, err)
			}
			if unreg.RegistrationURL() != exp.RegistrationURL || string(unreg.Reason()) != exp.Reason ||
				unreg.Subject() != exp.Subject {
				t.Fatalf("unreg = (url=%q reason=%q subject=%q), want (%q %q %q)",
					unreg.RegistrationURL(), unreg.Reason(), unreg.Subject(),
					exp.RegistrationURL, exp.Reason, exp.Subject)
			}
			if exp.Transient != nil && unreg.Transient() != *exp.Transient {
				t.Fatalf("unreg.Transient() = %v, want %v", unreg.Transient(), *exp.Transient)
			}
			if len(events) > 0 {
				last := events[len(events)-1]
				if last.RegistrationURL != exp.RegistrationURL || string(last.Reason) != exp.Reason ||
					last.Subject != exp.Subject || last.Mode != wantMode {
					t.Fatalf("UnregisteredEvent = %+v", last)
				}
			}
		case "passthrough_error":
			var ve *dnsid.VerificationError
			if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &ve) {
				t.Fatalf("got (%v, %v), want passthrough *VerificationError", out, err)
			}
			wantCode := codeMap[exp.Code]
			if exp.ErrorCategory == "TERMINAL_STATE" {
				wantCode = dnsid.VerificationCodeTerminalState
			}
			if ve.Code() != wantCode {
				t.Fatalf("ve.Code() = %s, want %s", ve.Code(), wantCode)
			}
			if exp.AgentState != "" && string(ve.AgentState()) != exp.AgentState {
				t.Fatalf("ve.AgentState() = %q, want %q", ve.AgentState(), exp.AgentState)
			}
			if exp.HTTPStatus != 0 && ve.HTTPStatus() != exp.HTTPStatus {
				t.Fatalf("ve.HTTPStatus() = %d, want %d", ve.HTTPStatus(), exp.HTTPStatus)
			}
			if exp.Transient != nil && ve.Transient() != *exp.Transient {
				t.Fatalf("ve.Transient() = %v, want %v", ve.Transient(), *exp.Transient)
			}
		case "passthrough_argument_error":
			var argErr *dnsid.ArgumentError
			if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &argErr) {
				t.Fatalf("got (%v, %v), want *ArgumentError", out, err)
			}
		case "passthrough_validation_error":
			var valErr *dnsid.ValidationError
			if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &valErr) {
				t.Fatalf("got (%v, %v), want *ValidationError", out, err)
			}
		case "passthrough_deadline_error":
			if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got (%v, %v), want context.DeadlineExceeded", out, err)
			}
		case "passthrough_canceled_error":
			if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.Is(err, context.Canceled) {
				t.Fatalf("got (%v, %v), want context.Canceled", out, err)
			}
		default:
			t.Fatalf("unhandled expect.kind %q", exp.Kind)
		}
	}

	for _, tc := range f.DomainCases {
		t.Run("domain/"+tc.ID, func(t *testing.T) {
			var events []knownverify.UnregisteredEvent
			resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
				return buildUnderlying(tc.Underlying)
			}}
			kv, err := knownverify.New(resolver, knownverify.Config{
				Mode: modeOf(tc.Mode),
				OnUnregistered: func(ev knownverify.UnregisteredEvent) {
					events = append(events, ev)
					if tc.OnUnregisteredError {
						panic(hookSentinel)
					}
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx := context.Background()
			if tc.Canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			var out *knownverify.Outcome
			var callErr error
			var panicVal any
			func() {
				defer func() { panicVal = recover() }()
				out, callErr = kv.VerifyDomain(ctx, tc.Domain)
			}()
			if len(events) != tc.Expect.ObserverCalls {
				t.Fatalf("observerCalls = %d, want %d", len(events), tc.Expect.ObserverCalls)
			}
			assertResult(t, out, callErr, panicVal, tc.Expect, events, modeOf(tc.Mode))
		})
	}

	for _, tc := range f.HTTPCases {
		t.Run("http/"+tc.ID, func(t *testing.T) {
			var events []knownverify.UnregisteredEvent
			httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
				if tc.Underlying.Kind == "must_not_be_called" {
					t.Fatal("HTTPVerifier must not be called")
				}
				return buildUnderlying(tc.Underlying)
			}}
			kv, err := knownverify.New(stubResolver{}, knownverify.Config{
				Mode:         modeOf(tc.Mode),
				HTTPVerifier: httpStub,
				OnUnregistered: func(ev knownverify.UnregisteredEvent) {
					events = append(events, ev)
					if tc.OnUnregisteredError {
						panic(hookSentinel)
					}
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
			for k, v := range tc.Headers {
				req.Header.Set(k, v)
			}
			for _, entry := range tc.HeaderEntries {
				req.Header[entry[0]] = append(req.Header[entry[0]], entry[1])
			}
			for k, spec := range tc.HeaderRepeat {
				req.Header.Set(k, strings.Repeat(spec.Char, spec.Count))
			}
			ctx := context.Background()
			if tc.Canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			var out *knownverify.Outcome
			var callErr error
			var panicVal any
			func() {
				defer func() { panicVal = recover() }()
				out, callErr = kv.VerifyHTTPRequest(ctx, req)
			}()
			if tc.Underlying.Kind == "must_not_be_called" && httpStub.called.Load() != 0 {
				t.Fatalf("httpStub.called = %d, want 0", httpStub.called.Load())
			}
			if len(events) != tc.Expect.ObserverCalls {
				t.Fatalf("observerCalls = %d, want %d", len(events), tc.Expect.ObserverCalls)
			}
			assertResult(t, out, callErr, panicVal, tc.Expect, events, modeOf(tc.Mode))
		})
	}

	for _, seq := range f.SequenceCases {
		t.Run("sequence/"+seq.ID, func(t *testing.T) {
			stepIdx := 0
			var events []knownverify.UnregisteredEvent
			resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
				return buildUnderlying(seq.Steps[stepIdx].Underlying)
			}}
			kv, err := knownverify.New(resolver, knownverify.Config{
				Mode:           modeOf(seq.Mode),
				OnUnregistered: func(ev knownverify.UnregisteredEvent) { events = append(events, ev) },
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for i, step := range seq.Steps {
				stepIdx = i
				before := len(events)
				out, err := kv.VerifyDomain(context.Background(), seq.Domain)
				delta := len(events) - before
				if delta != step.Expect.ObserverCallsDelta || len(events) != step.Expect.ObserverCallsTotal {
					t.Fatalf("step %d: delta=%d total=%d, want %d/%d",
						i, delta, len(events), step.Expect.ObserverCallsDelta, step.Expect.ObserverCallsTotal)
				}
				assertResult(t, out, err, nil, step.Expect, events, modeOf(seq.Mode))
			}
		})
	}

	for _, ctor := range f.ConstructorCases {
		t.Run("constructor/"+ctor.ID, func(t *testing.T) {
			var resolver dnsid.IdentityResolver
			if ctor.ResolverPresent {
				resolver = stubResolver{}
			}
			kv, err := knownverify.New(resolver, knownverify.Config{Mode: modeOf(ctor.Mode)})
			if ctor.Operation == "verify_http_request" {
				if err != nil {
					t.Fatalf("unexpected constructor error: %v", err)
				}
				_, err = kv.VerifyHTTPRequest(context.Background(), httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil))
			}
			var argErr *dnsid.ArgumentError
			if ctor.Expect.Kind != "argument_error" {
				t.Fatalf("unhandled constructor expect.kind %q", ctor.Expect.Kind)
			}
			if !errors.As(err, &argErr) {
				t.Fatalf("got (%v, %v), want *ArgumentError", kv, err)
			}
		})
	}
}

func TestVerifier_ConcurrentSafety(t *testing.T) {
	resolver := stubResolver{fn: func(_ context.Context, domain string) (*dnsid.VerifiedDomain, error) {
		if domain == "known.example.com" {
			return &dnsid.VerifiedDomain{}, nil
		}
		return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "missing", nil)
	}}
	httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
		return &dnsid.VerifiedDomain{}, nil
	}}
	for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
		t.Run(string(mode), func(t *testing.T) {
			var obsCount atomic.Int64
			kv, err := knownverify.New(resolver, knownverify.Config{
				Mode:           mode,
				HTTPVerifier:   httpStub,
				OnUnregistered: func(knownverify.UnregisteredEvent) { obsCount.Add(1) },
			})
			if err != nil {
				t.Fatal(err)
			}
			const workers = 24
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					switch idx % 3 {
					case 0:
						out, err := kv.VerifyDomain(context.Background(), "known.example.com")
						if err != nil || out == nil || out.Status != knownverify.StatusVerified || !out.Allowed {
							t.Errorf("worker %d verified domain: (%+v, %v)", idx, out, err)
						}
					case 1:
						out, err := kv.VerifyDomain(context.Background(), "unknown.example.com")
						if mode == knownverify.GateModeStrict {
							var unreg *knownverify.UnregisteredError
							if out != nil || !errors.As(err, &unreg) || unreg.RegistrationURL() != knownverify.RegistrationURL {
								t.Errorf("worker %d strict unregistered: (%+v, %v)", idx, out, err)
							}
						} else if err != nil || out == nil || out.Status != knownverify.StatusUnregistered || !out.Allowed || out.RegistrationURL != knownverify.RegistrationURL || out.Reason != knownverify.ReasonRecordNotFound {
							t.Errorf("worker %d optional unregistered: (%+v, %v)", idx, out, err)
						}
					case 2:
						req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
						out, err := kv.VerifyHTTPRequest(context.Background(), req)
						if mode == knownverify.GateModeStrict {
							var unreg *knownverify.UnregisteredError
							if out != nil || !errors.As(err, &unreg) || unreg.Reason() != knownverify.ReasonMissingHTTPSignature {
								t.Errorf("worker %d strict http unsigned: (%+v, %v)", idx, out, err)
							}
						} else if err != nil || out == nil || out.Status != knownverify.StatusUnregistered || !out.Allowed || out.Reason != knownverify.ReasonMissingHTTPSignature {
							t.Errorf("worker %d optional http unsigned: (%+v, %v)", idx, out, err)
						}
					}
				}(i)
			}
			wg.Wait()
			wantObs := int64(workers / 3 * 2)
			if obsCount.Load() != wantObs {
				t.Fatalf("observer calls = %d, want %d", obsCount.Load(), wantObs)
			}
		})
	}
}
