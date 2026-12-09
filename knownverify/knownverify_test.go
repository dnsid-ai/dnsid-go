package knownverify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type stubHTTPVerifier struct {
	called int
	fn     func(ctx context.Context, req *http.Request) (*dnsid.VerifiedDomain, error)
}

func (s *stubHTTPVerifier) VerifyHTTPRequest(ctx context.Context, req *http.Request) (*dnsid.VerifiedDomain, error) {
	s.called++
	return s.fn(ctx, req)
}

func TestNew_ValidationAndConfigSnapshot(t *testing.T) {
	t.Run("nil resolver rejected with ArgumentError", func(t *testing.T) {
		v, err := knownverify.New(nil, knownverify.Config{})
		var argErr *dnsid.ArgumentError
		if v != nil || !errors.As(err, &argErr) {
			t.Fatalf("New(nil) = (%v, %v), want *ArgumentError", v, err)
		}
	})

	t.Run("invalid gate mode rejected with ArgumentError", func(t *testing.T) {
		v, err := knownverify.New(stubResolver{}, knownverify.Config{Mode: "permissive"})
		var argErr *dnsid.ArgumentError
		if v != nil || !errors.As(err, &argErr) {
			t.Fatalf("New(invalid mode) = (%v, %v), want *ArgumentError", v, err)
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

func TestVerifyDomain_StrictAndOptionalClassification(t *testing.T) {
	t.Run("verified domain succeeds in both modes without invoking observer", func(t *testing.T) {
		wantVD := &dnsid.VerifiedDomain{}
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return wantVD, nil
		}}
		for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
			calls := 0
			v, err := knownverify.New(resolver, knownverify.Config{
				Mode:           mode,
				OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
			})
			if err != nil {
				t.Fatalf("New(%s): %v", mode, err)
			}
			out, err := v.VerifyDomain(context.Background(), "agent.example.com")
			if err != nil {
				t.Fatalf("mode %s: unexpected error: %v", mode, err)
			}
			if out.Status != knownverify.StatusVerified || !out.Allowed || out.VerifiedDomain != wantVD || out.RegistrationURL != "" || out.Reason != "" {
				t.Fatalf("mode %s: got %+v", mode, out)
			}
			if calls != 0 {
				t.Fatalf("mode %s: observer calls = %d, want 0", mode, calls)
			}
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
		if unreg.RegistrationURL() != knownverify.RegistrationURL {
			t.Errorf("RegistrationURL = %q, want %q", unreg.RegistrationURL(), knownverify.RegistrationURL)
		}
		if unreg.Reason() != knownverify.ReasonRecordNotFound {
			t.Errorf("Reason = %q, want %q", unreg.Reason(), knownverify.ReasonRecordNotFound)
		}
		if unreg.Subject() != "missing.example.com" {
			t.Errorf("Subject = %q, want %q", unreg.Subject(), "missing.example.com")
		}
		if unreg.Transient() {
			t.Error("Transient() = true, want false")
		}
		if !errors.Is(err, underlying) {
			t.Error("UnregisteredError should unwrap to underlying VerificationError")
		}
		if len(gotEvents) != 1 || gotEvents[0].Subject != "missing.example.com" || gotEvents[0].RegistrationURL != knownverify.RegistrationURL || gotEvents[0].Mode != knownverify.GateModeStrict {
			t.Fatalf("events = %+v", gotEvents)
		}
	})

	t.Run("RecordNotFound in optional mode observes and allows", func(t *testing.T) {
		resolver := stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "no txt record", nil)
		}}
		var gotEvents []knownverify.UnregisteredEvent
		v, err := knownverify.New(resolver, knownverify.Config{
			Mode:           knownverify.GateModeOptional,
			OnUnregistered: func(ev knownverify.UnregisteredEvent) { gotEvents = append(gotEvents, ev) },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		out, err := v.VerifyDomain(context.Background(), "agent.example.com")
		if err != nil {
			t.Fatalf("unexpected error in optional mode: %v", err)
		}
		if out.Status != knownverify.StatusUnregistered || !out.Allowed || out.VerifiedDomain != nil ||
			out.RegistrationURL != knownverify.RegistrationURL || out.Reason != knownverify.ReasonRecordNotFound ||
			out.Subject != "agent.example.com" {
			t.Fatalf("got %+v", out)
		}
		if len(gotEvents) != 1 || gotEvents[0].Mode != knownverify.GateModeOptional {
			t.Fatalf("events = %+v", gotEvents)
		}
	})

	t.Run("all non-RecordNotFound errors propagate unchanged in both strict and optional modes", func(t *testing.T) {
		nonUnregistered := []struct {
			name string
			err  error
		}{
			{"dns_resolution_transient", dnsid.NewVerificationError(dnsid.VerificationCodeDNSResolution, true, "timeout", nil)},
			{"dnssec_failed", dnsid.NewVerificationError(dnsid.VerificationCodeDNSSECFailed, false, "bogus", nil)},
			{"record_invalid", dnsid.NewVerificationError(dnsid.VerificationCodeRecordInvalid, false, "bad txt", nil)},
			{"signature_invalid", dnsid.NewVerificationError(dnsid.VerificationCodeSignatureInvalid, false, "bad sig", nil)},
			{"tls_error", dnsid.NewVerificationError(dnsid.VerificationCodeTLSError, false, "tls", nil)},
			{"jwks_unavailable", dnsid.NewVerificationError(dnsid.VerificationCodeJWKSUnavailable, true, "jwks", nil)},
			{"key_not_found", dnsid.NewVerificationError(dnsid.VerificationCodeKeyNotFound, false, "kid", nil)},
			{"key_age_exceeded", dnsid.NewVerificationError(dnsid.VerificationCodeKeyAgeExceeded, false, "old key", nil)},
			{"status_unavailable", dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "status down", nil)},
			{"status_not_active_revoked", dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "revoked", nil, dnsid.WithAgentState("REVOKED"))},
			{"terminal_state_retired", dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, false, "retired", nil, dnsid.WithAgentState("RETIRED"))},
			{"log_error", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "log", nil)},
			{"counterparty_not_accepted", dnsid.NewVerificationError(dnsid.VerificationCodeCounterpartyNotAccepted, false, "denied", nil)},
			{"argument_error", dnsid.NewArgumentError("invalid domain", nil)},
			{"context_canceled", context.Canceled},
		}
		for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
			for _, tc := range nonUnregistered {
				t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
					calls := 0
					v, err := knownverify.New(stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
						return nil, tc.err
					}}, knownverify.Config{
						Mode:           mode,
						OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
					})
					if err != nil {
						t.Fatalf("New: %v", err)
					}
					out, err := v.VerifyDomain(context.Background(), "agent.example.com")
					if out != nil {
						t.Fatalf("expected nil outcome, got %+v", out)
					}
					if errors.Is(err, knownverify.ErrUnregistered) {
						t.Fatalf("error %v was wrongly classified as UNREGISTERED", err)
					}
					if !errors.Is(err, tc.err) {
						t.Fatalf("got err %v, want %v", err, tc.err)
					}
					if calls != 0 {
						t.Fatalf("observer calls = %d, want 0", calls)
					}
				})
			}
		}
	})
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

func buildRealPublishedDomainFixture(t *testing.T, domain string) (string, fixtureHTTPSFetcher, *dnsidlog.LogRegistry) {
	t.Helper()
	entityPub, entityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
		kuURL: jwksFor("ku-1", opPub),
		suURL: json.RawMessage(`{"state":"ACTIVE","lastTransitionAt":"2026-04-01T00:00:00Z"}`),
	}
	return signed.Serialize(), fetcher, logs
}

func TestVerifyDomain_RealSDKOutcomesAndNoNegativeCaching(t *testing.T) {
	domain := "agent.example.com"
	txtValue, fetcher, logs := buildRealPublishedDomainFixture(t, domain)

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
		} {
			t.Run(tc.name, func(t *testing.T) {
				dnsRes := &switchableDNSResolver{state: tc.state, err: tc.dnsErr}
				mgr, err := dnsid.NewIdentityManager(
					dnsid.Config{Verification: dnsid.VerificationConfig{DNSSECMode: tc.mode}},
					nil,
					dnsid.WithDNSResolver(dnsRes),
					dnsid.WithHTTPSFetcher(fetcher),
					dnsid.WithLogRegistry(logs),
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
			dnsid.WithHTTPSFetcher(fetcher),
			dnsid.WithLogRegistry(logs),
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

		// Publish the record and immediately re-verify on the same verifier instance.
		dnsRes.mu.Lock()
		dnsRes.records["_dnsid."+domain] = []dnsid.TXTRecordRData{{Value: txtValue, TTL: time.Minute}}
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

func TestVerifyHTTPRequest_UnsignedPartialAndSigned(t *testing.T) {
	t.Run("missing HTTPVerifier or nil request returns ArgumentError", func(t *testing.T) {
		kv, err := knownverify.New(stubResolver{}, knownverify.Config{})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
		var argErr *dnsid.ArgumentError
		if _, err := kv.VerifyHTTPRequest(context.Background(), req); !errors.As(err, &argErr) {
			t.Fatalf("without HTTPVerifier: got %v, want ArgumentError", err)
		}

		kvWithHTTP, err := knownverify.New(stubResolver{}, knownverify.Config{
			HTTPVerifier: &stubHTTPVerifier{},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kvWithHTTP.VerifyHTTPRequest(context.Background(), nil); !errors.As(err, &argErr) {
			t.Fatalf("nil req: got %v, want ArgumentError", err)
		}
	})

	t.Run("completely unsigned request is UNREGISTERED without invoking HTTPVerifier", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			headers map[string]string
		}{
			{"no headers", nil},
			{"whitespace-only headers", map[string]string{"Signature": "  \t ", "Signature-Input": " "}},
		} {
			for _, mode := range []knownverify.GateMode{knownverify.GateModeStrict, knownverify.GateModeOptional} {
				t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
					httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
						t.Fatal("HTTPVerifier must not be called for completely unsigned request")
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
					for k, val := range tc.headers {
						req.Header.Set(k, val)
					}
					out, err := kv.VerifyHTTPRequest(context.Background(), req)
					if httpStub.called != 0 {
						t.Fatalf("HTTPVerifier called %d times, want 0", httpStub.called)
					}
					if len(events) != 1 || events[0].Reason != knownverify.ReasonMissingHTTPSignature || events[0].RegistrationURL != knownverify.RegistrationURL || events[0].Subject != "" {
						t.Fatalf("events = %+v", events)
					}
					if mode == knownverify.GateModeStrict {
						var unreg *knownverify.UnregisteredError
						if out != nil || !errors.As(err, &unreg) || unreg.Reason() != knownverify.ReasonMissingHTTPSignature || unreg.RegistrationURL() != knownverify.RegistrationURL {
							t.Fatalf("strict: got (%+v, %v)", out, err)
						}
					} else {
						if err != nil || out == nil || out.Status != knownverify.StatusUnregistered || !out.Allowed || out.Reason != knownverify.ReasonMissingHTTPSignature || out.RegistrationURL != knownverify.RegistrationURL {
							t.Fatalf("optional: got (%+v, %v)", out, err)
						}
					}
				})
			}
		}
	})

	t.Run("partial signature headers delegate to real httpsig verifier and stay hard errors in optional mode", func(t *testing.T) {
		base, err := dnsid.NewVerifier()
		if err != nil {
			t.Fatal(err)
		}
		realHTTP := httpsig.New(base, "", nil, httpsig.Config{})
		calls := 0
		kv, err := knownverify.New(base, knownverify.Config{
			Mode:           knownverify.GateModeOptional,
			HTTPVerifier:   realHTTP,
			OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			header string
			value  string
		}{
			{"signature only", "Signature", "sig1=:AAAA:"},
			{"signature-input only", "Signature-Input", `sig1=("@method");keyid="agent.example.com#k1";created=1700000000`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
				req.Header.Set(tc.header, tc.value)
				out, err := kv.VerifyHTTPRequest(context.Background(), req)
				if out != nil || err == nil || errors.Is(err, knownverify.ErrUnregistered) {
					t.Fatalf("got (%+v, %v), want non-UNREGISTERED error", out, err)
				}
				var ve *dnsid.VerificationError
				if !errors.As(err, &ve) || ve.Code() != dnsid.VerificationCodeMalformedToken {
					t.Fatalf("got %v, want malformed_token", err)
				}
			})
		}
		if calls != 0 {
			t.Fatalf("observer calls = %d, want 0", calls)
		}
	})

	t.Run("signed request whose claimed domain returns RecordNotFound becomes UNREGISTERED", func(t *testing.T) {
		httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "no record", nil)
		}}
		kv, err := knownverify.New(stubResolver{}, knownverify.Config{
			Mode:         knownverify.GateModeStrict,
			HTTPVerifier: httpStub,
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
		req.Header.Set("Signature", "sig1=:AAAA:")
		req.Header.Set("Signature-Input", `sig1=("@method");keyid="NewAgent.Example.COM.#k1";created=1700000000`)

		_, err = kv.VerifyHTTPRequest(context.Background(), req)
		var unreg *knownverify.UnregisteredError
		if !errors.As(err, &unreg) {
			t.Fatalf("got %v, want *UnregisteredError", err)
		}
		if unreg.Reason() != knownverify.ReasonRecordNotFound || unreg.Subject() != "newagent.example.com" || unreg.RegistrationURL() != knownverify.RegistrationURL {
			t.Fatalf("unreg = reason:%q subject:%q url:%q", unreg.Reason(), unreg.Subject(), unreg.RegistrationURL())
		}
	})

	t.Run("signed request with DNS error or bad signature stays hard error in optional mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"dns_resolution", dnsid.NewVerificationError(dnsid.VerificationCodeDNSResolution, true, "timeout", nil)},
			{"signature_invalid", dnsid.NewVerificationError(dnsid.VerificationCodeSignatureInvalid, false, "bad sig", nil)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
					return nil, tc.err
				}}
				kv, err := knownverify.New(stubResolver{}, knownverify.Config{
					Mode:         knownverify.GateModeOptional,
					HTTPVerifier: httpStub,
				})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
				req.Header.Set("Signature", "sig1=:AAAA:")
				req.Header.Set("Signature-Input", `sig1=("@method");keyid="agent.example.com#k1";created=1700000000`)
				out, err := kv.VerifyHTTPRequest(context.Background(), req)
				if out != nil || !errors.Is(err, tc.err) || errors.Is(err, knownverify.ErrUnregistered) {
					t.Fatalf("got (%+v, %v), want %v", out, err, tc.err)
				}
			})
		}
	})
}

func TestConformanceVectors_WhenSiblingComplianceRepoPresent(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "dnsid-sdk-compliance", "docs", "sdk-design", "conformance", "known-verifier.json")
	raw, err := os.ReadFile(fixturePath)
	if os.IsNotExist(err) {
		t.Skip("sibling dnsid-sdk-compliance checkout not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		RegistrationURL string `json:"registrationUrl"`
		DomainCases     []struct {
			ID              string `json:"id"`
			Domain          string `json:"domain"`
			Mode            string `json:"mode"`
			ResolverOutcome struct {
				Type       string `json:"type"`
				Code       string `json:"code"`
				Transient  bool   `json:"transient"`
				AgentState string `json:"agentState"`
			} `json:"resolverOutcome"`
			Expect struct {
				Kind            string `json:"kind"`
				Status          string `json:"status"`
				Reason          string `json:"reason"`
				Subject         string `json:"subject"`
				RegistrationURL string `json:"registrationUrl"`
				Allowed         bool   `json:"allowed"`
				Code            string `json:"code"`
				AgentState      string `json:"agentState"`
				ObserverCalls   int    `json:"observerCalls"`
			} `json:"expect"`
		} `json:"domainCases"`
		HTTPCases []struct {
			ID                  string            `json:"id"`
			Mode                string            `json:"mode"`
			Headers             map[string]string `json:"headers"`
			HTTPVerifierOutcome struct {
				Type      string `json:"type"`
				Code      string `json:"code"`
				Transient bool   `json:"transient"`
			} `json:"httpVerifierOutcome"`
			Expect struct {
				Kind            string `json:"kind"`
				Status          string `json:"status"`
				Reason          string `json:"reason"`
				Subject         string `json:"subject"`
				RegistrationURL string `json:"registrationUrl"`
				Allowed         bool   `json:"allowed"`
				Code            string `json:"code"`
				ObserverCalls   int    `json:"observerCalls"`
			} `json:"expect"`
		} `json:"httpCases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.RegistrationURL != knownverify.RegistrationURL {
		t.Fatalf("RegistrationURL = %q, fixture wants %q", knownverify.RegistrationURL, fixture.RegistrationURL)
	}

	mapCode := func(name string) dnsid.VerificationCode {
		switch name {
		case "RecordNotFound":
			return dnsid.VerificationCodeRecordNotFound
		case "DNSResolution":
			return dnsid.VerificationCodeDNSResolution
		case "DNSSECFailed":
			return dnsid.VerificationCodeDNSSECFailed
		case "RecordInvalid":
			return dnsid.VerificationCodeRecordInvalid
		case "SignatureInvalid":
			return dnsid.VerificationCodeSignatureInvalid
		case "StatusNotActive":
			return dnsid.VerificationCodeStatusNotActive
		case "TerminalState":
			return dnsid.VerificationCodeTerminalState
		case "KeyAgeExceeded":
			return dnsid.VerificationCodeKeyAgeExceeded
		case "LogError":
			return dnsid.VerificationCodeLogError
		case "CounterpartyNotAccepted":
			return dnsid.VerificationCodeCounterpartyNotAccepted
		default:
			t.Fatalf("unmapped vector code %q", name)
			return ""
		}
	}
	mapMode := func(m string) knownverify.GateMode {
		return knownverify.GateMode(strings.ToLower(m))
	}

	for _, tc := range fixture.DomainCases {
		t.Run("domain/"+tc.ID, func(t *testing.T) {
			calls := 0
			kv, err := knownverify.New(stubResolver{fn: func(context.Context, string) (*dnsid.VerifiedDomain, error) {
				switch tc.ResolverOutcome.Type {
				case "verified":
					return &dnsid.VerifiedDomain{}, nil
				case "argument_error":
					return nil, dnsid.NewArgumentError("bad domain", nil)
				case "verification_error":
					var opts []dnsid.VerificationErrorOption
					if tc.ResolverOutcome.AgentState != "" {
						opts = append(opts, dnsid.WithAgentState(dnsid.AgentState(tc.ResolverOutcome.AgentState)))
					}
					return nil, dnsid.NewVerificationError(mapCode(tc.ResolverOutcome.Code), tc.ResolverOutcome.Transient, "fixture", nil, opts...)
				default:
					t.Fatalf("unknown resolverOutcome type %q", tc.ResolverOutcome.Type)
					return nil, nil
				}
			}}, knownverify.Config{
				Mode:           mapMode(tc.Mode),
				OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
			})
			if err != nil {
				t.Fatal(err)
			}
			out, err := kv.VerifyDomain(context.Background(), tc.Domain)
			if calls != tc.Expect.ObserverCalls {
				t.Errorf("observerCalls = %d, want %d", calls, tc.Expect.ObserverCalls)
			}
			switch tc.Expect.Kind {
			case "outcome":
				if err != nil || out == nil || string(out.Status) != tc.Expect.Status || out.Allowed != tc.Expect.Allowed || out.RegistrationURL != tc.Expect.RegistrationURL || string(out.Reason) != tc.Expect.Reason || out.Subject != tc.Expect.Subject {
					t.Fatalf("got (%+v, %v), want %+v", out, err, tc.Expect)
				}
			case "unregistered_error":
				var unreg *knownverify.UnregisteredError
				if out != nil || !errors.As(err, &unreg) || string(unreg.Reason()) != tc.Expect.Reason || unreg.Subject() != tc.Expect.Subject || unreg.RegistrationURL() != tc.Expect.RegistrationURL || unreg.Transient() {
					t.Fatalf("got (%+v, %v), want UnregisteredError %+v", out, err, tc.Expect)
				}
			case "passthrough_error":
				var ve *dnsid.VerificationError
				if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &ve) || ve.Code() != mapCode(tc.Expect.Code) || string(ve.AgentState()) != tc.Expect.AgentState {
					t.Fatalf("got (%+v, %v), want passthrough %+v", out, err, tc.Expect)
				}
			case "argument_error":
				var argErr *dnsid.ArgumentError
				if out != nil || !errors.As(err, &argErr) {
					t.Fatalf("got (%+v, %v), want ArgumentError", out, err)
				}
			}
		})
	}

	for _, tc := range fixture.HTTPCases {
		t.Run("http/"+tc.ID, func(t *testing.T) {
			calls := 0
			httpStub := &stubHTTPVerifier{fn: func(context.Context, *http.Request) (*dnsid.VerifiedDomain, error) {
				switch tc.HTTPVerifierOutcome.Type {
				case "must_not_be_called":
					t.Fatal("HTTPVerifier should not have been called")
					return nil, nil
				case "verified":
					return &dnsid.VerifiedDomain{}, nil
				case "verification_error":
					return nil, dnsid.NewVerificationError(mapCode(tc.HTTPVerifierOutcome.Code), tc.HTTPVerifierOutcome.Transient, "fixture", nil)
				default:
					t.Fatalf("unknown httpVerifierOutcome %q", tc.HTTPVerifierOutcome.Type)
					return nil, nil
				}
			}}
			kv, err := knownverify.New(stubResolver{}, knownverify.Config{
				Mode:           mapMode(tc.Mode),
				HTTPVerifier:   httpStub,
				OnUnregistered: func(knownverify.UnregisteredEvent) { calls++ },
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "https://partner.example/data", nil)
			for k, val := range tc.Headers {
				req.Header.Set(k, val)
			}
			out, err := kv.VerifyHTTPRequest(context.Background(), req)
			if calls != tc.Expect.ObserverCalls {
				t.Errorf("observerCalls = %d, want %d", calls, tc.Expect.ObserverCalls)
			}
			switch tc.Expect.Kind {
			case "outcome":
				if err != nil || out == nil || string(out.Status) != tc.Expect.Status || out.Allowed != tc.Expect.Allowed || out.RegistrationURL != tc.Expect.RegistrationURL || string(out.Reason) != tc.Expect.Reason || out.Subject != tc.Expect.Subject {
					t.Fatalf("got (%+v, %v), want %+v", out, err, tc.Expect)
				}
			case "unregistered_error":
				var unreg *knownverify.UnregisteredError
				if out != nil || !errors.As(err, &unreg) || string(unreg.Reason()) != tc.Expect.Reason || unreg.Subject() != tc.Expect.Subject || unreg.RegistrationURL() != tc.Expect.RegistrationURL {
					t.Fatalf("got (%+v, %v), want UnregisteredError %+v", out, err, tc.Expect)
				}
			case "passthrough_error":
				var ve *dnsid.VerificationError
				if out != nil || errors.Is(err, knownverify.ErrUnregistered) || !errors.As(err, &ve) || ve.Code() != mapCode(tc.Expect.Code) {
					t.Fatalf("got (%+v, %v), want passthrough %+v", out, err, tc.Expect)
				}
			}
		})
	}
}

func TestVerifyDomain_ConcurrentSafety(t *testing.T) {
	resolver := stubResolver{fn: func(_ context.Context, domain string) (*dnsid.VerifiedDomain, error) {
		if strings.HasPrefix(domain, "ok-") {
			return &dnsid.VerifiedDomain{}, nil
		}
		return nil, dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "missing", nil)
	}}
	var mu sync.Mutex
	seen := 0
	kv, err := knownverify.New(resolver, knownverify.Config{
		Mode: knownverify.GateModeOptional,
		OnUnregistered: func(knownverify.UnregisteredEvent) {
			mu.Lock()
			seen++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			domain := "missing.example.com"
			if n%2 == 0 {
				domain = "ok-agent.example.com"
			}
			out, err := kv.VerifyDomain(context.Background(), domain)
			if err != nil || !out.Allowed {
				t.Errorf("goroutine %d: got (%+v, %v)", n, out, err)
			}
		}(i)
	}
	wg.Wait()
	if seen != 8 {
		t.Fatalf("seen = %d, want 8", seen)
	}
}
