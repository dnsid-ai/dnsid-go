package interop_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/jose"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const registryURL = "https://registry.dev.dnsid.test"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func save(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	must(t, err)
	must(t, os.WriteFile(path, data, 0600))
}

func load(t *testing.T, path string, value any) {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	must(t, json.Unmarshal(data, value))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fixture struct {
	t      *testing.T
	dir    string
	client *http.Client
	posts  atomic.Int64
	lose   atomic.Bool
}

func start(t *testing.T, dir string) *fixture {
	t.Helper()
	must(t, os.MkdirAll(dir, 0700))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	address := listener.Addr().String()
	must(t, listener.Close())
	config := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(config); errors.Is(err, os.ErrNotExist) {
		must(t, os.WriteFile(config, []byte("zone: dev.dnsid.test\ndefaults:\n  registryUrl: "+registryURL+"\n  jwksPath: /.well-known/jwks.json\n  statusPath: /.well-known/status.json\nagents: {}\n"), 0600))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	output, err := os.Create(filepath.Join(dir, "process.log"))
	must(t, err)
	command := exec.CommandContext(ctx, os.Getenv("DNSID_V1_BINARY"), "serve", "--config", config, "--state", dir, "--listen", address)
	command.Stdout, command.Stderr = output, output
	must(t, command.Start())
	t.Cleanup(func() {
		_ = command.Process.Signal(os.Interrupt)
		_ = command.Wait()
		cancel()
		must(t, output.Close())
		if t.Failed() {
			data, _ := os.ReadFile(output.Name())
			t.Log(string(data))
		}
	})
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	f := &fixture{t: t, dir: dir}
	f.client = &http.Client{Timeout: 5 * time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tlog/events") {
			f.posts.Add(1)
		}
		copy := r.Clone(r.Context())
		u := *r.URL
		copy.URL = &u
		copy.Host = r.URL.Host
		copy.URL.Scheme, copy.URL.Host = "http", address
		response, err := transport.RoundTrip(copy)
		if err == nil && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tlog/events") && f.lose.Swap(false) {
			_, _ = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			return nil, errors.New("lost response after server applied submission")
		}
		return response, err
	})}
	deadline := time.Now().Add(20 * time.Second)
	for {
		response, err := f.client.Get(registryURL + "/health")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("local registry did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return f
}

func (f *fixture) FetchTXT(_ context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	// Read the server's DNS publication projection, not a management response.
	var state struct {
		Agents map[string]struct {
			TXT string `json:"txt_record"`
		} `json:"agents"`
	}
	data, err := os.ReadFile(filepath.Join(f.dir, "state.json"))
	if err != nil {
		return nil, dnsid.DNSSECStateUnknown, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, dnsid.DNSSECStateUnknown, err
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "_dnsid."), ".")
	return []dnsid.TXTRecordRData{{Value: state.Agents[name].TXT, TTL: 300 * time.Second}}, dnsid.DNSSECStateUnknown, nil
}

func (f *fixture) FetchJSON(ctx context.Context, endpoint string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	response, err := f.client.Do(r)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err == nil && response.StatusCode != 200 {
		err = fmt.Errorf("%s: HTTP %d: %s", endpoint, response.StatusCode, data)
	}
	return data, nil, err
}

func (f *fixture) binding(ctx context.Context, p dnsid.PublicationConfig) (*c2sptlog.Client, jwk.Key) {
	f.t.Helper()
	response, err := f.client.Get(registryURL + "/dnsid-policy")
	must(f.t, err)
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	must(f.t, err)
	policy, err := c2sptlog.ParsePolicy(data)
	must(f.t, err)
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: f.client.Transport})
	must(f.t, err)
	binding, err := c2sptlog.New(p.LogRef, c2sptlog.WithPolicy(policy), c2sptlog.WithSource(source), c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
	must(f.t, err)
	data, _, err = f.FetchJSON(ctx, p.EntityKeyURL, dnsid.FetchOptions{})
	must(f.t, err)
	keys, err := jwk.Parse(data)
	must(f.t, err)
	entity, ok := keys.Key(0)
	if !ok {
		f.t.Fatal("no entity key")
	}
	return binding, entity
}

func (f *fixture) manager(reg *dnsid.AgentRegistration, key dnsid.KeyProvider, binding *c2sptlog.Client) *dnsid.IdentityManager {
	f.t.Helper()
	p := reg.PublicationConfig
	logs := dnsidlog.NewLogRegistry()
	must(f.t, logs.Register(c2sptlog.Method, func(string) dnsidlog.LogReader { return binding }))
	manager, err := dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{Domain: reg.Domain, GovernanceID: p.GovernanceID, PublishProfile: p.PublishProfile, KeyURL: p.KeyURL, EntityKeyURL: p.EntityKeyURL, LogRef: p.LogRef, StatusURL: p.StatusURL}}, key, dnsid.WithDNSResolver(f), dnsid.WithHTTPSFetcher(f), dnsid.WithLogRegistry(logs))
	must(f.t, err)
	return manager
}

type issuanceStore struct {
	t    *testing.T
	path string
}

func (s issuanceStore) CreateManagedIssuance(ctx context.Context, state *c2sptlog.ManagedIssuanceState) (*c2sptlog.ManagedIssuanceState, error) {
	if _, err := os.Stat(s.path); err == nil {
		return s.LoadManagedIssuance(ctx, state.Domain)
	}
	return nil, s.PersistManagedIssuance(ctx, state)
}
func (s issuanceStore) LoadManagedIssuance(context.Context, string) (*c2sptlog.ManagedIssuanceState, error) {
	var state c2sptlog.ManagedIssuanceState
	load(s.t, s.path, &state)
	return &state, nil
}
func (s issuanceStore) PersistManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) error {
	save(s.t, s.path, state)
	return nil
}

func TestV1Lifecycle(t *testing.T) {
	for _, selection := range selections() {
		t.Run(selection, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			dir := t.TempDir()
			if legacy {
				dir = os.Getenv("DNSID_V1_UPGRADE")
			}
			f := start(t, dir)
			api := newAPI(t, f.client, selection)
			keyPath := filepath.Join(dir, "key.json")
			key, err := dnsid.LoadOrCreateLocalKeyProvider(keyPath, dnsid.JoseAlgEdDSA)
			must(t, err)
			input := &dnsid.AgentRegistrationInput{Domain: "agent.dev.dnsid.test", PublicKeyJWK: key.JWK(), Name: "interop"}
			reg, err := api.RegisterAgent(ctx, input, "create")
			must(t, err)
			replay, err := api.RegisterAgent(ctx, input, "create")
			must(t, err)
			if replay.ID != reg.ID || replay.PublicationConfig != reg.PublicationConfig || replay.OIDCIssuerURL != reg.OIDCIssuerURL {
				t.Fatalf("creation replay changed bindings: %+v / %+v", reg, replay)
			}
			save(t, filepath.Join(dir, "registration.json"), reg)
			binding, entity := f.binding(ctx, reg.PublicationConfig)
			store := issuanceStore{t, filepath.Join(dir, "issuance.json")}
			blocked := false
			activation := c2sptlog.ManagedIssuanceActivationControllerFunc(func(_ context.Context, b bool) error { blocked = b; return nil })
			f.lose.Store(true)
			pending, err := c2sptlog.BeginManagedIssuance(ctx, c2sptlog.ManagedIssuanceOptions{Domain: reg.Domain, GovernanceID: reg.PublicationConfig.GovernanceID, Client: binding, EntityPublicKey: entity, KeyProvider: key, RegistryClient: api, IdempotencyKey: "issuance", Store: store, ActivationControl: activation})
			if err == nil || pending == nil || pending.Submission.State != dnsid.SubmissionStateIndeterminate || !blocked {
				t.Fatalf("lost issuance=%+v blocked=%v err=%v", pending, blocked, err)
			}
			save(t, filepath.Join(dir, "pending-issuance.json"), pending)
			initial, err := os.ReadFile(keyPath)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, "initial-key.json"), initial, 0600))
			accepted, err := c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: reg.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: key, RegistryClient: api, Store: store, ActivationControl: activation})
			must(t, err)
			if accepted.Submission.State != dnsid.SubmissionStateAccepted || *accepted.Submission.Index != 0 || !blocked {
				t.Fatalf("issuance=%+v", accepted)
			}
			manager := f.manager(reg, key, binding)
			_, err = manager.AwaitRegistryManagedPublication(ctx, api, &dnsid.WaitForStatusOptions{PollInterval: time.Millisecond, Timeout: 10 * time.Second})
			must(t, err)
			status, err := api.GetAgentStatus(ctx, reg.Domain)
			must(t, err)
			if status.ServerStatus != "READY" {
				t.Fatalf("v1 status=%+v", status)
			}
			_, err = c2sptlog.CompleteManagedIssuance(ctx, reg.Domain, store, activation)
			must(t, err)
			if blocked {
				t.Fatal("activation remained blocked")
			}
			checkSigning(t, ctx, manager, key)
			paused := false
			signing := c2sptlog.ApplicationSigningControllerFunc(func(_ context.Context, b bool) error { paused = b; return nil })
			rotationStore := c2sptlog.ManagedKeyRotationStoreFunc(func(_ context.Context, state *c2sptlog.ManagedKeyRotationState) error {
				save(t, filepath.Join(dir, "rotation.json"), state)
				return nil
			})
			f.lose.Store(true)
			rotation, err := c2sptlog.RotateManagedOperationalKey(ctx, c2sptlog.ManagedKeyRotationOptions{Domain: reg.Domain, Client: binding, KeyProvider: key, RegistryClient: api, IdempotencyKey: "rotation", Store: rotationStore, ApplicationSigning: signing, Publication: manager})
			if err == nil || rotation == nil || rotation.Activated || !paused {
				t.Fatalf("lost rotation=%+v paused=%v err=%v", rotation, paused, err)
			}
			save(t, filepath.Join(dir, "pending-rotation.json"), rotation)
			pendingKey, err := os.ReadFile(keyPath)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, "pending-key.json"), pendingKey, 0600))
			rotation, err = resumeRotation(ctx, binding, c2sptlog.ResumeManagedKeyRotationOptions{Rotation: rotation, KeyProvider: key, RegistryClient: api, Store: rotationStore, ApplicationSigning: signing, Publication: manager})
			must(t, err)
			if !rotation.Activated || paused || *rotation.Submission.Index != 1 {
				t.Fatalf("rotation=%+v paused=%v", rotation, paused)
			}
			checkSigning(t, ctx, manager, key)
			history, err := binding.RebuildHistory(ctx, reg.Domain)
			must(t, err)
			if len(history) != 2 || f.posts.Load() != 4 {
				t.Fatalf("history=%d submission posts=%d", len(history), f.posts.Load())
			}
			listed, err := api.ListAgents(ctx, &dnsid.ListAgentsOptions{Limit: 1})
			must(t, err)
			if len(listed.Agents) != 1 || listed.Agents[0].ID != reg.ID {
				t.Fatalf("list=%+v", listed)
			}
			onboarding, err := api.GetOrganizationOnboarding(ctx)
			must(t, err)
			if onboarding.MissingRequiredFields || onboarding.GI == nil {
				t.Fatalf("onboarding=%+v", onboarding)
			}
			// Keep the baseline stream active for the current SDK's upgrade checks.
			if !legacy {
				_, err = api.RetireAgent(ctx, reg.Domain, &dnsid.RetireAgentRequest{AgentID: reg.ID})
				must(t, err)
				history, err = binding.RebuildHistory(ctx, reg.Domain)
				must(t, err)
				if len(history) != 3 || history[2].Type != dnsidlog.LogEventRetirement {
					t.Fatalf("retirement history=%+v", history)
				}
			}
		})
	}
}

func checkSigning(t *testing.T, ctx context.Context, manager *dnsid.IdentityManager, key dnsid.KeyProvider) {
	t.Helper()
	profile := jose.NewFromIdentityManager(manager, key, jose.Config{})
	compact, err := profile.CreateJWS([]byte("interop"))
	must(t, err)
	payload, _, err := profile.VerifyJWS(ctx, compact)
	must(t, err)
	if !bytes.Equal(payload, []byte("interop")) {
		t.Fatal("signed payload changed")
	}
}
