//go:build !legacy

package interop_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func resumeRotation(ctx context.Context, binding *c2sptlog.Client, opts c2sptlog.ResumeManagedKeyRotationOptions) (*c2sptlog.ManagedKeyRotationState, error) {
	opts.Client = binding
	return c2sptlog.ResumeManagedOperationalKeyRotation(ctx, opts)
}

const legacy = false

func selections() []string { return []string{"default", "v1"} }
func newAPI(t *testing.T, client *http.Client, selection string) *dnsid.HTTPRegistryClient {
	t.Helper()
	opts := []dnsid.RegistryClientOption{dnsid.WithRegistryHTTPClient(client), dnsid.WithAuthToken("local-test")}
	if selection == "v1" {
		opts = append(opts, dnsid.WithRegistryAPI(dnsid.RegistryAPIV1))
	}
	api, err := dnsid.NewRegistryClientWithOptions(registryURL, opts...)
	must(t, err)
	return api
}

func TestV1Upgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := os.Getenv("DNSID_V1_UPGRADE")
	f := start(t, dir)
	api := newAPI(t, f.client, "default")
	var reg dnsid.AgentRegistration
	load(t, filepath.Join(dir, "registration.json"), &reg)
	if reg.RegistryAPI != "" {
		t.Fatal("baseline registration already has an API")
	}
	current, err := api.GetRegistration(ctx, reg.Domain)
	must(t, err)
	if current.ID != reg.ID || current.RegistryURL != reg.RegistryURL || current.RegistryAPI != dnsid.RegistryAPIV1 || current.PublicationConfig != reg.PublicationConfig {
		t.Fatalf("bindings changed: %+v / %+v", current, reg)
	}
	binding, entity := f.binding(ctx, reg.PublicationConfig)
	initialKey, err := dnsid.NewLocalKeyProvider(filepath.Join(dir, "initial-key.json"))
	must(t, err)
	var issuance c2sptlog.ManagedIssuanceState
	load(t, filepath.Join(dir, "pending-issuance.json"), &issuance)
	if issuance.RegistryTarget != (dnsid.RegistryConfig{}) {
		t.Fatal("baseline issuance already has a target")
	}
	store := issuanceStore{t, filepath.Join(dir, "upgrade-issuance.json")}
	save(t, store.path, &issuance)
	blocked := false
	activation := c2sptlog.ManagedIssuanceActivationControllerFunc(func(_ context.Context, b bool) error { blocked = b; return nil })
	recovered, err := c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: reg.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: initialKey, RegistryClient: api, Store: store, ActivationControl: activation})
	must(t, err)
	if recovered.Submission.State != dnsid.SubmissionStateAccepted || *recovered.Submission.Index != 0 || !blocked || !bytes.Equal(recovered.EntryBytes, issuance.EntryBytes) || recovered.RegistryTarget != api.RegistryTarget() {
		t.Fatalf("recovered issuance=%+v", recovered)
	}
	var rotation c2sptlog.ManagedKeyRotationState
	load(t, filepath.Join(dir, "pending-rotation.json"), &rotation)
	if rotation.RegistryTarget != (dnsid.RegistryConfig{}) {
		t.Fatal("baseline rotation already has a target")
	}
	key, err := dnsid.NewLocalKeyProvider(filepath.Join(dir, "pending-key.json"))
	must(t, err)
	manager := f.manager(&reg, key, binding)
	paused := false
	rotationStore := c2sptlog.ManagedKeyRotationStoreFunc(func(_ context.Context, state *c2sptlog.ManagedKeyRotationState) error {
		save(t, filepath.Join(dir, "upgrade-rotation.json"), state)
		return nil
	})
	result, err := c2sptlog.ResumeManagedOperationalKeyRotation(ctx, c2sptlog.ResumeManagedKeyRotationOptions{Client: binding, Rotation: &rotation, KeyProvider: key, RegistryClient: api, Store: rotationStore, ApplicationSigning: c2sptlog.ApplicationSigningControllerFunc(func(_ context.Context, b bool) error { paused = b; return nil }), Publication: manager})
	must(t, err)
	if !result.Activated || paused || !bytes.Equal(result.EntryBytes, rotation.EntryBytes) || result.RegistryTarget != api.RegistryTarget() {
		t.Fatalf("recovered rotation=%+v", result)
	}
	checkSigning(t, ctx, manager, key)
	history, err := binding.RebuildHistory(ctx, reg.Domain)
	must(t, err)
	if len(history) != 2 || f.posts.Load() != 2 {
		t.Fatalf("upgrade duplicated entries: history=%d posts=%d", len(history), f.posts.Load())
	}
}

func TestV1RejectsWrongAPI(t *testing.T) {
	f := start(t, t.TempDir())
	var calls int
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { calls++; return f.client.Transport.RoundTrip(r) })}
	api, err := dnsid.NewRegistryClientWithOptions(registryURL, dnsid.WithRegistryAPI(dnsid.RegistryAPIV2), dnsid.WithRegistryHTTPClient(client), dnsid.WithAuthToken("local-test"))
	must(t, err)
	if _, err = api.ListAgents(context.Background(), nil); err == nil || calls != 1 {
		t.Fatalf("wrong API err=%v calls=%d", err, calls)
	}
}
