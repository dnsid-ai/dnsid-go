//go:build dnsid_foundry

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/foundry"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 4 || (args[0] != "create" && args[0] != "resume" && args[0] != "sandbox") {
		return fmt.Errorf("usage: registration-smoke <create|resume|sandbox> <deployment.json> <state-dir> <name>")
	}
	if os.Getenv("DNSID_SMOKE_ALLOW_CREATE") != "1" {
		return fmt.Errorf("set DNSID_SMOKE_ALLOW_CREATE=1: this test creates Live and sandbox identities and retains their keys and recovery state")
	}
	mode, deployment, directory, name := args[0], args[1], args[2], args[3]
	if err := foundry.ValidateName(name); err != nil {
		return err
	}
	loaded, err := config.LoadDeploymentFile(deployment)
	if err != nil {
		return err
	}
	if err := checkTarget(loaded.Registry.RegistryURL); err != nil {
		return err
	}
	if loaded.Registry.API != "" && loaded.Registry.API != dnsid.RegistryAPIV1 {
		return fmt.Errorf("these registration flows require registry API v1")
	}
	store, err := foundry.NewFileFoundryStore(directory)
	if err != nil {
		return err
	}
	transport := loaded.Dnsid.Transport
	target, _ := url.Parse(loaded.Registry.RegistryURL)
	if target.Hostname() != "api.dev.dnsid.ai" {
		transport.PrivateAddressHosts = append(append([]string(nil), transport.PrivateAddressHosts...), target.Hostname())
	}
	httpClient, err := dnsid.CreateDnsidHTTPClient(transport)
	if err != nil {
		return err
	}
	guard := &proofGuard{base: httpClient.Transport}
	httpClient.Transport = guard
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := dnsid.NewRegistryClientWithOptions(loaded.Registry.RegistryURL,
		dnsid.WithRegistryAPI(dnsid.RegistryAPIV1), dnsid.WithRegistryHTTPClient(httpClient),
		dnsid.WithAuthToken(os.Getenv("DNSID_API_KEY")))
	if err != nil {
		return err
	}
	if mode == "sandbox" {
		err = sandbox(ctx, client, directory, name)
	} else {
		err = live(ctx, client, loaded, store, name, mode == "resume")
	}
	return errors.Join(err, guard.check())
}

func checkTarget(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("registry must be a loopback URL or https://api.dev.dnsid.ai, without credentials, query or fragment")
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if (local && (u.Scheme == "http" || u.Scheme == "https")) || (u.Hostname() == "api.dev.dnsid.ai" && u.Scheme == "https") {
		return nil
	}
	return fmt.Errorf("refusing registration outside loopback or https://api.dev.dnsid.ai")
}

// Fail locally before a deprecated request can reach either server.
type proofGuard struct {
	base     http.RoundTripper
	mu       sync.Mutex
	rejected int
}

func (g *proofGuard) RoundTrip(request *http.Request) (*http.Response, error) {
	g.mu.Lock()
	path := strings.TrimRight(request.URL.Path, "/")
	forbidden := strings.HasSuffix(path, "/proof") || strings.HasSuffix(path, "/proof/reissue") || strings.HasSuffix(path, "/challenge")
	if forbidden {
		g.rejected++
	}
	g.mu.Unlock()
	if forbidden {
		return nil, fmt.Errorf("FAIL: SDK attempted a retired registration endpoint")
	}
	return g.base.RoundTrip(request)
}

func (g *proofGuard) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rejected != 0 {
		return fmt.Errorf("FAIL: observed %d retired registration requests", g.rejected)
	}
	return nil
}

type binding struct {
	identity, domain, request, publicKey string
}

func recovery(ctx context.Context, store foundry.FoundryStore, key foundry.OperationKey) (doc *foundry.RecoveryDocument, err error) {
	lease, err := store.Lock(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	return lease.Load(ctx)
}

func savedBinding(doc *foundry.RecoveryDocument) binding {
	return binding{doc.IdentityID, doc.Domain, doc.RequestID, string(doc.InitialPublicKey)}
}

func live(ctx context.Context, registry *dnsid.HTTPRegistryClient, loaded config.Loaded, store foundry.FoundryStore, name string, resume bool) error {
	onboarding, err := registry.GetOrganizationOnboarding(ctx)
	if err != nil {
		return err
	}
	key := foundry.OperationKey{RegistryURL: registry.RegistryTarget().RegistryURL, OrganizationID: onboarding.OrganizationID, Name: name}
	before, err := recovery(ctx, store, key)
	if err != nil {
		return err
	}
	if resume && before == nil {
		return fmt.Errorf("resume requires the saved create result; refusing to create a replacement")
	}
	client, err := foundry.New(loaded, foundry.Dependencies{RegistryClient: registry, Store: store})
	if err != nil {
		return err
	}
	identity, err := client.Create(ctx, name)
	if err != nil {
		return err
	}
	doc, err := recovery(ctx, store, key)
	if err != nil {
		return err
	}
	if doc == nil || doc.IdentityID == "" || doc.Domain == "" || doc.RequestID == "" || len(doc.InitialPublicKey) == 0 || doc.Domain != identity.Domain() {
		return fmt.Errorf("FAIL: create did not save the identity, domain, operation and public key")
	}
	if before != nil && savedBinding(before) != savedBinding(doc) {
		return fmt.Errorf("FAIL: reopening changed the saved Live identity binding")
	}
	if !resume {
		fmt.Printf("PASS Live create: %s; recovery saved (not yet ACTIVE)\n", identity.Domain())
		return nil
	}
	bindingBefore := savedBinding(doc)
	if _, err := identity.Active(ctx); err != nil {
		return fmt.Errorf("live Active failed; keep the state directory and retry resume, not a new name: %w", err)
	}
	after, err := recovery(ctx, store, key)
	if err != nil {
		return err
	}
	if after == nil || savedBinding(after) != bindingBefore || after.Phase != "complete" || identity.State() != dnsid.AgentStateActive {
		return fmt.Errorf("FAIL: recovery did not complete the same identity with public ACTIVE evidence")
	}
	fmt.Printf("PASS Live recovery: %s is ACTIVE; identity, operation and key preserved\n", identity.Domain())
	return nil
}

func sandbox(ctx context.Context, registry *dnsid.HTTPRegistryClient, directory, name string) error {
	provider, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(directory, "sandbox-key.json"), dnsid.JoseAlgEdDSA)
	if err != nil {
		return err
	}
	// The same state and name replay the same creation, including after response loss.
	hash := sha256.Sum256([]byte(name + "\x00" + provider.ListKeyIds()[0]))
	created, err := registry.CreateAgentWithIdempotencyKey(ctx, &dnsid.CreateAgentRequest{
		Environment: "sandbox", Managed: true, PublicKey: provider.JWK(),
	}, fmt.Sprintf("go-smoke-nonlive-%x", hash))
	if err != nil {
		return err
	}
	fmt.Printf("Non-Live sandbox identity: %s (key retained in state directory)\n", created.Domain)
	before, err := registry.GetAgentStatus(ctx, created.Domain)
	if err != nil {
		return err
	}
	if before.ID != created.ID || before.Domain != created.Domain {
		return fmt.Errorf("FAIL: sandbox registration identity mismatch")
	}
	fmt.Printf("PASS sandbox registration: %s\n", created.Domain)
	return nil
}
