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
	"unicode/utf8"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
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
	if len(args) != 3 {
		return fmt.Errorf("usage: registration-smoke <deployment.json> <state-dir> <name>")
	}
	if os.Getenv("DNSID_SMOKE_ALLOW_CREATE") != "1" {
		return fmt.Errorf("set DNSID_SMOKE_ALLOW_CREATE=1: this test creates a sandbox identity and retains its key")
	}
	deployment, directory, name := args[0], args[1], args[2]
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 255 {
		return fmt.Errorf("name must contain 1–255 Unicode scalar values")
	}
	loaded, err := config.LoadDeploymentFile(deployment)
	if err != nil {
		return err
	}
	if err := checkTarget(loaded.Registry.RegistryURL); err != nil {
		return err
	}
	if loaded.Registry.API != "" && loaded.Registry.API != dnsid.RegistryAPIV1 {
		return fmt.Errorf("sandbox registration requires registry API v1")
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
	return errors.Join(sandbox(ctx, client, directory, name), guard.check())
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
