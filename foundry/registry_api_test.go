//go:build dnsid_foundry

package foundry

import (
	"context"
	"errors"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
)

func TestNew_RejectsWrappedAlternateContract(t *testing.T) {
	client, err := dnsid.NewRegistryClientWithOptions("https://registry.example", dnsid.WithRegistryAPI(dnsid.RegistryAPIV2))
	if err != nil {
		t.Fatal(err)
	}
	wrapped := struct{ RegistryClient }{client}
	_, err = New(config.Loaded{}, Dependencies{RegistryClient: wrapped})
	var unsupported *dnsid.RegistryUnsupportedError
	if !errors.As(err, &unsupported) {
		t.Fatalf("wrapped client bypassed contract check: %v", err)
	}
}

func TestRecovery_RequiresV1Contract(t *testing.T) {
	fixture := newFixture(t)
	if _, err := fixture.client.Create(context.Background(), "target"); err != nil {
		t.Fatal(err)
	}
	doc := fixture.document("target")
	for _, api := range []dnsid.RegistryAPI{"", dnsid.RegistryAPIV2} {
		doc.RegistryAPI = api
		if _, err := doc.Export(); err == nil {
			t.Fatalf("accepted recovery API %q", api)
		}
	}
}

func TestNew_RejectsAlternateContractBeforeSetup(t *testing.T) {
	_, err := New(config.Loaded{Registry: config.Registry{API: dnsid.RegistryAPIV2}}, Dependencies{})
	var unsupported *dnsid.RegistryUnsupportedError
	if !errors.As(err, &unsupported) {
		t.Fatalf("expected unsupported contract before key or store setup, got %v", err)
	}
}
