//go:build dnsid_foundry

package foundry

import (
	"errors"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
)

func TestNew_RejectsAlternateContractBeforeSetup(t *testing.T) {
	_, err := New(config.Loaded{Registry: config.Registry{API: dnsid.RegistryAPIV2}}, Dependencies{})
	var unsupported *dnsid.RegistryUnsupportedError
	if !errors.As(err, &unsupported) {
		t.Fatalf("expected unsupported contract before key or store setup, got %v", err)
	}
}
