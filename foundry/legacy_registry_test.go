//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFoundryLegacyRegistryRecoveryRequiresOperationID(t *testing.T) {
	dir := os.Getenv("DNSID_LEGACY_FOUNDRY_DIR")
	if dir == "" {
		dir = filepath.Join("..", "testdata", "foundry-upgrade", "fixtures")
	}
	for _, name := range []string{"pending.json", "complete.json"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(`"registryApi"`)) || bytes.Contains(data, []byte(`"registry_target"`)) || bytes.Contains(data, []byte(`"operation_id"`)) {
				t.Fatal("fixture was not produced by the legacy SDK")
			}
			if _, err := ParseRecoveryDocument(data); err == nil {
				t.Fatal("legacy issuance without an explicit operation ID was accepted")
			}
		})
	}
}
