// This file only compiles inside the legacy SDK's foundry package (see the
// comment on TestExportLegacyRegistryRecovery): it uses that package's
// unexported test fixture, so the dnsid_legacy_export tag keeps it out of this
// repository's builds.

//go:build dnsid_foundry && dnsid_legacy_export

package foundry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// Regenerates ../fixtures from the pre-registry SDK: copy this file into an
// archive of 8e2402a as foundry/legacy_export_test.go and run
// DNSID_LEGACY_FOUNDRY_DIR=<dir> go test -tags "dnsid_foundry dnsid_legacy_export" -run TestExportLegacyRegistryRecovery ./foundry.
func TestExportLegacyRegistryRecovery(t *testing.T) {
	dir := os.Getenv("DNSID_LEGACY_FOUNDRY_DIR")
	if dir == "" {
		t.Fatal("DNSID_LEGACY_FOUNDRY_DIR is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	key, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(dir, "key.json"), dnsid.JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	entity, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(dir, "entity.json"), dnsid.JoseAlgES256)
	if err != nil {
		t.Fatal(err)
	}
	f.operational, f.entity = key, entity
	f.publish(key, f.gi, testLR, dnsid.AgentStateActive)
	f.client = f.newClient(key, f.store)
	f.registry.submitErr = errors.New("lost submission response")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.registry.beforeSubmit = cancel
	id, err := f.client.Create(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = id.Active(ctx); err == nil {
		t.Fatal("expected unresolved issuance")
	}
	export := func(name string) {
		t.Helper()
		data, err := f.document("legacy").Export()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	export("pending.json")
	f.registry.beforeSubmit = nil
	id, err = f.client.Create(context.Background(), "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	export("complete.json")
}
