//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func TestFoundryLegacyRegistryRecovery(t *testing.T) {
	dir := os.Getenv("DNSID_LEGACY_FOUNDRY_DIR")
	if dir == "" {
		dir = filepath.Join("..", "testdata", "foundry-upgrade", "fixtures")
	}
	for _, name := range []string{"pending.json", "complete.json"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(`"registryApi"`)) || bytes.Contains(data, []byte(`"registry_target"`)) {
				t.Fatal("fixture was not produced by the legacy SDK")
			}
			doc, err := ParseRecoveryDocument(data)
			if err != nil {
				t.Fatal(err)
			}
			if doc.RegistryAPI != dnsid.RegistryAPIV1 {
				t.Fatalf("legacy API=%q", doc.RegistryAPI)
			}
			key, err := dnsid.NewLocalKeyProvider(filepath.Join(dir, "key.json"))
			if err != nil {
				t.Fatal(err)
			}
			entity, err := dnsid.NewLocalKeyProvider(filepath.Join(dir, "entity.json"))
			if err != nil {
				t.Fatal(err)
			}
			f := newFixture(t)
			f.operational, f.entity = key, entity
			f.publish(key, f.gi, testLR, dnsid.AgentStateActive)
			if err = f.store.Import(ctx, data); err != nil {
				t.Fatal(err)
			}
			f.client = f.newClient(key, f.store)
			f.registry.name = doc.Name
			f.registry.initial = doc.InitialPublicKey
			f.registry.requestID = doc.RequestID
			_, prepared, err := c2sptlog.ParsePreparedIssuance(doc.Issuance.Operation.EntryBytes)
			if err != nil {
				t.Fatal(err)
			}
			event, err := prepared.Event()
			if err != nil {
				t.Fatal(err)
			}
			// The submitted bytes already exist in the original stream.
			f.log.events = append(f.log.events, event)
			id, err := f.client.Create(ctx, doc.Name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = id.Active(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err = id.Sign([]byte("upgrade")); err != nil {
				t.Fatal(err)
			}
			wantSubmissions := 0
			if name == "pending.json" {
				wantSubmissions = 1
			}
			if f.registry.createCalls != 0 || f.registry.prepareCalls != 0 || len(f.registry.submissions) != wantSubmissions {
				t.Fatal("recovery recreated or prepared a new identity")
			}
			if wantSubmissions == 1 && (!bytes.Equal(f.registry.submissions[0], doc.Issuance.Operation.EntryBytes) || f.registry.keys[0] != doc.Issuance.Operation.IdempotencyKey) {
				t.Fatal("v1 retry changed bytes or idempotency key")
			}
			saved := f.document(doc.Name)
			if saved.Phase != "complete" || saved.IdentityID != doc.IdentityID || saved.RegistryURL != doc.RegistryURL || !bytes.Equal(saved.Issuance.Operation.EntryBytes, doc.Issuance.Operation.EntryBytes) {
				t.Fatal("recovery changed saved bindings or bytes")
			}
		})
	}
}
