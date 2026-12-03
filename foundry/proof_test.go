//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func TestCreate_ContinuesFromAssignedIdentityWithoutProof(t *testing.T) {
	f := newFixture(t)
	f.registry.status = "PROVISIONING"
	f.registry.statuses = []string{"PROVISIONING", "VERIFIED"}
	id, err := f.client.Create(context.Background(), "no-proof")
	if err != nil {
		t.Fatal(err)
	}
	if saved := f.document("no-proof"); saved.Phase != "identity-known" || saved.Domain != testDomain || saved.IdentityID != "agent-id" {
		t.Fatal("create did not record the assigned identity")
	}
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.registry.createCalls != 1 || f.document("no-proof").Phase != "complete" {
		t.Fatal("assigned identity did not complete without a proof exchange")
	}
}

func TestParseRecoveryDocument_LegacyProofPendingResumes(t *testing.T) {
	f := newFixture(t)
	if _, err := f.client.Create(context.Background(), "legacy"); err != nil {
		t.Fatal(err)
	}
	key := OperationKey{f.client.loaded.Registry.RegistryURL, testOrg, "legacy"}
	path := filepath.Join(f.store.directory, key.digest()+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatal(err)
	}
	// A document saved by an SDK that still ran the Live nonce exchange.
	obj["phase"] = "proof-pending"
	obj["proof"] = map[string]any{"challenge": "nonce", "challengeMessage": "e30", "outcome": "submitting", "signature": "c2ln"}
	legacy, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ParseRecoveryDocument(legacy)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := doc.Export()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Phase != "identity-known" || bytes.Contains(exported, []byte(`"proof"`)) {
		t.Fatal("legacy proof state was not retired")
	}
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := f.client.Create(context.Background(), "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.registry.createCalls != 1 || f.document("legacy").Phase != "complete" {
		t.Fatal("legacy recovery recreated the identity or did not complete")
	}
}

type lateSigner struct {
	dnsid.KeyProvider
	err error
}

func (p *lateSigner) Sign(data []byte) (*dnsid.KeySignature, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.KeyProvider.Sign(data)
}

func TestActive_LateSignatureResumesAssignedIdentity(t *testing.T) {
	f := newFixture(t)
	provider := &lateSigner{KeyProvider: f.operational}
	f.client.deps.KeyProvider = provider
	id, err := f.client.Create(context.Background(), "late")
	if err != nil {
		t.Fatal(err)
	}
	provider.err = errors.New("signer unavailable")
	_, err = id.Active(context.Background())
	if !errors.Is(err, provider.err) {
		t.Fatal(err)
	}
	if saved := f.document("late"); saved.Phase != "identity-known" || saved.Domain != testDomain {
		t.Fatal("missing signature lost the assigned identity")
	}
	provider.err = nil
	if _, err := id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.registry.createCalls != 1 || f.document("late").Phase != "complete" {
		t.Fatal("late signature did not resume the same identity")
	}
}
