package dnsid

import (
	"errors"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

func newChainE2EManager(t *testing.T) (*IdentityManager, *LocalKeyProvider, *LocalKeyProvider) {
	t.Helper()
	entityKP := GenerateEd25519KeyProvider()
	masterKP := GenerateEd25519KeyProvider()
	registry := dnsidlog.NewLogRegistry()
	if err := registry.Register("test", func(string) dnsidlog.LogReader { return &testWriteLog{} }); err != nil {
		t.Fatalf("Register: %v", err)
	}
	manager, err := NewIdentityManager(Config{Identity: &IdentityConfig{
		Domain:       "agent.example.com",
		GovernanceID: "example.com",
		LogRef:       "test:agent",
		StatusURL:    "https://agent.example.com/status.json",
	}}, GenerateES256KeyProvider(), WithEntityKeyProvider(entityKP), WithMasterKeyProvider(masterKP), WithLogRegistry(registry))
	if err != nil {
		t.Fatalf("NewIdentityManager: %v", err)
	}
	return manager, entityKP, masterKP
}

// parsedEntityKeySet parses the manager's published ek set into the served
// entity-keys model the verifier uses.
func parsedEntityKeySet(t *testing.T, manager *IdentityManager) *servedEntityKeys {
	t.Helper()
	jwks := manager.GetEntityKeySet()
	if jwks == nil {
		t.Fatal("GetEntityKeySet returned nil")
	}
	served, err := parseServedEntityKeys(jwks.Raw())
	if err != nil {
		t.Fatalf("parseServedEntityKeys: %v", err)
	}
	return served
}

func TestEntityKeyRotation_EndToEnd(t *testing.T) {
	manager, entityKP, masterKP := newChainE2EManager(t)
	rootThumb := thumbOf(t, entityKP)
	masterThumb := thumbOf(t, masterKP)

	// The published ek set before any rotation: master + current chain root.
	served := parsedEntityKeySet(t, manager)
	if served.master.thumbprint != masterThumb || served.current.thumbprint != rootThumb || len(served.superseded) != 0 {
		t.Fatalf("initial served set: master=%q current=%q superseded=%d", served.master.thumbprint, served.current.thumbprint, len(served.superseded))
	}

	// A record signed before the rotation, under the chain root.
	rec := testTXTRecord("example.com")
	sig, err := signRecordWithKeyProvider(rec, entityKP, rootThumb)
	if err != nil {
		t.Fatalf("signRecordWithKeyProvider: %v", err)
	}
	rec.Signature = sig

	rotation, err := manager.RotateEntityKey()
	if err != nil {
		t.Fatalf("RotateEntityKey: %v", err)
	}
	event := rotation.Event
	if event.Type != dnsidlog.LogEventEntityKeyRotation || event.GovernanceID != "example.com" {
		t.Fatalf("event = %+v", event)
	}
	if event.PreviousEntityThumbprint != rootThumb || event.NewEntityThumbprint != rotation.NewThumbprint {
		t.Fatalf("event thumbprints: prev=%q new=%q", event.PreviousEntityThumbprint, event.NewEntityThumbprint)
	}
	if event.ChainRootThumbprint != rootThumb {
		t.Fatalf("event chain root = %q, want %q", event.ChainRootThumbprint, rootThumb)
	}
	if event.PreviousEntitySignature == "" {
		t.Fatal("ENTITY_KEY_ROTATION must be signed by the previous record-signing key")
	}
	cert, err := parseEntityKeyCertificate(rotation.SuccessionCertificate)
	if err != nil {
		t.Fatalf("succession certificate: %v", err)
	}
	if !cert.issuedAt.Equal(event.Timestamp) {
		t.Fatalf("event timestamp %v != certificate iat %v", event.Timestamp, cert.issuedAt)
	}

	// Nothing served changes until the rotation commits.
	served = parsedEntityKeySet(t, manager)
	if served.current.thumbprint != rootThumb || len(served.superseded) != 0 {
		t.Fatalf("prepared rotation changed the served set: %+v", served.thumbprints())
	}

	if err := manager.CommitEntityKeyRotation(rotation); err != nil {
		t.Fatalf("CommitEntityKeyRotation: %v", err)
	}
	served = parsedEntityKeySet(t, manager)
	if served.current.thumbprint != rotation.NewThumbprint {
		t.Fatalf("current = %q, want %q", served.current.thumbprint, rotation.NewThumbprint)
	}
	if len(served.superseded) != 1 || served.superseded[0].thumbprint != rootThumb {
		t.Fatalf("superseded = %+v, want the old chain root", served.superseded)
	}

	// The pre-rotation record still verifies under the served superseded key.
	if err := verifyRecordSignatureWithJWKS(rec, manager.GetEntityKeySet().Raw()); err != nil {
		t.Fatalf("pre-rotation record no longer verifies: %v", err)
	}

	// A record signed after the commit signs with the successor, bound to the
	// same chain root, and verifies against the published set.
	rec2 := testTXTRecord("example.com")
	sig2, err := signRecordWithKeyProvider(rec2, entityKP, rootThumb)
	if err != nil {
		t.Fatalf("signRecordWithKeyProvider after rotation: %v", err)
	}
	rec2.Signature = sig2
	parsed, err := parseRecordSignatureValue(sig2)
	if err != nil {
		t.Fatalf("parseRecordSignatureValue: %v", err)
	}
	if parsed.thumbprint != rotation.NewThumbprint {
		t.Fatalf("post-rotation signer = %q, want %q", parsed.thumbprint, rotation.NewThumbprint)
	}
	if err := verifyRecordSignatureWithJWKS(rec2, manager.GetEntityKeySet().Raw()); err != nil {
		t.Fatalf("post-rotation record does not verify: %v", err)
	}

	// A stale prepared rotation (not extending the committed current key) is
	// rejected.
	second, err := manager.RotateEntityKey()
	if err != nil {
		t.Fatalf("second RotateEntityKey: %v", err)
	}
	third, err := manager.RotateEntityKey()
	if err != nil {
		t.Fatalf("third RotateEntityKey: %v", err)
	}
	if err := manager.CommitEntityKeyRotation(second); err != nil {
		t.Fatalf("committing second rotation: %v", err)
	}
	if err := manager.CommitEntityKeyRotation(third); err == nil {
		t.Fatal("stale rotation was committed")
	}
}

func TestEntityKeyReset_EndToEnd(t *testing.T) {
	manager, entityKP, masterKP := newChainE2EManager(t)
	rootThumb := thumbOf(t, entityKP)
	masterThumb := thumbOf(t, masterKP)

	// Build a two-key chain, then a record under it.
	rotation, err := manager.RotateEntityKey()
	if err != nil {
		t.Fatalf("RotateEntityKey: %v", err)
	}
	if err := manager.CommitEntityKeyRotation(rotation); err != nil {
		t.Fatalf("CommitEntityKeyRotation: %v", err)
	}
	rec := testTXTRecord("example.com")
	sig, err := signRecordWithKeyProvider(rec, entityKP, rootThumb)
	if err != nil {
		t.Fatalf("signRecordWithKeyProvider: %v", err)
	}
	rec.Signature = sig

	if _, err := manager.ResetEntityKeyChain("mystery"); err == nil {
		t.Fatal("invalid reset reason was accepted")
	}

	reset, err := manager.ResetEntityKeyChain(dnsidlog.EntityKeyResetReasonKeyCompromise)
	if err != nil {
		t.Fatalf("ResetEntityKeyChain: %v", err)
	}
	event := reset.Event
	if event.Type != dnsidlog.LogEventEntityKeyReset || event.Reason != dnsidlog.EntityKeyResetReasonKeyCompromise {
		t.Fatalf("event = %+v", event)
	}
	if event.MasterThumbprint != masterThumb || event.MasterSignature == "" {
		t.Fatalf("reset must be master-signed: thumb=%q sig=%q", event.MasterThumbprint, event.MasterSignature)
	}
	if event.NewEntityThumbprint != reset.NewThumbprint || event.ChainRootThumbprint != reset.NewThumbprint {
		t.Fatalf("reset event roots: new=%q chainRoot=%q want %q", event.NewEntityThumbprint, event.ChainRootThumbprint, reset.NewThumbprint)
	}
	cert, err := parseEntityKeyCertificate(reset.MasterCertificate)
	if err != nil {
		t.Fatalf("master certificate: %v", err)
	}
	if cert.typ != CertificateTypeMaster || !cert.issuedAt.Equal(event.Timestamp) {
		t.Fatalf("certificate typ=%q iat=%v, event timestamp=%v", cert.typ, cert.issuedAt, event.Timestamp)
	}

	if err := manager.CommitEntityKeyReset(reset); err != nil {
		t.Fatalf("CommitEntityKeyReset: %v", err)
	}
	served := parsedEntityKeySet(t, manager)
	if served.current.thumbprint != reset.NewThumbprint || len(served.superseded) != 0 {
		t.Fatalf("post-reset served set: current=%q superseded=%d", served.current.thumbprint, len(served.superseded))
	}
	for _, old := range []string{rootThumb, rotation.NewThumbprint} {
		if served.locate(old) != nil {
			t.Fatalf("replaced key %q is still served after the reset", old)
		}
	}

	// The record signed under the replaced chain no longer verifies against
	// the served set alone (its key is not served: log fallback territory).
	err = verifyRecordSignatureWithJWKS(rec, manager.GetEntityKeySet().Raw())
	if err == nil {
		t.Fatal("replaced-chain record verified against the post-reset set")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("error %v is not a VerificationError", err)
	}

	// A new record under the new chain root verifies.
	rec2 := testTXTRecord("example.com")
	sig2, err := signRecordWithKeyProvider(rec2, entityKP, reset.NewThumbprint)
	if err != nil {
		t.Fatalf("signRecordWithKeyProvider after reset: %v", err)
	}
	rec2.Signature = sig2
	if err := verifyRecordSignatureWithJWKS(rec2, manager.GetEntityKeySet().Raw()); err != nil {
		t.Fatalf("post-reset record does not verify: %v", err)
	}
}
