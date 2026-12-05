//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func TestRotationDocumentPortableBytes(t *testing.T) {
	f := newFixture(t)
	if _, err := f.client.Create(context.Background(), "agent"); err != nil {
		t.Fatal(err)
	}
	doc := f.document("agent")
	raw := []byte{0xfb, 0xff, 0x01, 0x02}
	doc.Rotation = &c2sptlog.ManagedKeyRotationState{EntryBytes: raw}
	doc.LastRotation = &c2sptlog.ManagedKeyRotationState{EntryBytes: raw}
	doc.FailedRotation = &c2sptlog.ManagedKeyRotationState{EntryBytes: raw}
	doc.RotationIntent = &RotationIntent{ID: "operation", Kid: "pending"}
	exported, err := doc.Export()
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err = json.Unmarshal(exported, &object); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"rotation", "lastRotation", "failedRotation"} {
		if got := object[member].(map[string]any)["entry_bytes"]; got != base64.RawURLEncoding.EncodeToString(raw) {
			t.Fatalf("nonportable bytes: %v", got)
		}
	}
	decoded, err := ParseRecoveryDocument(exported)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Rotation.EntryBytes, raw) || !bytes.Equal(decoded.LastRotation.EntryBytes, raw) {
		t.Fatal("rotation bytes changed")
	}
	again, err := decoded.Export()
	if err != nil || !bytes.Equal(again, exported) {
		t.Fatalf("unstable round trip: %v", err)
	}
	// Accept existing Go-only snapshots on read, but normalize every export.
	for _, member := range []string{"rotation", "lastRotation", "failedRotation"} {
		object[member].(map[string]any)["entry_bytes"] = base64.StdEncoding.EncodeToString(raw)
	}
	legacy, _ := json.Marshal(object)
	decoded, err = ParseRecoveryDocument(legacy)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := decoded.Export()
	if err != nil || !bytes.Equal(normalized, exported) {
		t.Fatalf("legacy bytes not normalized: %v", err)
	}
	object["rotation"].(map[string]any)["entry_bytes"] = "invalid*base64"
	invalid, _ := json.Marshal(object)
	if _, err = ParseRecoveryDocument(invalid); err == nil {
		t.Fatal("invalid rotation bytes accepted")
	}
}

func TestRotationDoesNotRetryPermanentActivation(t *testing.T) {
	failed := &c2sptlog.ManagedKeyRotationActivationError{Err: dnsid.NewValidationError("provider binding changed", nil)}
	calls := 0
	_, err := waitForRotation(context.Background(), func() (*c2sptlog.ManagedKeyRotationState, error) { calls++; return nil, failed })
	if !errors.Is(err, failed) || calls != 1 {
		t.Fatalf("permanent activation retried: calls=%d error=%v", calls, err)
	}
}

func TestRotateCannotClearUnrelatedPause(t *testing.T) {
	f := newFixture(t)
	id, err := f.client.Create(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	lease, err := f.store.Lock(context.Background(), id.key)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := lease.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	doc.SigningPaused = true
	if err = lease.Save(context.Background(), doc); err != nil {
		t.Fatal(err)
	}
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = id.Rotate(context.Background()); !isKind(err, Unresolved) {
		t.Fatalf("non-rotation pause was cleared: %v", err)
	}
	after := f.document("agent")
	if !after.SigningPaused || after.RotationIntent != nil {
		t.Fatal("saved pause was changed")
	}
	var paused *SigningPaused
	reopened, err := f.client.Create(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reopened.Sign([]byte("paused")); !errors.As(err, &paused) {
		t.Fatal("reopen enabled paused signer")
	}
}
