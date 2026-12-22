package c2sptlog

import (
	"errors"
	"os"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

func TestPrepareCommittedIssuance_Countersigning(t *testing.T) {
	ctx := t.Context()
	_, entity, op := managedIssuanceFixture(t)
	event := dnsidlog.LogEvent{
		Type: dnsidlog.LogEventIssuance, Domain: "agent.example.com", GovernanceID: "example.com",
		Timestamp: time.Unix(1782172800, 0).UTC(), InitialEntityPublicKey: entity.JWK(), InitialOperationalPublicKey: op.JWK(),
	}
	client, prepared, err := PrepareCommittedIssuance("public", "https://log.example", event)
	if err != nil {
		t.Fatal(err)
	}
	ref := prepared.Reference()
	prepared, err = client.SignPreparedEvent(ctx, prepared, SignerEntity, entity)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := prepared.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	client, prepared, err = ParseCommittedIssuance(partial)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = client.SignPreparedEvent(ctx, prepared, SignerOperationalCountersignature, op)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := client.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := DeriveStreamID(entry); err != nil || id != ref.StreamID || prepared.Reference() != ref {
		t.Fatalf("commitment changed during signing: %s, %v", id, err)
	}
	if _, err := client.CheckCommittedAppend(ctx, nil, entry); err != nil {
		t.Fatal(err)
	}
}

func TestStreamCommitment_VectorAndReplay(t *testing.T) {
	raw, err := os.ReadFile("testdata/stream-commitment.json")
	if err != nil {
		t.Fatal(err)
	}
	vector, err := decodeJSONObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload := vector["commitment"].(map[string]any)
	want := vector["stream_id"].(string)
	canonical, err := canonicalJSON(payload)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := DeriveStreamID(canonical); err != nil || id != want {
		t.Fatalf("DeriveStreamID = %s, %v; want %s", id, err, want)
	}
	if _, err := DeriveStreamID(append(canonical, '\n')); err == nil {
		t.Fatal("accepted noncanonical input")
	}
	if _, err := DeriveStreamID([]byte(keyRotationEntry)); err == nil {
		t.Fatal("derived a stream from a rotation")
	}
	ref, err := ParseReference(fixtureLR)
	if err != nil {
		t.Fatal(err)
	}
	ref.StreamID = want
	bind := func(p map[string]any) {
		p["stream_id"], p["lr"] = want, ref.String()
	}
	genesis := resignedFixture(t, issuanceEntry, func(p map[string]any) {
		bind(p)
		p["extension.example"] = payload["extension.example"]
	})
	rotation := resignedFixture(t, keyRotationEntry, func(p map[string]any) {
		bind(p)
		p["prev_event_id"] = fixtureEventID(t, genesis)
	})
	if _, _, err := ParseCommittedIssuance([]byte(genesis)); err != nil {
		t.Fatal(err)
	}
	client, err := New(ref.String(), WithSource(memorySource{entries: []ProvenEntry{
		{Index: 0, Entry: []byte(genesis)}, {Index: 1, Entry: []byte(rotation)},
	}}), withProofVerifySkipped())
	if err != nil {
		t.Fatal(err)
	}
	if head, err := client.CheckCommittedAppend(t.Context(), entries(genesis), []byte(rotation)); err != nil || head.Seq != 1 {
		t.Fatalf("rotation = %+v, %v", head, err)
	}
	if history, err := client.RebuildCommittedHistory(t.Context(), "agent.example"); err != nil || len(history) != 2 {
		t.Fatalf("history length = %d, %v", len(history), err)
	}
	for name, entry := range map[string]string{
		"legacy ID":                  issuanceEntry,
		"different commitment":       resignedFixture(t, issuanceEntry, bind),
		"extension after commitment": resignedFixture(t, genesis, func(p map[string]any) { p["extra"] = true }),
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte(entry)
			legacy, _, err := ParsePreparedIssuance(body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := legacy.CheckAppend(t.Context(), nil, body); err != nil {
				t.Fatalf("legacy admission changed: %v", err)
			}
			if _, _, err := ParseCommittedIssuance(body); err == nil {
				t.Fatal("accepted unbound issuance for countersigning")
			}
			var invalid *dnsid.ValidationError
			if _, err := legacy.CheckCommittedAppend(t.Context(), nil, body); !errors.As(err, &invalid) {
				t.Fatalf("expected commitment validation error, got %v", err)
			}
			reader, err := New(legacy.ref.String(), WithSource(memorySource{entries: []ProvenEntry{{Entry: body}}}), withProofVerifySkipped())
			if err != nil {
				t.Fatal(err)
			}
			if history, err := reader.RebuildHistory(t.Context(), "agent.example"); err != nil || len(history) != 1 {
				t.Fatalf("legacy history length = %d, %v", len(history), err)
			}
			var verification *dnsid.VerificationError
			if _, err := reader.RebuildCommittedHistory(t.Context(), "agent.example"); !errors.As(err, &verification) || verification.Code() != dnsid.VerificationCodeInvalidEvidence {
				t.Fatalf("expected invalid evidence, got %v", err)
			}
		})
	}
}
