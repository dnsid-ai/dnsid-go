package dnsid

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// entityEventsLogReader is a testLogReader that also provides recorded
// entity-key events, enabling the log-resolution fallback and the
// chain-consistency checks.
type entityEventsLogReader struct {
	testLogReader
	events []dnsidlog.LogEvent
}

func (r *entityEventsLogReader) EntityKeyEvents(context.Context, string) ([]dnsidlog.LogEvent, error) {
	return append([]dnsidlog.LogEvent(nil), r.events...), nil
}

// chainFixturePublisher builds a publisher whose lifecycle events are recorded
// in the returned testWriteLog.
func chainFixturePublisher(t *testing.T) (*IdentityManager, *LocalKeyProvider, *LocalKeyProvider, *testWriteLog) {
	t.Helper()
	wl := &testWriteLog{}
	registry := dnsidlog.NewLogRegistry()
	if err := registry.Register("testlog", func(string) dnsidlog.LogReader { return wl }); err != nil {
		t.Fatalf("Register: %v", err)
	}
	entity := GenerateEd25519KeyProvider()
	master := GenerateEd25519KeyProvider()
	manager, err := NewIdentityManager(Config{Identity: &IdentityConfig{
		Domain:       "example.com",
		GovernanceID: "example.com",
		LogRef:       "testlog:agent",
		StatusURL:    "https://example.com/status",
		KeyURL:       "https://example.com/ku.json",
		EntityKeyURL: "https://keys.example.com/ek.json",
	}}, GenerateES256KeyProvider(), WithEntityKeyProvider(entity), WithMasterKeyProvider(master), WithLogRegistry(registry))
	if err != nil {
		t.Fatalf("NewIdentityManager: %v", err)
	}
	return manager, entity, master, wl
}

// chainFixtureVerifier builds a verifier over fixed DNS/HTTPS fixtures and the
// given entity-key events.
func chainFixtureVerifier(t *testing.T, record *TXTRecord, ekJSON, kuJSON json.RawMessage, events []dnsidlog.LogEvent) *IdentityManager {
	t.Helper()
	verifier, _ := chainFixtureVerifierWithReader(t, record, ekJSON, kuJSON, events)
	return verifier
}

func chainFixtureVerifierWithReader(t *testing.T, record *TXTRecord, ekJSON, kuJSON json.RawMessage, events []dnsidlog.LogEvent) (*IdentityManager, *entityEventsLogReader) {
	t.Helper()
	dns := &testDNSResolver{records: map[string][]TXTRecordRData{
		"_dnsid.example.com": {{Value: record.Serialize(), TTL: time.Minute}},
	}}
	status := json.RawMessage(`{"state":"ACTIVE","lastTransitionAt":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}`)
	https := &testHTTPSFetcher{responses: map[string]json.RawMessage{
		record.EntityKeyURI: ekJSON,
		record.KeyURI:       kuJSON,
		record.StatusURI:    status,
	}}
	reader := &entityEventsLogReader{events: events}
	registry := dnsidlog.NewLogRegistry()
	if err := registry.Register("testlog", func(string) dnsidlog.LogReader { return reader }); err != nil {
		t.Fatalf("Register: %v", err)
	}
	verifier, err := NewIdentityManager(Config{}, nil, WithDNSResolver(dns), WithHTTPSFetcher(https), WithLogRegistry(registry))
	if err != nil {
		t.Fatalf("NewIdentityManager: %v", err)
	}
	return verifier, reader
}

func kuSetJSON(t *testing.T, operational KeyProvider) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(NewJWKS(mustJWKSet(t, operational.JWK())).Raw())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A conforming entity that performed one routine succession rotation (recorded,
// no reset) must keep verifying when the log method provides entity-key events:
// the checked sequence roots at the ISSUANCE-recorded chain root.
func TestVerifyDomain_RotatedChainVerifiesWithRecordedEvents(t *testing.T) {
	publisher, _, _, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	rotation, err := publisher.RotateEntityKey()
	if err != nil {
		t.Fatalf("RotateEntityKey: %v", err)
	}
	if err := publisher.CommitEntityKeyRotation(rotation); err != nil {
		t.Fatalf("CommitEntityKeyRotation: %v", err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatalf("CreateTXTRecord: %v", err)
	}
	events := append(append([]dnsidlog.LogEvent(nil), wl.events...), rotation.Event)
	verifier := chainFixtureVerifier(t, record, publishedEntityKeySet(t, publisher), kuSetJSON(t, publisher.keys), events)
	verified, err := verifier.VerifyDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("VerifyDomain after a recorded rotation: %v", err)
	}
	if verified.EntityKeyChainStatus() != EntityKeyStatusCurrent {
		t.Fatalf("chain status = %q, want current", verified.EntityKeyChainStatus())
	}
	if verified.signingKeyThumbprint != rotation.NewThumbprint {
		t.Fatalf("signing key = %q, want the rotated current key", verified.signingKeyThumbprint)
	}
}

// A served chain root with no recorded authorizing event is a divergence from
// the recorded state and must fail verification, not silently skip the check.
func TestVerifyDomain_UnloggedChainReplacementFails(t *testing.T) {
	publisher, _, _, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	// The chain is replaced, but the ENTITY_KEY_RESET is never recorded.
	reset, err := publisher.ResetEntityKeyChain(dnsidlog.EntityKeyResetReasonSuperseded)
	if err != nil {
		t.Fatalf("ResetEntityKeyChain: %v", err)
	}
	if err := publisher.CommitEntityKeyReset(reset); err != nil {
		t.Fatalf("CommitEntityKeyReset: %v", err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatalf("CreateTXTRecord: %v", err)
	}
	verifier := chainFixtureVerifier(t, record, publishedEntityKeySet(t, publisher), kuSetJSON(t, publisher.keys), wl.events)
	_, err = verifier.VerifyDomain(context.Background(), "example.com")
	if err == nil {
		t.Fatal("served chain replaced without a recorded ENTITY_KEY_RESET was accepted")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) || verr.Code() != VerificationCodeEntityKeyFork {
		t.Fatalf("error = %v, want %s", err, VerificationCodeEntityKeyFork)
	}
}

// A record signed under a chain replaced by a superseded-reason reset is
// resolved from the log and reported as replaced-chain verification with the
// reset's reason and timestamp; the served master key still reaches the
// verified domain for pins and bilateral binding.
func TestVerifyDomain_LogResolvedReplacedChainSupersededReset(t *testing.T) {
	publisher, _, master, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	// The record is signed under the ISSUANCE-rooted chain before the reset.
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatalf("CreateTXTRecord: %v", err)
	}
	reset, err := publisher.ResetEntityKeyChain(dnsidlog.EntityKeyResetReasonSuperseded)
	if err != nil {
		t.Fatalf("ResetEntityKeyChain: %v", err)
	}
	if err := publisher.CommitEntityKeyReset(reset); err != nil {
		t.Fatalf("CommitEntityKeyReset: %v", err)
	}
	events := append(append([]dnsidlog.LogEvent(nil), wl.events...), reset.Event)
	// The ek endpoint now serves only the master key and the new chain root.
	verifier := chainFixtureVerifier(t, record, publishedEntityKeySet(t, publisher), kuSetJSON(t, publisher.keys), events)
	verified, err := verifier.VerifyDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("VerifyDomain of a superseded-reset replaced-chain record: %v", err)
	}
	if verified.EntityKeyChainStatus() != EntityKeyStatusReplaced {
		t.Fatalf("chain status = %q, want replaced", verified.EntityKeyChainStatus())
	}
	if !verified.EntityKeyResolvedFromLog() {
		t.Fatal("record-signing key was not reported as log-resolved")
	}
	if verified.EntityKeyResetReason() != dnsidlog.EntityKeyResetReasonSuperseded {
		t.Fatalf("reset reason = %q, want superseded", verified.EntityKeyResetReason())
	}
	if !verified.EntityKeyResetTime().Equal(reset.Event.Timestamp) {
		t.Fatalf("reset time = %v, want %v", verified.EntityKeyResetTime(), reset.Event.Timestamp)
	}
	// The served ek set still reached the result: Key Role Separation and the
	// served-master comparisons apply on the log-resolved path too.
	masterThumb := thumbOf(t, master)
	if verified.MasterKeyThumbprint() != masterThumb {
		t.Fatalf("master thumbprint = %q, want the served master %q", verified.MasterKeyThumbprint(), masterThumb)
	}
}

// After a keyCompromise reset, a replaced-chain record is rejected by default.
func TestVerifyDomain_LogResolvedReplacedChainKeyCompromiseRejected(t *testing.T) {
	publisher, _, _, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatalf("CreateTXTRecord: %v", err)
	}
	reset, err := publisher.ResetEntityKeyChain(dnsidlog.EntityKeyResetReasonKeyCompromise)
	if err != nil {
		t.Fatalf("ResetEntityKeyChain: %v", err)
	}
	if err := publisher.CommitEntityKeyReset(reset); err != nil {
		t.Fatalf("CommitEntityKeyReset: %v", err)
	}
	events := append(append([]dnsidlog.LogEvent(nil), wl.events...), reset.Event)
	verifier := chainFixtureVerifier(t, record, publishedEntityKeySet(t, publisher), kuSetJSON(t, publisher.keys), events)
	if _, err := verifier.VerifyDomain(context.Background(), "example.com"); err == nil {
		t.Fatal("record signed under a keyCompromise-replaced chain was accepted")
	}
}

// The chain-consistency and fork checks apply whenever the log is consulted,
// operation-time consults included: a fork recorded after domain verification
// must fail VerifyLogEvidence.
func TestVerifyLogEvidence_DetectsPostVerificationFork(t *testing.T) {
	publisher, _, _, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatalf("CreateTXTRecord: %v", err)
	}
	verifier, reader := chainFixtureVerifierWithReader(t, record, publishedEntityKeySet(t, publisher), kuSetJSON(t, publisher.keys), wl.events)
	verified, err := verifier.VerifyDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("VerifyDomain: %v", err)
	}
	if _, err := verified.VerifyLogEvidence(context.Background(), time.Time{}); err != nil {
		t.Fatalf("VerifyLogEvidence on a consistent chain: %v", err)
	}
	// A fork recorded after verification: the chain root gains two successors.
	rootThumb := issuanceChainRootFor(wl.events, "example.com")
	fork := func(next string) dnsidlog.LogEvent {
		return dnsidlog.LogEvent{
			Type:                     dnsidlog.LogEventEntityKeyRotation,
			GovernanceID:             "example.com",
			Timestamp:                time.Now(),
			PreviousEntityThumbprint: rootThumb,
			NewEntityThumbprint:      next,
			ChainRootThumbprint:      rootThumb,
		}
	}
	reader.events = append(reader.events, fork("forked-successor-1"), fork("forked-successor-2"))
	_, err = verified.VerifyLogEvidence(context.Background(), time.Time{})
	if err == nil {
		t.Fatal("operation-time log consult missed a recorded fork")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) || verr.Code() != VerificationCodeEntityKeyFork {
		t.Fatalf("error = %v, want %s", err, VerificationCodeEntityKeyFork)
	}
}

func TestWriteSignedEvent_EntityEventGates(t *testing.T) {
	publisher, _, _, _ := chainFixturePublisher(t)
	rotation, err := publisher.RotateEntityKey()
	if err != nil {
		t.Fatalf("RotateEntityKey: %v", err)
	}
	missingGI := rotation.Event
	missingGI.GovernanceID = ""
	if _, err := publisher.WriteSignedEvent(context.Background(), missingGI); err == nil {
		t.Fatal("ENTITY_KEY_ROTATION without a governance identifier was written")
	}
	skewed := rotation.Event
	skewed.Timestamp = skewed.Timestamp.Add(time.Hour)
	if _, err := publisher.WriteSignedEvent(context.Background(), skewed); err == nil {
		t.Fatal("ENTITY_KEY_ROTATION with a timestamp different from the certificate iat was written")
	}
	if _, err := publisher.WriteSignedEvent(context.Background(), rotation.Event); err != nil {
		t.Fatalf("conforming ENTITY_KEY_ROTATION rejected: %v", err)
	}
}

func TestRestoreEntityKeyChain_RebuildsRecordedChain(t *testing.T) {
	publisher, entity, master, wl := chainFixturePublisher(t)
	if _, err := publisher.GenerateIssuanceEvent(context.Background()); err != nil {
		t.Fatalf("GenerateIssuanceEvent: %v", err)
	}
	rotation, err := publisher.RotateEntityKey()
	if err != nil {
		t.Fatalf("RotateEntityKey: %v", err)
	}
	if err := publisher.CommitEntityKeyRotation(rotation); err != nil {
		t.Fatalf("CommitEntityKeyRotation: %v", err)
	}
	events := append(append([]dnsidlog.LogEvent(nil), wl.events...), rotation.Event)
	before := parsedEntityKeySet(t, publisher)

	// A restart: a fresh manager over the same key material restores the
	// recorded chain instead of lazily minting a new one.
	registry := dnsidlog.NewLogRegistry()
	if err := registry.Register("testlog", func(string) dnsidlog.LogReader { return &testWriteLog{} }); err != nil {
		t.Fatalf("Register: %v", err)
	}
	restarted, err := NewIdentityManager(Config{Identity: &IdentityConfig{
		Domain:       "example.com",
		GovernanceID: "example.com",
		LogRef:       "testlog:agent",
		StatusURL:    "https://example.com/status",
		KeyURL:       "https://example.com/ku.json",
		EntityKeyURL: "https://keys.example.com/ek.json",
	}}, GenerateES256KeyProvider(), WithEntityKeyProvider(entity), WithMasterKeyProvider(master), WithLogRegistry(registry))
	if err != nil {
		t.Fatalf("NewIdentityManager: %v", err)
	}
	if err := restarted.RestoreEntityKeyChain(events); err != nil {
		t.Fatalf("RestoreEntityKeyChain: %v", err)
	}
	after := parsedEntityKeySet(t, restarted)
	if after.master.thumbprint != before.master.thumbprint ||
		after.current.thumbprint != before.current.thumbprint ||
		len(after.superseded) != len(before.superseded) {
		t.Fatalf("restored chain %v does not match the pre-restart chain %v", after.thumbprints(), before.thumbprints())
	}
	if err := restarted.RestoreEntityKeyChain(events); err == nil {
		t.Fatal("restore over an established chain was accepted")
	}

	// A mismatched master provider must be rejected.
	mismatched, err := NewIdentityManager(Config{Identity: &IdentityConfig{
		Domain:       "example.com",
		GovernanceID: "example.com",
		LogRef:       "testlog:agent",
		StatusURL:    "https://example.com/status",
		KeyURL:       "https://example.com/ku.json",
		EntityKeyURL: "https://keys.example.com/ek.json",
	}}, GenerateES256KeyProvider(), WithEntityKeyProvider(entity), WithMasterKeyProvider(GenerateEd25519KeyProvider()), WithLogRegistry(registry))
	if err != nil {
		t.Fatalf("NewIdentityManager: %v", err)
	}
	if err := mismatched.RestoreEntityKeyChain(events); err == nil {
		t.Fatal("restore with a master provider that does not hold the recorded master key was accepted")
	}
}

// ek publication must be safe against a concurrent rotation commit: snapshots
// isolate readers from commit mutations (run under -race).
func TestEntityKeyChain_ConcurrentPublicationDuringRotation(t *testing.T) {
	publisher, _, _, _ := chainFixturePublisher(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			if set := publisher.GetEntityKeySet(); set == nil {
				t.Error("GetEntityKeySet returned nil during rotation")
				return
			}
		}
	}()
	for i := 0; i < 5; i++ {
		rotation, err := publisher.RotateEntityKey()
		if err != nil {
			t.Fatalf("RotateEntityKey: %v", err)
		}
		if err := publisher.CommitEntityKeyRotation(rotation); err != nil {
			t.Fatalf("CommitEntityKeyRotation: %v", err)
		}
	}
	<-done
}
