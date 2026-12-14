package log

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

const testGI = "example.com"

func rotation(gi, prev, next, root string, at time.Time) LogEvent {
	return LogEvent{
		Type:                     LogEventEntityKeyRotation,
		GovernanceID:             gi,
		Timestamp:                at,
		PreviousEntityThumbprint: prev,
		NewEntityThumbprint:      next,
		ChainRootThumbprint:      root,
	}
}

func reset(gi, next, reason string, at time.Time) LogEvent {
	return LogEvent{
		Type:                LogEventEntityKeyReset,
		GovernanceID:        gi,
		Timestamp:           at,
		NewEntityThumbprint: next,
		ChainRootThumbprint: next,
		Reason:              reason,
	}
}

func lifecycleCategory(t *testing.T, err error) string {
	t.Helper()
	var categorized interface{ Code() string }
	if !errors.As(err, &categorized) {
		t.Fatalf("error %v carries no verification code", err)
	}
	return categorized.Code()
}

func TestResolveEntityKeyChain_LinearRotations(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	events := []LogEvent{
		{Type: LogEventIssuance, GovernanceID: testGI, Domain: "agent.example.com"},
		rotation(testGI, "K1", "K2", "K1", now),
		rotation(testGI, "K2", "K3", "K1", now.Add(time.Hour)),
	}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("ResolveEntityKeyChain: %v", err)
	}
	if res.Root != "K1" || res.CurrentThumbprint() != "K3" || len(res.Thumbprints) != 3 {
		t.Fatalf("resolution = %+v, want K1..K3", res)
	}
	if res.LastReset != nil || len(res.Replaced) != 0 {
		t.Fatalf("unexpected reset state: %+v", res)
	}
	for thumb, want := range map[string]EntityKeyChainStatus{
		"K3": EntityKeyStatusCurrent,
		"K2": EntityKeyStatusSuperseded,
		"K1": EntityKeyStatusSuperseded,
		"KX": EntityKeyStatusUnknown,
	} {
		if got, _ := res.Status(thumb); got != want {
			t.Fatalf("Status(%s) = %q, want %q", thumb, got, want)
		}
	}
}

func TestResolveEntityKeyChain_IgnoresOtherGovernanceAndEventTypes(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		rotation("other.example", "A1", "A2", "A1", now),
		{Type: LogEventKeyRotation, GovernanceID: testGI},
		rotation(testGI, "K1", "K2", "K1", now),
	}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("ResolveEntityKeyChain: %v", err)
	}
	if res.CurrentThumbprint() != "K2" || len(res.CheckedSequence) != 1 {
		t.Fatalf("resolution = %+v, want only the example.com rotation applied", res)
	}
}

func TestResolveEntityKeyChain_ForkIsRejected(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		rotation(testGI, "K1", "K2", "K1", now),
		rotation(testGI, "K1", "K2b", "K1", now.Add(time.Minute)),
	}
	_, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err == nil {
		t.Fatal("fork was accepted")
	}
	if got := lifecycleCategory(t, err); got != VerificationCodeEntityKeyFork {
		t.Fatalf("category = %q, want %q", got, VerificationCodeEntityKeyFork)
	}
}

func TestResolveEntityKeyChain_UnknownPredecessorIsInconsistent(t *testing.T) {
	events := []LogEvent{rotation(testGI, "KX", "K2", "K1", time.Now())}
	_, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err == nil {
		t.Fatal("rotation from an unknown key was accepted")
	}
	if got := lifecycleCategory(t, err); got != VerificationCodeEntityKeyInconsistent {
		t.Fatalf("category = %q, want %q", got, VerificationCodeEntityKeyInconsistent)
	}
}

func TestResolveEntityKeyChain_ChainRootMismatchIsInconsistent(t *testing.T) {
	events := []LogEvent{rotation(testGI, "K1", "K2", "WRONG", time.Now())}
	_, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err == nil {
		t.Fatal("rotation naming a different chain root was accepted")
	}
	if got := lifecycleCategory(t, err); got != VerificationCodeEntityKeyInconsistent {
		t.Fatalf("category = %q, want %q", got, VerificationCodeEntityKeyInconsistent)
	}
}

func TestResolveEntityKeyChain_KeyReuseIsInconsistent(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		rotation(testGI, "K1", "K2", "K1", now),
		rotation(testGI, "K2", "K1", "K1", now.Add(time.Minute)),
	}
	_, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err == nil {
		t.Fatal("key reuse was accepted")
	}
	if got := lifecycleCategory(t, err); got != VerificationCodeEntityKeyInconsistent {
		t.Fatalf("category = %q, want %q", got, VerificationCodeEntityKeyInconsistent)
	}
}

func TestResolveEntityKeyChain_ResetReplacesChain(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	events := []LogEvent{
		rotation(testGI, "K1", "K2", "K1", now),
		reset(testGI, "R1", EntityKeyResetReasonKeyCompromise, now.Add(time.Hour)),
		rotation(testGI, "R1", "R2", "R1", now.Add(2*time.Hour)),
	}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("ResolveEntityKeyChain: %v", err)
	}
	if res.Root != "R1" || res.CurrentThumbprint() != "R2" {
		t.Fatalf("resolution = %+v, want chain R1->R2", res)
	}
	if res.LastReset == nil || res.LastReset.Reason != EntityKeyResetReasonKeyCompromise {
		t.Fatalf("LastReset = %+v", res.LastReset)
	}
	for _, old := range []string{"K1", "K2"} {
		status, replaced := res.Status(old)
		if status != EntityKeyStatusReplaced || replaced == nil {
			t.Fatalf("Status(%s) = %q, %v; want replaced", old, status, replaced)
		}
		if replaced.ResetReason != EntityKeyResetReasonKeyCompromise || !replaced.ResetTime.Equal(now.Add(time.Hour)) {
			t.Fatalf("replaced chain = %+v", replaced)
		}
	}
}

func TestResolveEntityKeyChain_UnrecognizedResetReasonNormalizesToKeyCompromise(t *testing.T) {
	now := time.Now()
	events := []LogEvent{reset(testGI, "R1", "mystery-reason", now)}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("ResolveEntityKeyChain: %v", err)
	}
	if res.LastReset.Reason != EntityKeyResetReasonKeyCompromise {
		t.Fatalf("normalized reason = %q, want keyCompromise", res.LastReset.Reason)
	}
	status, replaced := res.Status("K1")
	if status != EntityKeyStatusReplaced || replaced == nil || replaced.ResetReason != EntityKeyResetReasonKeyCompromise {
		t.Fatalf("Status(K1) = %q, %+v", status, replaced)
	}
}

func TestResolveEntityKeyChain_ResetPrecedenceIgnoresReplacedChainRotation(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		reset(testGI, "R1", EntityKeyResetReasonSuperseded, now),
		// A rotation authorized by the replaced ISSUANCE-rooted chain,
		// recorded after the reset: invalid, ignored, not a fork.
		rotation(testGI, "K1", "K9", "K1", now.Add(time.Minute)),
		rotation(testGI, "R1", "R2", "R1", now.Add(2*time.Minute)),
	}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("ResolveEntityKeyChain: %v", err)
	}
	if res.CurrentThumbprint() != "R2" {
		t.Fatalf("current = %q, want R2", res.CurrentThumbprint())
	}
	if len(res.CheckedSequence) != 1 {
		t.Fatalf("checked sequence length = %d, want the ignored rotation dropped", len(res.CheckedSequence))
	}
	if status, _ := res.Status("K9"); status != EntityKeyStatusUnknown {
		t.Fatalf("Status(K9) = %q, want unknown (never authorized)", status)
	}
}

func TestResolveEntityKeyChain_HistoricalForkResolvedByReset(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		rotation(testGI, "K1", "K2", "K1", now),
		rotation(testGI, "K1", "K2b", "K1", now.Add(time.Minute)), // pre-reset fork
		reset(testGI, "R1", EntityKeyResetReasonKeyCompromise, now.Add(time.Hour)),
	}
	res, err := ResolveEntityKeyChain(events, testGI, "K1")
	if err != nil {
		t.Fatalf("pre-reset fork must be resolved by the reset: %v", err)
	}
	for _, old := range []string{"K1", "K2", "K2b"} {
		if status, _ := res.Status(old); status != EntityKeyStatusReplaced {
			t.Fatalf("Status(%s) = %q, want replaced", old, status)
		}
	}
}

func TestResolveEntityKeyChain_EventsWithoutRootAreInconsistent(t *testing.T) {
	events := []LogEvent{rotation(testGI, "K1", "K2", "K1", time.Now())}
	_, err := ResolveEntityKeyChain(events, testGI, "")
	if err == nil {
		t.Fatal("rotation without any chain root was accepted")
	}
	if got := lifecycleCategory(t, err); got != VerificationCodeEntityKeyInconsistent {
		t.Fatalf("category = %q, want %q", got, VerificationCodeEntityKeyInconsistent)
	}
}

func TestEntityKeyCurrentAt(t *testing.T) {
	now := time.Now()
	events := []LogEvent{
		{Type: LogEventIssuance, GovernanceID: testGI, Domain: "agent.example.com"},
		rotation(testGI, "K1", "K2", "K1", now),
		{Type: LogEventRevocation, GovernanceID: testGI, Domain: "agent.example.com"},
	}
	cases := []struct {
		name     string
		signer   string
		position int
		want     bool
	}{
		{"root current at issuance", "K1", 1, true},
		{"root superseded after rotation", "K1", 2, false},
		{"successor current after rotation", "K2", 2, true},
		{"successor not yet authorized before rotation", "K2", 1, false},
		{"unknown signer", "KX", 2, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EntityKeyCurrentAt(events, testGI, "K1", tc.signer, tc.position)
			if err != nil {
				t.Fatalf("EntityKeyCurrentAt: %v", err)
			}
			if got != tc.want {
				t.Fatalf("EntityKeyCurrentAt(%s, %d) = %v, want %v", tc.signer, tc.position, got, tc.want)
			}
		})
	}
	if _, err := EntityKeyCurrentAt(events, testGI, "K1", "K1", 99); err == nil {
		t.Fatal("out-of-range position was accepted")
	}
}

func TestEntityKeyResetReasonHelpers(t *testing.T) {
	if !ValidEntityKeyResetReason(EntityKeyResetReasonSuperseded) || !ValidEntityKeyResetReason(EntityKeyResetReasonKeyCompromise) {
		t.Fatal("registered reasons must be valid")
	}
	if ValidEntityKeyResetReason("") || ValidEntityKeyResetReason("mystery") {
		t.Fatal("unregistered reasons must be invalid")
	}
	if NormalizeEntityKeyResetReason("mystery") != EntityKeyResetReasonKeyCompromise {
		t.Fatal("unrecognized reasons must normalize to keyCompromise")
	}
	if NormalizeEntityKeyResetReason(EntityKeyResetReasonSuperseded) != EntityKeyResetReasonSuperseded {
		t.Fatal("superseded must normalize to itself")
	}
}

func testPublicJWK(t *testing.T) (jwk.Key, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	key, err := jwk.Import(pub)
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	thumb, err := keyThumbprint(key)
	if err != nil {
		t.Fatalf("keyThumbprint: %v", err)
	}
	return key, thumb
}

func TestSnapshotAtSkipsEntityScopedEvents(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	operationalKey, operationalThumb := testPublicJWK(t)
	entityKey, entityThumb := testPublicJWK(t)
	events := []LogEvent{
		{
			Type:                         LogEventIssuance,
			Domain:                       "agent.example.com",
			GovernanceID:                 testGI,
			Timestamp:                    now,
			InitialOperationalPublicKey:  operationalKey,
			InitialOperationalThumbprint: operationalThumb,
			InitialEntityPublicKey:       entityKey,
			InitialEntityThumbprint:      entityThumb,
		},
		reset(testGI, "R1", EntityKeyResetReasonSuperseded, now.Add(time.Minute)),
		rotation(testGI, "R1", "R2", "R1", now.Add(2*time.Minute)),
	}
	log := NewDomainLog("agent.example.com", events)
	snapshot, err := log.SnapshotAt(now.Add(time.Hour))
	if err != nil {
		t.Fatalf("SnapshotAt: %v", err)
	}
	if snapshot.HistoricalState != AgentStateActive {
		t.Fatalf("state = %q, want ACTIVE (entity-scoped events must not disturb the domain state machine)", snapshot.HistoricalState)
	}
}
