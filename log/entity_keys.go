package log

import (
	"strings"
	"time"
)

// EntityKeyChainStatus classifies a record-signing key against the
// accountable entity's recorded entity-key events and the signing-key chain
// served at the ek endpoint.
type EntityKeyChainStatus string

// The record-signing key chain states draft 01 verifiers report.
const (
	// EntityKeyStatusCurrent marks the newest key of the current signing-key
	// chain: the only key that signs new records and lifecycle events.
	EntityKeyStatusCurrent EntityKeyChainStatus = "current"
	// EntityKeyStatusSuperseded marks an earlier key of the current chain. A
	// record that verified under it is stale: it verified under a key the
	// entity has rotated away from. Acceptance is an application decision.
	EntityKeyStatusSuperseded EntityKeyChainStatus = "superseded"
	// EntityKeyStatusReplaced marks a member of a chain displaced by an
	// ENTITY_KEY_RESET. Verification under a replaced chain is always
	// reported as such together with the reset's reason code and timestamp,
	// and is rejected by default after a keyCompromise reset.
	EntityKeyStatusReplaced EntityKeyChainStatus = "replaced"
	// EntityKeyStatusUnknown marks a key with no recorded authorization.
	EntityKeyStatusUnknown EntityKeyChainStatus = "unknown"
)

// Entity-key event verification codes shared across SDK reducer conformance
// tests, alongside the lifecycle codes above.
const (
	// VerificationCodeEntityKeyFork reports a fork in the checked entity-key
	// event sequence: one record-signing key with two recorded successors
	// since the most recent ENTITY_KEY_RESET. It fails verification and is
	// an indicator of record-signing key compromise.
	VerificationCodeEntityKeyFork = "ENTITY_KEY_FORK"
	// VerificationCodeEntityKeyInconsistent reports an entity-key event
	// sequence that cannot describe a master-rooted chain (missing fields,
	// unknown predecessor, or reused key material).
	VerificationCodeEntityKeyInconsistent = "ENTITY_KEY_INCONSISTENT"
)

// ReplacedEntityKeyChain records one signing-key chain displaced by an
// ENTITY_KEY_RESET: which reset replaced it, with the reset's normalized
// reason code and timestamp.
type ReplacedEntityKeyChain struct {
	Thumbprints []string
	ResetReason string
	ResetTime   time.Time
}

// EntityKeyChainResolution is the result of replaying an entity's recorded
// entity-key events: the current chain (root to current key), the most recent
// ENTITY_KEY_RESET when one is recorded, the checked sequence of events since
// that reset, and the membership of every replaced chain.
type EntityKeyChainResolution struct {
	// Root is the current chain root's thumbprint: the key authorized by the
	// most recent ENTITY_KEY_RESET, or the ISSUANCE-recorded chain root when
	// no reset is recorded.
	Root string
	// Thumbprints lists the current chain in order from Root to the current
	// key.
	Thumbprints []string
	// LastReset points at the most recent ENTITY_KEY_RESET event, nil when
	// none is recorded. Its Reason is normalized per
	// NormalizeEntityKeyResetReason.
	LastReset *LogEvent
	// CheckedSequence holds the entity-key events recorded since the most
	// recent ENTITY_KEY_RESET (all recorded entity-key events when none is
	// recorded): the sequence the linearity and fork checks apply to.
	CheckedSequence []LogEvent
	// Replaced lists the chains displaced by recorded resets, oldest first.
	Replaced []ReplacedEntityKeyChain
}

// CurrentThumbprint returns the current record-signing key's thumbprint, or
// "" when the resolution holds no chain.
func (r *EntityKeyChainResolution) CurrentThumbprint() string {
	if r == nil || len(r.Thumbprints) == 0 {
		return ""
	}
	return r.Thumbprints[len(r.Thumbprints)-1]
}

// Status classifies thumbprint against the resolved chains: current,
// superseded (member of the current chain), replaced (authorized before the
// most recent reset, reported with that reset's reason and time), or unknown.
func (r *EntityKeyChainResolution) Status(thumbprint string) (EntityKeyChainStatus, *ReplacedEntityKeyChain) {
	if r == nil || thumbprint == "" {
		return EntityKeyStatusUnknown, nil
	}
	if thumbprint == r.CurrentThumbprint() {
		return EntityKeyStatusCurrent, nil
	}
	for _, member := range r.Thumbprints {
		if member == thumbprint {
			return EntityKeyStatusSuperseded, nil
		}
	}
	for i := range r.Replaced {
		for _, member := range r.Replaced[i].Thumbprints {
			if member == thumbprint {
				return EntityKeyStatusReplaced, &r.Replaced[i]
			}
		}
	}
	return EntityKeyStatusUnknown, nil
}

func entityEventMatchesGovernance(event LogEvent, governanceID string) bool {
	return IsEntityScopedEvent(event.Type) && strings.EqualFold(event.GovernanceID, governanceID)
}

// ResolveEntityKeyChain replays the entity-key events for governanceID in
// events (log order) and resolves the current signing-key chain rooted at the
// most recent ENTITY_KEY_RESET or, when none is recorded, at
// issuanceChainRoot, the ISSUANCE-recorded chain-root thumbprint.
//
// The events must already carry method-level signature verification: this is
// the structural evaluation draft 01 requires whenever the log is consulted.
// Within the checked sequence (since the most recent reset) the chain must be
// linear: a rotation from a non-current member of the chain is a fork
// (VerificationCodeEntityKeyFork) and an indicator of record-signing key
// compromise. Rotations authorized by replaced-chain keys after their reset
// are invalid and ignored, as draft 01 requires; they neither extend the
// chain nor constitute forks. Events recorded before the most recent reset
// are historical: the reset resolves them, and their keys classify as
// replaced.
func ResolveEntityKeyChain(events []LogEvent, governanceID, issuanceChainRoot string) (*EntityKeyChainResolution, error) {
	var scoped []LogEvent
	for _, event := range events {
		if entityEventMatchesGovernance(event, governanceID) {
			scoped = append(scoped, event)
		}
	}

	lastResetIndex := -1
	for i := range scoped {
		if scoped[i].Type == LogEventEntityKeyReset {
			if scoped[i].NewEntityThumbprint == "" {
				return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_RESET is missing the new chain root thumbprint")
			}
			lastResetIndex = i
		}
	}

	res := &EntityKeyChainResolution{Root: issuanceChainRoot}
	// authorized maps every key thumbprint to the index of its authorizing
	// event within scoped (-1 for the ISSUANCE-recorded root), for replaced
	// membership and key-reuse detection.
	authorized := map[string]int{}
	if issuanceChainRoot != "" {
		authorized[issuanceChainRoot] = -1
	}

	// Replay the historical events (before the most recent reset) tolerantly:
	// the reset resolves them, including any forks, so only authorization
	// membership is collected.
	resetBoundaries := make([]int, 0, 2)
	for i := 0; i <= lastResetIndex; i++ {
		event := scoped[i]
		switch event.Type {
		case LogEventEntityKeyRotation:
			if event.NewEntityThumbprint == "" {
				return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_ROTATION is missing the new key thumbprint")
			}
			if _, seen := authorized[event.NewEntityThumbprint]; !seen {
				authorized[event.NewEntityThumbprint] = i
			}
		case LogEventEntityKeyReset:
			resetBoundaries = append(resetBoundaries, i)
			if _, seen := authorized[event.NewEntityThumbprint]; seen && event.NewEntityThumbprint != "" {
				return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_RESET reuses key material recorded earlier in the chain")
			}
			authorized[event.NewEntityThumbprint] = i
		}
	}

	// Partition replaced chains by the reset that displaced them: a key's
	// replacing reset is the first reset recorded after its authorizing
	// event.
	if lastResetIndex >= 0 {
		replacedByReset := make([][]string, len(resetBoundaries))
		for thumb, at := range authorized {
			for b, boundary := range resetBoundaries {
				if at < boundary {
					replacedByReset[b] = append(replacedByReset[b], thumb)
					break
				}
			}
		}
		for b, boundary := range resetBoundaries {
			if len(replacedByReset[b]) == 0 {
				continue
			}
			reset := scoped[boundary]
			res.Replaced = append(res.Replaced, ReplacedEntityKeyChain{
				Thumbprints: replacedByReset[b],
				ResetReason: NormalizeEntityKeyResetReason(reset.Reason),
				ResetTime:   reset.Timestamp,
			})
		}
		lastReset := scoped[lastResetIndex]
		lastReset.Reason = NormalizeEntityKeyResetReason(lastReset.Reason)
		res.LastReset = &lastReset
		res.Root = lastReset.NewEntityThumbprint
	}
	if res.Root == "" {
		if len(scoped) > lastResetIndex+1 {
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, lastResetIndex+1, "entity-key events recorded without a chain root to extend")
		}
		return res, nil
	}
	res.Thumbprints = []string{res.Root}

	// Replay the checked sequence: the events since the most recent reset.
	// The chain must be linear here.
	replaced := func(thumb string) bool {
		at, seen := authorized[thumb]
		if !seen {
			return false
		}
		for _, member := range res.Thumbprints {
			if member == thumb {
				return false
			}
		}
		return at < lastResetIndex || (at == lastResetIndex && thumb != res.Root)
	}
	for i := lastResetIndex + 1; i < len(scoped); i++ {
		event := scoped[i]
		res.CheckedSequence = append(res.CheckedSequence, event)
		if event.Type != LogEventEntityKeyRotation {
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "unexpected entity-key event type %q in the checked sequence", event.Type)
		}
		prev, next := event.PreviousEntityThumbprint, event.NewEntityThumbprint
		if prev == "" || next == "" || prev == next {
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_ROTATION key thumbprints are invalid")
		}
		if replaced(prev) {
			// Reset precedence: a post-reset entity-key event authorized by a
			// replaced-chain key is invalid and ignored; it neither extends
			// the chain nor constitutes a fork.
			res.CheckedSequence = res.CheckedSequence[:len(res.CheckedSequence)-1]
			continue
		}
		if event.ChainRootThumbprint != "" && event.ChainRootThumbprint != res.Root {
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_ROTATION chain root %q does not match the chain root %q", event.ChainRootThumbprint, res.Root)
		}
		tip := res.Thumbprints[len(res.Thumbprints)-1]
		if prev != tip {
			for _, member := range res.Thumbprints {
				if member == prev {
					return nil, lifecycleError(VerificationCodeEntityKeyFork, i, "ENTITY_KEY_ROTATION forks the chain: key %q already has a recorded successor", prev)
				}
			}
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_ROTATION does not continue from the current record-signing key")
		}
		if _, seen := authorized[next]; seen {
			return nil, lifecycleError(VerificationCodeEntityKeyInconsistent, i, "ENTITY_KEY_ROTATION reuses key material recorded earlier in the chain")
		}
		authorized[next] = i
		res.Thumbprints = append(res.Thumbprints, next)
	}
	return res, nil
}

// EntityKeyCurrentAt reports whether signerThumbprint was the entity's
// current record-signing key at recording position (an index into events, in
// log order): its authorizing event is recorded before position, and no
// ENTITY_KEY_ROTATION or ENTITY_KEY_RESET recorded before position supersedes
// or replaces it. issuanceChainRoot seeds the chain for entities whose root
// is authorized by ISSUANCE. Events must already carry method-level
// signature verification.
func EntityKeyCurrentAt(events []LogEvent, governanceID, issuanceChainRoot, signerThumbprint string, position int) (bool, error) {
	if position < 0 || position > len(events) {
		return false, lifecycleError(VerificationCodeEntityKeyInconsistent, -1, "entity-key recording position %d is out of range", position)
	}
	res, err := ResolveEntityKeyChain(events[:position], governanceID, issuanceChainRoot)
	if err != nil {
		return false, err
	}
	return signerThumbprint != "" && res.CurrentThumbprint() == signerThumbprint, nil
}
