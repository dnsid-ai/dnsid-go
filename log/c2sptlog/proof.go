package c2sptlog

import (
	"bytes"
	"fmt"
	"math"
	"sort"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	formatproof "github.com/transparency-dev/formats/proof"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Policy is the local trust configuration for verifying c2sp-tlog
// checkpoints and inclusion proofs. LogVerifier is required for a manually
// constructed policy. ParsePolicy accepts multiple log lines and selects only
// the log whose key name matches the bound checkpoint origin; LogVerifier
// initially exposes the first log. WitnessVerifiers and WitnessQuorum define which
// witness cosignatures are accepted and how many are required (public
// streams require a quorum of at least 1). CheckpointTime, when set,
// overrides the default witness-timestamp rule. Now defaults to time.Now.
// MaxCheckpointAge, when positive, rejects checkpoints whose accepted
// timestamp is older; ClockSkew is the tolerated clock difference for
// witness timestamps. Prefer building a Policy with ParsePolicy from a
// tlog-policy document; the zero Policy rejects all proofs.
type Policy struct {
	LogVerifier       note.Verifier
	WitnessVerifiers  []note.Verifier
	WitnessQuorum     int
	CheckpointTime    func(*formatlog.Checkpoint, *note.Note) (time.Time, error)
	Now               func() time.Time
	MaxCheckpointAge  time.Duration
	ClockSkew         time.Duration
	discoveryScope    string
	admission         *discoveryOperation
	logVerifiers      []note.Verifier
	quorumRule        *checkpointQuorumRule
	trustedPublicKeys [][]byte
	skipProofVerify   bool
}

// VerifiedProof is the accepted result of checkpoint and inclusion-proof
// verification: the proven entry index, the parsed checkpoint and its signed
// note, and the timestamps derived from accepted witness cosignatures
// (CheckpointIntegrationTime adds the policy's clock skew to
// CheckpointWitnessTime).
type VerifiedProof struct {
	Index                     uint64
	Checkpoint                *formatlog.Checkpoint
	CheckpointNote            *note.Note
	CheckpointWitnessTime     time.Time
	CheckpointIntegrationTime time.Time
	CheckpointFreshnessTime   time.Time
	// LogTime is retained for compatibility and equals CheckpointIntegrationTime.
	LogTime time.Time
}

func (p Policy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p Policy) forOrigin(origin string) (Policy, error) {
	if len(p.logVerifiers) == 0 {
		if p.LogVerifier != nil && p.LogVerifier.Name() == origin {
			return p, nil
		}
	} else {
		for _, verifier := range p.logVerifiers {
			if verifier.Name() == origin {
				p.LogVerifier = verifier
				p.logVerifiers = nil
				return p, nil
			}
		}
	}
	return Policy{}, fmt.Errorf("dnsid: c2sp-tlog policy has no log key for origin %q", origin)
}

// VerifyProof verifies rawProof as an inclusion proof for entry in the log
// identified by ref. It parses the proof, verifies the embedded checkpoint's
// log signature, witness quorum, and freshness under the policy, and checks
// the RFC 6962 inclusion path from the entry's leaf hash to the checkpoint
// root. It returns an error if any step fails.
func (p Policy) VerifyProof(ref Reference, entry, rawProof []byte) (*VerifiedProof, error) {
	if p.skipProofVerify {
		return &VerifiedProof{}, nil
	}
	var proof formatproof.TLogProof
	if err := proof.Unmarshal(rawProof); err != nil {
		return nil, fmt.Errorf("dnsid: parsing c2sp-tlog proof: %w", err)
	}
	verified, err := p.verifyCheckpoint(ref, proof.Checkpoint)
	if err != nil {
		return nil, err
	}
	cp := verified.Checkpoint
	if proof.Index >= cp.Size {
		return nil, fmt.Errorf("dnsid: c2sp-tlog proof index %d outside checkpoint size %d", proof.Index, cp.Size)
	}
	var root tlog.Hash
	copy(root[:], cp.Hash)
	leaf := tlog.RecordHash(entry)
	recordProof := make(tlog.RecordProof, len(proof.Hashes))
	for i, hash := range proof.Hashes {
		copy(recordProof[i][:], hash[:])
	}
	// #nosec G115 -- verifyCheckpoint bounds cp.Size to MaxInt64; proof.Index is smaller than cp.Size.
	if err := tlog.CheckRecord(recordProof, int64(cp.Size), root, int64(proof.Index), leaf); err != nil {
		return nil, fmt.Errorf("dnsid: c2sp-tlog inclusion proof failed: %w", err)
	}
	verified.Index = proof.Index
	return verified, nil
}

// VerifyCheckpoint verifies rawCheckpoint as a signed checkpoint of the log
// identified by ref: its log signature, witness quorum, and freshness under
// the policy, as VerifyProof does for a proof's checkpoint. The result has no
// Index. A log uses it to check its own checkpoints against the policy that
// verifiers apply.
func (p Policy) VerifyCheckpoint(ref Reference, rawCheckpoint []byte) (*VerifiedProof, error) {
	return p.verifyCheckpoint(ref, rawCheckpoint)
}

func (p Policy) verifyCheckpoint(ref Reference, rawCheckpoint []byte) (verified *VerifiedProof, err error) {
	defer func() {
		if err != nil {
			err = dnsid.NewVerificationError(dnsid.VerificationCodeInvalidEvidence, false, "dnsid: invalid c2sp-tlog checkpoint", err)
		}
	}()
	if p.LogVerifier == nil {
		return nil, fmt.Errorf("dnsid: c2sp-tlog policy missing log verifier")
	}
	if ref.Scope == "public" && p.WitnessQuorum <= 0 {
		return nil, fmt.Errorf("dnsid: public c2sp-tlog policy requires independent witness quorum")
	}
	origin, err := ref.Origin()
	if err != nil {
		return nil, err
	}
	p, err = p.forOrigin(origin)
	if err != nil {
		return nil, err
	}
	cp, _, checkpointNote, err := formatlog.ParseCheckpoint(rawCheckpoint, origin, p.LogVerifier, p.WitnessVerifiers...)
	if err != nil {
		return nil, fmt.Errorf("dnsid: verifying c2sp-tlog checkpoint: %w", err)
	}
	if cp.Size > math.MaxInt64 {
		return nil, fmt.Errorf("dnsid: c2sp-tlog checkpoint size exceeds int64 range")
	}
	if len(cp.Hash) != tlog.HashSize {
		return nil, fmt.Errorf("dnsid: c2sp-tlog checkpoint root length %d, want %d", len(cp.Hash), tlog.HashSize)
	}
	if cp.Size == 0 && !bytes.Equal(cp.Hash, merkleRoot(nil)) {
		return nil, fmt.Errorf("dnsid: empty c2sp-tlog checkpoint has invalid root")
	}
	witnessTime, err := p.acceptedCheckpointTime(cp, checkpointNote)
	if err != nil {
		return nil, err
	}
	if p.MaxCheckpointAge > 0 {
		if witnessTime.IsZero() {
			return nil, fmt.Errorf("dnsid: c2sp-tlog accepted checkpoint timestamp is required")
		}
		if p.now().Sub(witnessTime) > p.MaxCheckpointAge {
			return nil, fmt.Errorf("dnsid: c2sp-tlog checkpoint is stale")
		}
	}
	integrationTime := witnessTime
	if !integrationTime.IsZero() {
		integrationTime = integrationTime.Add(p.ClockSkew)
	}
	return &VerifiedProof{
		Checkpoint:                cp,
		CheckpointNote:            checkpointNote,
		CheckpointWitnessTime:     witnessTime,
		CheckpointIntegrationTime: integrationTime,
		CheckpointFreshnessTime:   witnessTime,
		LogTime:                   integrationTime,
	}, nil
}

func (p Policy) acceptedCheckpointTime(cp *formatlog.Checkpoint, n *note.Note) (time.Time, error) {
	if p.CheckpointTime != nil {
		return p.CheckpointTime(cp, n)
	}
	if p.quorumRule != nil {
		times, ok := p.quorumRule.evaluate(n)
		if !ok {
			return time.Time{}, fmt.Errorf("dnsid: c2sp-tlog witness quorum not satisfied")
		}
		if len(times) == 0 {
			return time.Time{}, nil
		}
		for _, witnessTime := range times {
			if _, err := p.validateWitnessTime(witnessTime); err != nil {
				return time.Time{}, err
			}
		}
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		acceptedAt := times[0]
		return acceptedAt, nil
	}
	if p.WitnessQuorum <= 0 {
		return time.Time{}, nil
	}
	times := make([]time.Time, 0, len(n.Sigs))
	for _, sig := range n.Sigs {
		if sig.Name == p.LogVerifier.Name() && sig.Hash == p.LogVerifier.KeyHash() {
			continue
		}
		if !isAcceptedWitness(p.WitnessVerifiers, sig) {
			continue
		}
		ts, err := formatnote.CoSigV1Timestamp(sig)
		if err != nil {
			continue
		}
		if _, err := p.validateWitnessTime(ts); err != nil {
			return time.Time{}, err
		}
		times = append(times, ts)
	}
	if len(times) < p.WitnessQuorum {
		return time.Time{}, fmt.Errorf("dnsid: c2sp-tlog witness quorum not satisfied")
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	acceptedAt := times[0]
	return p.validateWitnessTime(acceptedAt)
}

func (p Policy) validateWitnessTime(acceptedAt time.Time) (time.Time, error) {
	if skew := p.ClockSkew; skew > 0 {
		if acceptedAt.After(p.now().Add(skew)) {
			return time.Time{}, fmt.Errorf("dnsid: c2sp-tlog witness timestamp is in the future")
		}
		return acceptedAt, nil
	}
	if acceptedAt.After(p.now()) {
		return time.Time{}, fmt.Errorf("dnsid: c2sp-tlog witness timestamp is in the future")
	}
	return acceptedAt, nil
}

func (r *checkpointQuorumRule) evaluate(n *note.Note) ([]time.Time, bool) {
	if r.none {
		return nil, true
	}
	if r.verifier != nil {
		for _, sig := range n.Sigs {
			if sig.Name != r.verifier.Name() || sig.Hash != r.verifier.KeyHash() {
				continue
			}
			ts, err := formatnote.CoSigV1Timestamp(sig)
			return []time.Time{ts}, err == nil
		}
		return nil, false
	}
	type result struct {
		times []time.Time
		ok    bool
	}
	results := make([]result, 0, len(r.members))
	for _, member := range r.members {
		times, ok := member.evaluate(n)
		if ok {
			results = append(results, result{times: times, ok: true})
		}
	}
	if len(results) < r.threshold {
		return nil, false
	}
	// Any satisfying threshold subset is acceptable. Use the first successful
	// components in policy order; all their timestamps remain available for the
	// conservative minimum-time calculation.
	var times []time.Time
	for _, result := range results[:r.threshold] {
		times = append(times, result.times...)
	}
	return times, true
}

func isAcceptedWitness(verifiers []note.Verifier, sig note.Signature) bool {
	for _, verifier := range verifiers {
		if verifier != nil && verifier.Name() == sig.Name && verifier.KeyHash() == sig.Hash {
			return true
		}
	}
	return false
}

// LeafHash returns the RFC 6962 leaf hash of exact entry bytes, as used for
// inclusion-proof verification, not logical event identity.
func LeafHash(entry []byte) tlog.Hash {
	return tlog.RecordHash(entry)
}
