package c2sptlog

import (
	"context"
	"errors"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type pendingDiscoveryCheckpoint struct {
	checkpoint TrustedC2spCheckpoint
	client     *Client
	scan       *completeScan
	bundle     *StreamBundleSource
	linked     bool
}

func (op *discoveryOperation) advance(ctx context.Context, client *Client, candidate TrustedC2spCheckpoint) error {
	candidate.DiscoveryScope = client.policy.discoveryScope
	if err := validateTrustedCheckpoint(candidate.Origin, candidate); err != nil {
		return dnsid.NewVerificationError(dnsid.VerificationCodeInvalidEvidence, false, "dnsid: invalid accepted c2sp checkpoint tuple", err)
	}
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.closed {
		return context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for i, pending := range op.pending {
		if pending.checkpoint.Origin != candidate.Origin {
			continue
		}
		unchanged, err := client.checkCheckpointAdvance(ctx, pending.checkpoint, candidate)
		if err != nil {
			return err
		}
		next := pendingCheckpoint(ctx, client, candidate)
		next.linked = pending.linked
		if pending.bundle != nil && (next.bundle == nil || pending.bundle.expires.Before(next.bundle.expires)) {
			next.bundle = pending.bundle
		}
		if unchanged && next.scan == nil {
			next.scan = pending.scan
		}
		op.pending[i] = next
		return nil
	}
	var trusted *TrustedC2spCheckpoint
	var err error
	if store, ok := client.checkpointStore.(ContextTrustedC2spCheckpointStore); ok {
		trusted, err = store.LoadContext(ctx, candidate.Origin)
	} else {
		trusted, err = client.checkpointStore.Load(candidate.Origin)
	}
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return err
		}
		return checkpointStoreError("loading trusted c2sp checkpoint", err)
	}
	if trusted != nil {
		// Already admitted origins retain the ordinary advancement rules.
		return client.publishTrustedCheckpoint(ctx, candidate)
	}
	if len(op.pending) > defaultMaxMigrationDepth {
		return invalidMigration("dnsid: too many pending discovery origins", nil)
	}
	op.pending = append(op.pending, pendingCheckpoint(ctx, client, candidate))
	return ctx.Err()
}

func pendingCheckpoint(ctx context.Context, client *Client, checkpoint TrustedC2spCheckpoint) pendingDiscoveryCheckpoint {
	pending := pendingDiscoveryCheckpoint{checkpoint: cloneTrustedCheckpoint(checkpoint), client: client}
	pending.bundle, _ = client.source.(*StreamBundleSource)
	if evidence, ok := ctx.Value(scanEvidenceKey{}).(*scanEvidence); ok {
		pending.scan = evidence.scan
		if evidence.bundle != nil {
			pending.bundle = evidence.bundle
		}
	}
	return pending
}

// Only the final authenticated history links a predecessor. A scanner can
// encounter a forged migration before a valid genesis.
func (op *discoveryOperation) linkHistory(target Reference, events []dnsidlog.LogEvent) {
	op.mu.Lock()
	defer op.mu.Unlock()
	for i := range op.pending {
		p := &op.pending[i]
		if selectorFor(p.client.ref) == selectorFor(target) {
			p.linked = true
			continue
		}
		for _, event := range events {
			if event.Type == dnsidlog.LogEventMigration && event.PreviousLog == p.client.ref.String() {
				p.linked = true
				break
			}
		}
	}
}

func (op *discoveryOperation) Pending() bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	return len(op.pending) > 0
}

func (op *discoveryOperation) Check(ctx context.Context) error {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.check(ctx)
}

func (op *discoveryOperation) check(ctx context.Context) error {
	if op.closed {
		return context.Canceled
	}
	for _, pending := range op.pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		policy := pending.client.policy
		if _, err := policy.validateWitnessTime(pending.checkpoint.WitnessTime); err != nil {
			return logVerificationError(err, false)
		}
		if policy.MaxCheckpointAge > 0 && (pending.checkpoint.WitnessTime.IsZero() || policy.now().Sub(pending.checkpoint.WitnessTime) > policy.MaxCheckpointAge) {
			return logVerificationError(errors.New("dnsid: staged c2sp checkpoint is stale"), false)
		}
		if bundle := pending.bundle; bundle != nil && !bundle.expires.IsZero() && !policy.now().Before(bundle.expires) {
			return logVerificationError(errors.New("dnsid: staged c2sp stream bundle expired"), false)
		}
		if history := pending.client.preloaded; history != nil {
			if err := history.checkExpiry(); err != nil {
				return logVerificationError(err, false)
			}
		}
	}
	return ctx.Err()
}

func (op *discoveryOperation) Commit(ctx context.Context) error {
	op.mu.Lock()
	defer op.mu.Unlock()
	if err := op.check(ctx); err != nil {
		return err
	}
	for _, pending := range op.pending {
		if !pending.linked {
			continue
		}
		publicationCtx := context.WithValue(op.budget.bind(ctx), scanEvidenceKey{}, &scanEvidence{scan: pending.scan})
		if err := pending.client.publishTrustedCheckpoint(publicationCtx, pending.checkpoint); err != nil {
			return logVerificationError(err, false)
		}
	}
	op.pending = nil
	return ctx.Err()
}

func (op *discoveryOperation) Discard() {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.closed = true
	op.pending = nil
	op.profiles = nil
}
