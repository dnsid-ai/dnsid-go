package c2sptlog

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/logadmission"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type discoveryRegistry struct {
	config   VerificationRegistryConfig
	maximum  int64
	registry *dnsidlog.LogRegistry
}

type discoveryOperation struct {
	owner    *discoveryRegistry
	budget   migrationBudget
	mu       sync.Mutex
	profiles map[trustSelector]TrustProfile
	pending  []pendingDiscoveryCheckpoint
	closed   bool
}

type discoveryReader struct {
	ref      Reference
	owner    *discoveryRegistry
	snapshot *Client
	scope    context.Context
}

func newDiscoveryRegistry(config VerificationRegistryConfig, maximum int64) (*dnsidlog.LogRegistry, error) {
	d := &discoveryRegistry{config: config, maximum: maximum, registry: dnsidlog.NewLogRegistry()}
	logadmission.RequireIsolation(d.registry)
	if err := d.registry.Register(Method, func(lr string) dnsidlog.LogReader {
		ref, err := ParseReference(lr)
		if err != nil {
			return errorReader{err: logVerificationError(err, false)}
		}
		if !strings.HasPrefix(ref.LogPrefix, "https://") {
			return errorReader{err: logVerificationError(fmt.Errorf("dnsid: advertised-log trust requires HTTPS in every scope"), false)}
		}
		return &discoveryReader{ref: ref, owner: d}
	}); err != nil {
		return nil, err
	}
	return d.registry, nil
}

func (r *discoveryReader) client(ctx context.Context) (*Client, error) {
	if logadmission.IsShared(ctx) {
		return nil, logadmission.ErrIsolation
	}
	scope := logadmission.FromContext(ctx)
	if scope == nil {
		return nil, checkpointStoreError("discovery verification requires an admission scope", nil)
	}
	operation, err := scope.Operation(r.owner, func() logadmission.Operation {
		return &discoveryOperation{owner: r.owner, profiles: make(map[trustSelector]TrustProfile)}
	})
	if err != nil {
		return nil, err
	}
	op, ok := operation.(*discoveryOperation)
	if !ok || op == nil {
		return nil, checkpointStoreError("invalid discovery admission operation", nil)
	}
	if r.snapshot != nil && r.snapshot.policy.admission == op && r.scope != nil && r.scope.Err() == nil {
		return r.snapshot, nil
	}
	return op.client(ctx, r.ref)
}

func (op *discoveryOperation) client(ctx context.Context, ref Reference) (*Client, error) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.closed {
		return nil, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(ref.LogPrefix, "https://") {
		return nil, logVerificationError(fmt.Errorf("dnsid: advertised-log trust requires HTTPS in every scope"), false)
	}
	selector := selectorFor(ref)
	profile, exists := op.profiles[selector]
	if !exists {
		if len(op.profiles) > defaultMaxMigrationDepth {
			return nil, invalidMigration("dnsid: too many discovered log selectors", nil)
		}
		data, err := fetchBounded(op.owner.config.ResourceFetcher, op.budget.bind(ctx), ref.LogPrefix+"/dnsid-trust-profile", op.owner.maximum)
		if err != nil {
			return nil, logVerificationError(err, false)
		}
		profile, err = ParseTrustProfile(data)
		if err != nil {
			return nil, invalidDiscoveryProfile(err)
		}
		if profile.Scope != ref.Scope || profile.LogPrefix != ref.LogPrefix {
			return nil, invalidDiscoveryProfile(fmt.Errorf("dnsid: advertised c2sp-tlog profile does not match the exact reference selector"))
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		op.profiles[selector] = profile
	}
	config, err := profileVerificationConfig(op.owner.config, profile)
	if err != nil {
		return nil, invalidDiscoveryProfile(err)
	}
	config.migrationVerifier = op.verifyMigration
	config.discoveryScope = ref.Scope
	config.admission = op
	registry, err := newPolicyVerificationRegistry(ctx, config, op.owner.maximum, withTrustProfile(profile.Scope, profile.LogPrefix))
	if err != nil {
		return nil, invalidDiscoveryProfile(err)
	}
	reader, err := registry.NewReader(ref.String())
	if err != nil {
		return nil, logVerificationError(err, false)
	}
	client, ok := reader.(*Client)
	if !ok {
		return nil, logVerificationError(fmt.Errorf("dnsid: could not bind advertised c2sp-tlog reader"), false)
	}
	return client, nil
}

func invalidDiscoveryProfile(err error) error {
	return dnsid.NewVerificationError(dnsid.VerificationCodeInvalidEvidence, false, "dnsid: invalid advertised c2sp-tlog trust profile", err)
}

func (op *discoveryOperation) verifyMigration(ctx context.Context, event dnsidlog.LogEvent) (MigrationVerificationResult, error) {
	var reader dnsidlog.LogReader
	var err error
	if strings.HasPrefix(event.PreviousLog, Method+":") {
		ref, parseErr := ParseReference(event.PreviousLog)
		if parseErr != nil {
			return MigrationVerificationResult{}, parseErr
		}
		reader, err = op.client(ctx, ref)
	} else {
		reader, err = op.owner.registry.NewReader(event.PreviousLog)
	}
	if err != nil {
		return MigrationVerificationResult{}, err
	}
	return verifyMigrationThrough(ctx, event, reader)
}

func (r *discoveryReader) Canonical(event dnsidlog.LogEvent) ([]byte, error) {
	client, err := New(r.ref.String())
	if err != nil {
		return nil, err
	}
	return client.Canonical(event)
}

func (r *discoveryReader) PreloadHistory(ctx context.Context, domain string) (dnsidlog.LogReader, error) {
	parent := ctx
	ctx, cancel := dnsid.VerificationContext(ctx)
	defer cancel()
	if logadmission.FromContext(ctx) == nil && !logadmission.IsShared(ctx) {
		var scope *logadmission.Scope
		ctx, scope = logadmission.Begin(ctx)
		defer scope.Close() // Preloading alone does not approve admission.
	}
	client, err := r.client(ctx)
	if err != nil {
		return nil, err
	}
	reader, err := client.PreloadHistory(ctx, domain)
	if err != nil {
		return nil, err
	}
	snapshot, ok := reader.(*Client)
	if !ok || snapshot.preloaded == nil {
		return nil, logVerificationError(fmt.Errorf("dnsid: advertised-log reader could not preload complete history"), false)
	}
	if parent != nil {
		// Retain the invocation context, not the acquisition deadline we cancel here.
		snapshot.preloaded.ctx = parent
	}
	// Retained verified domains must rediscover roots after this invocation ends.
	return &discoveryReader{ref: r.ref, owner: r.owner, snapshot: snapshot, scope: parent}, nil
}

func discoveryRead[T any](ctx context.Context, r *discoveryReader, read func(context.Context, *Client) (T, error)) (result T, err error) {
	ctx, cancel := dnsid.VerificationContext(ctx)
	defer cancel()
	scope := logadmission.FromContext(ctx)
	direct := scope == nil && !logadmission.IsShared(ctx)
	if direct {
		ctx, scope = logadmission.Begin(ctx)
		defer scope.Close()
	}
	client, err := r.client(ctx)
	if err == nil {
		result, err = read(ctx, client)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && direct {
		err = scope.Commit(ctx)
	}
	if err != nil {
		var zero T
		return zero, err
	}
	return result, nil
}

func (r *discoveryReader) KeyTimestamp(ctx context.Context, domain, thumb string) (time.Time, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (time.Time, error) {
		return client.KeyTimestamp(ctx, domain, thumb)
	})
}

func (r *discoveryReader) VerifyBilateralBinding(ctx context.Context, input dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (dnsidlog.BilateralBinding, error) {
		return client.VerifyBilateralBinding(ctx, input)
	})
}

func (r *discoveryReader) VerifyLifecycleBinding(ctx context.Context, input dnsidlog.BilateralBindingInput, thumb string) (dnsidlog.BilateralBinding, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (dnsidlog.BilateralBinding, error) {
		return client.VerifyLifecycleBinding(ctx, input, thumb)
	})
}

func (r *discoveryReader) VerifyOperationalContinuity(ctx context.Context, domain, initial, current string) error {
	_, err := discoveryRead(ctx, r, func(ctx context.Context, client *Client) (struct{}, error) {
		return struct{}{}, client.VerifyOperationalContinuity(ctx, domain, initial, current)
	})
	return err
}

func (r *discoveryReader) VerifyGovernanceRelationship(ctx context.Context, domain, governanceID string) error {
	_, err := discoveryRead(ctx, r, func(ctx context.Context, client *Client) (struct{}, error) {
		return struct{}{}, client.VerifyGovernanceRelationship(ctx, domain, governanceID)
	})
	return err
}

func (r *discoveryReader) VerifyNonRevocation(ctx context.Context, domain string, at time.Time) (dnsidlog.LoggedStateEvidence, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (dnsidlog.LoggedStateEvidence, error) {
		return client.VerifyNonRevocation(ctx, domain, at)
	})
}

func (r *discoveryReader) ReadEvent(ctx context.Context, ref dnsidlog.LogRef) (dnsidlog.LogEvent, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (dnsidlog.LogEvent, error) {
		return client.ReadEvent(ctx, ref)
	})
}

func (r *discoveryReader) RebuildHistory(ctx context.Context, domain string) ([]dnsidlog.LogEvent, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) ([]dnsidlog.LogEvent, error) {
		return client.RebuildHistory(ctx, domain)
	})
}

func (r *discoveryReader) RebuildHistoryThrough(ctx context.Context, domain string, ref dnsidlog.LogRef) (MigrationVerificationResult, error) {
	return discoveryRead(ctx, r, func(ctx context.Context, client *Client) (MigrationVerificationResult, error) {
		return client.RebuildHistoryThrough(ctx, domain, ref)
	})
}
