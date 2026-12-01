package c2sptlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

const maxConfirmationAttempts = 1024

// ManagedSubmissionConfirmation confirms exact persisted entries through a
// proof-verifying client bound to the original registration's stream. Registry
// status supplies optional hints, never acceptance evidence. Use this for v2.
// Polling stops at the deadline or after 1024 attempts. Scan-backed readers also
// share their configured aggregate entry-byte budget across the polling call.
type ManagedSubmissionConfirmation struct {
	Client       *Client
	Registry     dnsid.RegistryStatusReader
	PollInterval time.Duration
	// Timeout bounds each confirmation call. Zero requires a context deadline.
	Timeout time.Duration
}

func validateManagedConfirmation(ctx context.Context, registry dnsid.RegistryPreparedEventClient, confirmation *ManagedSubmissionConfirmation, required bool) error {
	if registry != nil {
		target := registry.RegistryTarget()
		if err := target.Validate(); err != nil {
			return err
		}
		required = required || target.API == dnsid.RegistryAPIV2
	}
	if confirmation == nil {
		if required {
			return dnsid.NewArgumentError("dnsid: proof-backed submission confirmation is required", nil)
		}
		return nil
	}
	if confirmation.Client == nil || confirmation.Client.source == nil || confirmation.Client.policy.LogVerifier == nil || confirmation.Client.policy.skipProofVerify || confirmation.Client.checkpointStore == nil {
		return dnsid.NewArgumentError("dnsid: confirmation requires a proof-verifying log client and trusted-checkpoint store", nil)
	}
	if confirmation.Timeout < 0 || confirmation.PollInterval < 0 {
		return dnsid.NewArgumentError("dnsid: confirmation durations cannot be negative", nil)
	}
	if _, ok := ctx.Deadline(); !ok && confirmation.Timeout == 0 {
		return dnsid.NewArgumentError("dnsid: confirmation requires a timeout or context deadline", nil)
	}
	return nil
}

// WaitForPreparedEvent polls until the exact entry has verified inclusion and
// authorized lifecycle history in Client's bound stream. A later chain head or
// replacement registration does not change that binding. Timeout and proof
// failures leave the operation unresolved; they never authorize new bytes.
func (c *ManagedSubmissionConfirmation) WaitForPreparedEvent(ctx context.Context, domain string, entry []byte) (*dnsid.SubmissionResult, error) {
	return c.wait(ctx, domain, entry, nil)
}

func (c *ManagedSubmissionConfirmation) wait(ctx context.Context, domain string, entry []byte, receipt *dnsid.SubmissionResult) (*dnsid.SubmissionResult, error) {
	if err := validateManagedConfirmation(ctx, nil, c, true); err != nil {
		return nil, err
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	ctx = withConfirmationEvidence(ctx)
	interval := c.PollInterval
	if interval == 0 {
		interval = time.Second
	}
	var hintErr error
	for range maxConfirmationAttempts {
		if err := refreshScanEvidence(ctx); err != nil {
			return nil, errors.Join(err, hintErr)
		}
		result, err, hint := c.find(ctx, domain, entry, receipt)
		if result != nil {
			return result, err
		}
		hintErr = hint
		if err != nil {
			return nil, errors.Join(err, hintErr)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.Join(ctx.Err(), hintErr)
		case <-timer.C:
		}
	}
	return nil, errors.Join(fmt.Errorf("dnsid: submission confirmation attempt budget exhausted"), hintErr)
}

func (c *ManagedSubmissionConfirmation) find(ctx context.Context, domain string, entry []byte, receipt *dnsid.SubmissionResult) (*dnsid.SubmissionResult, error, error) {
	prepared, err := c.Client.ParsePreparedEvent(entry)
	if err != nil {
		return nil, err, nil
	}
	event, err := prepared.Event()
	if err != nil || event.Domain != domain {
		return nil, dnsid.NewValidationError("dnsid: confirmation entry does not match the operation domain", err), nil
	}
	ctx = withConfirmationEvidence(ctx)
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	resultAt := func(index uint64) *dnsid.SubmissionResult {
		keyID := event.NewOperationalKid
		if event.Type == dnsidlog.LogEventIssuance {
			keyID = event.InitialOperationalKid
		}
		return &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hash, Index: &index, LogRef: string(c.Client.ref.FinalEventRef(index)), KeyID: keyID}
	}
	try := func(lr string, index uint64) (*dnsid.SubmissionResult, error) {
		ref, locatorIndex, err := ParseFinalEventRef(dnsidlog.LogRef(lr))
		if err != nil || ref != c.Client.ref || locatorIndex != index {
			return nil, nil
		}
		_, proven, err := c.Client.readEvent(ctx, dnsidlog.LogRef(lr))
		if err != nil || !bytes.Equal(proven, entry) {
			return nil, err
		}
		return resultAt(index), nil
	}
	var hintErr error
	if receipt != nil && receipt.EntryHash == hash && receipt.Index != nil {
		result, err := try(receipt.LogRef, *receipt.Index)
		if result != nil {
			return result, nil, nil
		}
		hintErr = err
	}
	if c.Registry != nil {
		// A hint must leave most of the caller's budget for independent evidence.
		budget := 100 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/4)
		}
		hintCtx, cancel := context.WithTimeout(ctx, max(budget, time.Nanosecond))
		detail, statusErr := c.Registry.GetAgentStatus(hintCtx, domain)
		cancel()
		hintErr = errors.Join(hintErr, statusErr)
		if detail != nil && detail.Domain == domain && detail.PublicationConfig.LogRef == c.Client.ref.String() && detail.ChainHead != nil {
			head := detail.ChainHead
			if head.Type == string(event.Type) && (head.EventID == "" || head.EventID == EventID(prepared.SignedBytes())) {
				result, err := try(head.LogRef, head.Index)
				if result != nil {
					return result, nil, nil
				}
				hintErr = errors.Join(hintErr, err)
			}
		}
	}
	// Search only the saved stream when hints are missing, stale, or unavailable.
	entries, err := c.Client.source.RebuildHistory(ctx, c.Client.ref, domain)
	if err != nil {
		return nil, err, hintErr
	}
	if err := validateHistorySize(entries); err != nil {
		return nil, err, hintErr
	}
	for _, candidate := range entries {
		if !bytes.Equal(candidate.Entry, entry) {
			continue
		}
		_, proven, err := c.Client.readEvent(ctx, c.Client.ref.FinalEventRef(candidate.Index))
		if err != nil {
			return nil, err, hintErr
		}
		if !bytes.Equal(proven, entry) {
			return nil, dnsid.NewValidationError("dnsid: confirmed log occurrence differs from persisted bytes", nil), hintErr
		}
		return resultAt(candidate.Index), nil, nil
	}
	return nil, nil, hintErr
}

type managedConfirmationError struct {
	state dnsid.SubmissionState
	cause error
}

func (e *managedConfirmationError) Error() string {
	return fmt.Sprintf("dnsid: submission requires proof-backed confirmation: %v", e.cause)
}
func (e *managedConfirmationError) Unwrap() error { return e.cause }

func submitOrConfirmManagedEvent(ctx context.Context, registry dnsid.RegistryPreparedEventClient, confirmation *ManagedSubmissionConfirmation, domain string, entry []byte, key string, previous *dnsid.SubmissionResult, record func(*dnsid.SubmissionResult) error) (*dnsid.SubmissionResult, error) {
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	if confirmation != nil {
		if confirmation.Timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, confirmation.Timeout)
			defer cancel()
		}
		prepared, err := confirmation.Client.ParsePreparedEvent(entry)
		if err != nil {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: err}
		}
		event, err := prepared.Event()
		if err != nil || event.Domain != domain {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: dnsid.NewValidationError("dnsid: confirmation is bound to another operation", err)}
		}
		if previous != nil && previous.State == dnsid.SubmissionStateSubmitting {
			result, err := confirmation.wait(ctx, domain, entry, previous)
			if err != nil {
				return nil, &managedConfirmationError{state: dnsid.SubmissionStateSubmitting, cause: err}
			}
			return result, nil
		}
		if previous != nil {
			result, err, _ := confirmation.find(ctx, domain, entry, previous)
			if err != nil {
				return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: err}
			}
			if result != nil {
				return result, nil
			}
		}
	}
	// A crash on either side of POST must resume as an unknown attempt, not fresh work.
	if err := record(&dnsid.SubmissionResult{State: dnsid.SubmissionStateIndeterminate, EntryHash: hash}); err != nil {
		return nil, err
	}
	result, err := registry.SubmitPreparedEvent(ctx, domain, append([]byte(nil), entry...), key)
	if err != nil {
		var apiErr *dnsid.RegistryAPIError
		if errors.As(err, &apiErr) && apiErr.API == "" {
			typed := *apiErr
			typed.API = registry.RegistryTarget().API
			err = errors.Join(&typed, err)
		}
		if confirmation != nil {
			accepted, proofErr, hintErr := confirmation.find(ctx, domain, entry, nil)
			if accepted != nil && proofErr == nil {
				return accepted, nil
			}
			if proofErr != nil {
				return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: errors.Join(err, proofErr, hintErr)}
			}
		}
		return nil, err
	}
	if confirmation == nil || result == nil || (result.State != dnsid.SubmissionStateSubmitting && result.State != dnsid.SubmissionStateAccepted) {
		return result, nil
	}
	if result.EntryHash != hash {
		return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: dnsid.NewValidationError("dnsid: journal acknowledgment does not match exact submitted bytes", nil)}
	}
	ack := cloneSubmission(result)
	ack.State = dnsid.SubmissionStateSubmitting // A management receipt is not verified inclusion.
	if err := record(ack); err != nil {
		return nil, &managedConfirmationError{state: dnsid.SubmissionStateSubmitting, cause: err}
	}
	accepted, err := confirmation.wait(ctx, domain, entry, ack)
	if err != nil {
		return nil, &managedConfirmationError{state: dnsid.SubmissionStateSubmitting, cause: err}
	}
	return accepted, nil
}
