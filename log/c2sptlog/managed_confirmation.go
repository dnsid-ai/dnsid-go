package c2sptlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

type managedConfirmationError struct {
	state dnsid.SubmissionState
	cause error
}

func (e *managedConfirmationError) Error() string {
	return "dnsid: submission remains unresolved: " + e.cause.Error()
}
func (e *managedConfirmationError) Unwrap() error { return e.cause }

// Reconcile before a retry; only scan verified history when the registration
// cannot locate the saved bytes. Ordinary queued work needs no log scan.
func submitOrConfirmManagedEvent(ctx context.Context, registry dnsid.RegistryPreparedEventClient, client *Client, domain, savedRef string, entry []byte, key string, previous *dnsid.SubmissionResult, record func(*dnsid.SubmissionResult) error) (*dnsid.SubmissionResult, error) {
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	ref, err := ParseReference(savedRef)
	if err != nil {
		return nil, err
	}
	streamID, err := url.PathUnescape(ref.StreamID)
	if err != nil {
		return nil, err
	}
	payload, err := payloadObjectFromEntry(entry)
	if err != nil {
		return nil, err
	}
	seq, ok, err := optionalUint64(payload, "seq")
	if err != nil || !ok {
		return nil, dnsid.NewValidationError("dnsid: saved entry has no sequence", err)
	}
	if client != nil && client.ref != ref {
		return nil, dnsid.NewArgumentError("dnsid: recovery log client differs from saved stream", nil)
	}
	result := cloneSubmission(previous)
	posted := false
	for {
		if result != nil {
			observed, err := registry.GetPreparedEventSubmission(ctx, domain, savedRef, streamID, seq, result)
			if err != nil {
				return nil, &managedConfirmationError{state: result.State, cause: err}
			}
			if observed == nil && posted {
				return result, nil
			}
			if observed != nil {
				if observed.EntryHash != hash {
					return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: fmt.Errorf("registration read did not identify saved bytes")}
				}
				result = observed
				if result.State == dnsid.SubmissionStateIndeterminate {
					accepted, err := resolveManagedHistory(ctx, client, domain, entry)
					if err != nil {
						return nil, &managedConfirmationError{state: result.State, cause: err}
					}
					result = accepted
				}
				if result.State == dnsid.SubmissionStateAccepted && result.KeyID == "" {
					event, err := LogEventFromEntry(entry)
					if err != nil {
						return nil, err
					}
					result.KeyID = event.NewOperationalKid
				}
				if err := record(result); err != nil {
					return nil, &managedConfirmationError{state: result.State, cause: err}
				}
				switch result.State {
				case dnsid.SubmissionStateAccepted, dnsid.SubmissionStateRejected:
					return result, nil
				case dnsid.SubmissionStateSubmitting:
					select {
					case <-ctx.Done():
						return nil, &managedConfirmationError{state: result.State, cause: ctx.Err()}
					case <-time.After(time.Second):
					}
					continue
				case dnsid.SubmissionStatePending:
				default:
					return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: fmt.Errorf("unexpected reconciliation state %q", result.State)}
				}
			}
		}
		// A crash on either side of POST must resume as an unknown attempt.
		if err := record(&dnsid.SubmissionResult{State: dnsid.SubmissionStateIndeterminate, EntryHash: hash}); err != nil {
			return nil, err
		}
		result, err = registry.SubmitPreparedEvent(ctx, domain, bytes.Clone(entry), key)
		if err != nil {
			return nil, err
		}
		if result == nil {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: fmt.Errorf("no submission result")}
		}
		if result.State != dnsid.SubmissionStateSubmitting && result.State != dnsid.SubmissionStateIndeterminate {
			return result, nil
		}
		if err := record(result); err != nil {
			return nil, &managedConfirmationError{state: result.State, cause: err}
		}
		posted = true
		// Bound repeated busy answers, including reads that authorize exact-byte retry.
		select {
		case <-ctx.Done():
			return nil, &managedConfirmationError{state: result.State, cause: ctx.Err()}
		case <-time.After(time.Second):
		}
	}
}

func resolveManagedHistory(ctx context.Context, client *Client, domain string, entry []byte) (*dnsid.SubmissionResult, error) {
	if client == nil || client.source == nil || client.policy.LogVerifier == nil || client.policy.skipProofVerify || client.checkpointStore == nil {
		return nil, fmt.Errorf("saved-stream recovery requires a proof-verifying log client and trusted-checkpoint store")
	}
	ctx = withScanEvidence(ctx)
	entries, err := client.source.RebuildHistory(ctx, client.ref, domain)
	if err != nil {
		return nil, err
	}
	if err := validateHistorySize(entries); err != nil {
		return nil, err
	}
	for _, candidate := range entries {
		if !bytes.Equal(candidate.Entry, entry) {
			continue
		}
		_, proven, err := client.readEvent(ctx, client.ref.FinalEventRef(candidate.Index))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(proven, entry) {
			return nil, dnsid.NewValidationError("dnsid: proven entry differs from saved bytes", nil)
		}
		sum := sha256.Sum256(entry)
		index := candidate.Index
		return &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hex.EncodeToString(sum[:]), Index: &index, LogRef: string(client.ref.FinalEventRef(index))}, nil
	}
	return nil, fmt.Errorf("saved bytes not found in verified saved-stream history; retain the operation and signing pause for an explicit recovery decision")
}
