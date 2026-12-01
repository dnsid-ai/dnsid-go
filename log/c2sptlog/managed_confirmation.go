package c2sptlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ManagedSubmissionConfirmation confirms exact persisted entries through a
// proof-verifying client bound to the original registration's stream. Registry
// status supplies hints, never acceptance evidence. Use this for the v2 API.
type ManagedSubmissionConfirmation struct {
	Client       *Client
	Registry     dnsid.RegistryStatusReader
	PollInterval time.Duration
	// Timeout bounds each confirmation call. Zero requires a context deadline.
	Timeout time.Duration
}

func validateManagedConfirmation(ctx context.Context, registry dnsid.RegistryPreparedEventClient, confirmation *ManagedSubmissionConfirmation, required bool) error {
	if client, ok := registry.(interface{ API() dnsid.RegistryAPI }); ok && client.API() == dnsid.RegistryAPIV2 {
		required = true
	}
	if confirmation == nil {
		if required {
			return dnsid.NewArgumentError("dnsid: proof-backed submission confirmation is required", nil)
		}
		return nil
	}
	if confirmation.Client == nil || confirmation.Client.source == nil || confirmation.Client.policy.LogVerifier == nil || confirmation.Client.policy.skipProofVerify || confirmation.Registry == nil {
		return dnsid.NewArgumentError("dnsid: confirmation requires a proof-verifying log client and registry status reader", nil)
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
	if err := validateManagedConfirmation(ctx, nil, c, true); err != nil {
		return nil, err
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	interval := c.PollInterval
	if interval == 0 {
		interval = time.Second
	}
	for {
		result, err := c.find(ctx, domain, entry)
		if err != nil || result != nil {
			return result, err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *ManagedSubmissionConfirmation) find(ctx context.Context, domain string, entry []byte) (*dnsid.SubmissionResult, error) {
	prepared, err := c.Client.ParsePreparedEvent(entry)
	if err != nil {
		return nil, err
	}
	event, err := prepared.Event()
	if err != nil || event.Domain != domain {
		return nil, dnsid.NewValidationError("dnsid: confirmation entry does not match the operation domain", err)
	}
	detail, statusErr := c.Registry.GetAgentStatus(ctx, domain)
	var apiErr *dnsid.RegistryAPIError
	if statusErr != nil && !(errors.As(statusErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound) {
		return nil, statusErr
	}
	if statusErr == nil && detail == nil {
		return nil, dnsid.NewValidationError("dnsid: confirmation received no registry detail", nil)
	}
	if detail != nil && detail.Domain != domain {
		return nil, dnsid.NewValidationError("dnsid: confirmation received another domain", nil)
	}
	// The head is only a hint. Scan the saved stream even if the name now
	// identifies a replacement or the head has moved beyond this entry.
	if detail != nil && detail.ChainHead == nil && detail.PublicationConfig.LogRef == c.Client.ref.String() {
		return nil, nil
	}
	ctx = withScanEvidence(ctx)
	entries, err := c.Client.source.RebuildHistory(ctx, c.Client.ref, domain)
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
		ref := c.Client.ref.FinalEventRef(candidate.Index)
		_, proven, err := c.Client.readEvent(ctx, ref)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(proven, entry) {
			return nil, dnsid.NewValidationError("dnsid: confirmed log occurrence differs from persisted bytes", nil)
		}
		sum := sha256.Sum256(entry)
		keyID := event.NewOperationalKid
		if event.Type == dnsidlog.LogEventIssuance {
			keyID = event.InitialOperationalKid
		}
		index := candidate.Index
		return &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hex.EncodeToString(sum[:]), Index: &index, LogRef: string(ref), KeyID: keyID}, nil
	}
	return nil, nil
}

type managedConfirmationError struct {
	state dnsid.SubmissionState
	cause error
}

func (e *managedConfirmationError) Error() string {
	return fmt.Sprintf("dnsid: submission requires proof-backed confirmation: %v", e.cause)
}
func (e *managedConfirmationError) Unwrap() error { return e.cause }

func submitOrConfirmManagedEvent(ctx context.Context, registry dnsid.RegistryPreparedEventClient, confirmation *ManagedSubmissionConfirmation, domain string, entry []byte, key string, previous *dnsid.SubmissionResult) (*dnsid.SubmissionResult, error) {
	if confirmation == nil {
		return registry.SubmitPreparedEvent(ctx, domain, append([]byte(nil), entry...), key)
	}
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
	wait := func() (*dnsid.SubmissionResult, error) {
		result, err := confirmation.WaitForPreparedEvent(ctx, domain, entry)
		if err != nil {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateSubmitting, cause: err}
		}
		return result, nil
	}
	if previous != nil && previous.State == dnsid.SubmissionStateSubmitting {
		return wait()
	}
	// A response or local persistence failure can hide a completed append.
	if previous != nil {
		result, err := confirmation.find(ctx, domain, entry)
		if err != nil {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: err}
		}
		if result != nil {
			return result, nil
		}
	}
	result, err := registry.SubmitPreparedEvent(ctx, domain, append([]byte(nil), entry...), key)
	if err != nil {
		accepted, confirmationErr := confirmation.find(ctx, domain, entry)
		if confirmationErr == nil && accepted != nil {
			return accepted, nil
		}
		if confirmationErr != nil {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateIndeterminate, cause: errors.Join(err, confirmationErr)}
		}
		var apiErr *dnsid.RegistryAPIError
		if errors.As(err, &apiErr) && (apiErr.Code == "wrong_state" || apiErr.Code == "WRONG_STATE") {
			return nil, &managedConfirmationError{state: dnsid.SubmissionStateSubmitting, cause: errors.Join(err, confirmationErr)}
		}
		return nil, err
	}
	if result != nil && (result.State == dnsid.SubmissionStateSubmitting || result.State == dnsid.SubmissionStateAccepted) {
		return wait()
	}
	return result, nil
}
