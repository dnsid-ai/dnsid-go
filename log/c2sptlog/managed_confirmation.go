package c2sptlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// submitManagedEvent sends the saved bytes once. The registry adapter decides
// whether to send them; search uses only the bound saved stream's verified history.
func submitManagedEvent(ctx context.Context, registry dnsid.RegistryPreparedEventClient, client *Client, domain, savedRef string, entry []byte, key string) (*dnsid.SubmissionResult, error) {
	if client != nil && client.ref.String() != savedRef {
		return nil, dnsid.NewArgumentError("dnsid: recovery log client differs from saved stream", nil)
	}
	search := func(ctx context.Context, entry []byte) (*dnsid.SubmissionResult, error) {
		if client == nil {
			return nil, dnsid.NewArgumentError("dnsid: saved-stream recovery requires the bound log client", nil)
		}
		return resolveManagedHistory(ctx, client, domain, entry)
	}
	result, err := registry.SubmitPreparedEvent(ctx, domain, bytes.Clone(entry), key, search)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("dnsid: registry returned no submission result")
	}
	if result.State == dnsid.SubmissionStateAccepted && result.KeyID == "" {
		event, err := LogEventFromEntry(entry)
		if err != nil {
			return nil, err
		}
		result.KeyID = event.NewOperationalKid
	}
	return result, nil
}

func resolveManagedHistory(ctx context.Context, client *Client, domain string, entry []byte) (*dnsid.SubmissionResult, error) {
	ctx, cancel := dnsid.VerificationContext(ctx)
	defer cancel()
	if client.source == nil || client.policy.LogVerifier == nil || client.policy.skipProofVerify || client.checkpointStore == nil {
		return nil, fmt.Errorf("saved-stream recovery requires a proof-verifying log client and trusted-checkpoint store")
	}
	ctx = withScanEvidence(ctx)
	entries, err := client.source.RebuildHistory(ctx, client.ref, domain)
	if err != nil {
		return nil, err
	}
	if _, _, err := client.verifyHistoryEntries(ctx, domain, entries, nil); err != nil {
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
	// Not found leaves the operation unresolved; signing stays paused.
	return nil, nil
}
