package c2sptlog

import (
	"context"
	"errors"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func TestManagedRotationPublicationRetryClassification(t *testing.T) {
	for _, tc := range []struct {
		name        string
		observation error
		retry       bool
	}{
		{"invalid binding", dnsid.NewValidationError("accepted rotation continuity mismatch", nil), false},
		{"invalid evidence", dnsid.NewVerificationError(dnsid.VerificationCodeInvalidEvidence, false, "invalid proof", nil), false},
		{"temporary fetch", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "not integrated", nil), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, provider, _ := managedRotationFixture(t)
			registry := &managedRotationRegistry{client: client, state: dnsid.SubmissionStateAccepted}
			_, err := RotateManagedOperationalKey(context.Background(), ManagedKeyRotationOptions{
				Domain: "agent.example.com", Client: client, KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "rotation-retry-classification",
				Store:              ManagedKeyRotationStoreFunc(func(context.Context, *ManagedKeyRotationState) error { return nil }),
				ApplicationSigning: ApplicationSigningControllerFunc(func(context.Context, bool) error { return nil }),
				Publication:        publicationFunc(func(context.Context) (*dnsid.VerifiedDomain, error) { return nil, tc.observation }),
			})
			var activation *ManagedKeyRotationActivationError
			if !errors.As(err, &activation) || activation.RetryPublication != tc.retry || !errors.Is(err, tc.observation) {
				t.Fatalf("wrong retry classification: %v", err)
			}
		})
	}
}

// A verified publication that still serves the previous key at ku is
// publication lag, so it must be retried instead of failing validation.
func TestManagedRotationRetriesVerifiedPublicationServingPreviousKey(t *testing.T) {
	client, provider, verify := managedRotationFixture(t)
	stale, err := verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	registry := &managedRotationRegistry{client: client, state: dnsid.SubmissionStateAccepted}
	_, err = RotateManagedOperationalKey(context.Background(), ManagedKeyRotationOptions{
		Domain: "agent.example.com", Client: client, KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "rotation-ku-lag",
		Store:              ManagedKeyRotationStoreFunc(func(context.Context, *ManagedKeyRotationState) error { return nil }),
		ApplicationSigning: ApplicationSigningControllerFunc(func(context.Context, bool) error { return nil }),
		Publication:        publicationFunc(func(context.Context) (*dnsid.VerifiedDomain, error) { return stale, nil }),
	})
	var activation *ManagedKeyRotationActivationError
	if !errors.As(err, &activation) || !activation.RetryPublication {
		t.Fatalf("previous key at ku was not a retryable publication lag: %v", err)
	}
}

// The log and ku publish independently. A mismatch between exactly the
// previous and new keys, in either direction, is lag and must be retried.
// Any other mismatch is permanent.
func TestManagedRotationRetriesExactKeyMismatchInBothDirections(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mismatch func(r *ManagedKeyRotationState) *operationalKeyMismatchError
		retry    bool
	}{
		{"ku lags log", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: r.PreviousThumbprint, current: r.NewThumbprint}
		}, true},
		{"log lags ku", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: r.NewThumbprint, current: r.PreviousThumbprint}
		}, true},
		{"previous key at ku, unrelated key in log", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: r.PreviousThumbprint, current: "unrelated"}
		}, false},
		{"unrelated key at ku, new key in log", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: "unrelated", current: r.NewThumbprint}
		}, false},
		{"unrelated key at ku", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: "unrelated", current: r.PreviousThumbprint}
		}, false},
		{"unrelated key in log", func(r *ManagedKeyRotationState) *operationalKeyMismatchError {
			return &operationalKeyMismatchError{presented: r.NewThumbprint, current: "unrelated"}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, provider, _ := managedRotationFixture(t)
			registry := &managedRotationRegistry{client: client, state: dnsid.SubmissionStateAccepted}
			var saved *ManagedKeyRotationState
			_, err := RotateManagedOperationalKey(context.Background(), ManagedKeyRotationOptions{
				Domain: "agent.example.com", Client: client, KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "rotation-mismatch-direction",
				Store: ManagedKeyRotationStoreFunc(func(_ context.Context, r *ManagedKeyRotationState) error {
					saved = r
					return nil
				}),
				ApplicationSigning: ApplicationSigningControllerFunc(func(context.Context, bool) error { return nil }),
				Publication: publicationFunc(func(context.Context) (*dnsid.VerifiedDomain, error) {
					return nil, tc.mismatch(saved)
				}),
			})
			var activation *ManagedKeyRotationActivationError
			if !errors.As(err, &activation) || activation.RetryPublication != tc.retry {
				t.Fatalf("retry = %v, want %v: %v", activation != nil && activation.RetryPublication, tc.retry, err)
			}
		})
	}
}
