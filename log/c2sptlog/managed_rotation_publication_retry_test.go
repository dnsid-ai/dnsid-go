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
