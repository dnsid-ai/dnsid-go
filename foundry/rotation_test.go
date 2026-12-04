//go:build dnsid_foundry

package foundry

import (
	"context"
	"errors"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func TestWaitForRotationRequiresPublicConfirmation(t *testing.T) {
	for _, lag := range []string{"ku", "log", "submission"} {
		t.Run(lag, func(t *testing.T) {
			calls := 0
			complete := &c2sptlog.ManagedKeyRotationState{Activated: true, PreviousKid: "old", NewKid: "new"}
			result, err := waitForRotation(context.Background(), func() (*c2sptlog.ManagedKeyRotationState, error) {
				calls++
				if calls == 1 {
					if lag == "submission" {
						return &c2sptlog.ManagedKeyRotationState{}, nil
					}
					return nil, &c2sptlog.ManagedKeyRotationActivationError{Err: errors.New(lag + " is not visible")}
				}
				return complete, nil
			})
			if err != nil || result != complete || calls != 2 {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
		})
	}
}

func TestWaitForRotationDeadlineAndRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if result, err := waitForRotation(ctx, func() (*c2sptlog.ManagedKeyRotationState, error) {
		return nil, &c2sptlog.ManagedKeyRotationActivationError{Err: errors.New("ku is stale")}
	}); result != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	rejected := &c2sptlog.ManagedKeyRotationSubmissionError{RetrySameBytes: false, Err: errors.New("rejected")}
	if _, err := waitForRotation(context.Background(), func() (*c2sptlog.ManagedKeyRotationState, error) { return nil, rejected }); err != rejected {
		t.Fatal(err)
	}
}

func TestRotationProviderReusesPendingKeyAndRetainsPrevious(t *testing.T) {
	source := dnsid.GenerateEd25519KeyProvider()
	oldKid, _ := source.JWK().KeyID()
	intent := &rotationIntent{ID: "saved-operation"}
	saves := 0
	provider := &rotationProvider{deadlineProvider: deadlineProvider{KeyProvider: source, ctx: context.Background()}, intent: intent,
		save: func() error { saves++; return nil }}
	kid, err := provider.GenerateKey(dnsid.JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	reopened := &rotationProvider{deadlineProvider: provider.deadlineProvider, intent: intent, save: provider.save}
	retryKid, err := reopened.GenerateKey(dnsid.JoseAlgEdDSA)
	if err != nil || kid != retryKid || saves != 1 {
		t.Fatalf("pending key was replaced: %s %s %v", kid, retryKid, err)
	}
	if err := provider.Activate(kid); err != nil {
		t.Fatal(err)
	}
	if err := provider.Supersede(oldKid); err != nil {
		t.Fatal(err)
	}
	if source.JWK(oldKid) == nil {
		t.Fatal("old key was deleted")
	}
}

func TestRotateRequiresActiveHandle(t *testing.T) {
	f := newFixture(t)
	id, err := f.client.Create(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := id.Rotate(context.Background()); err == nil || result != nil {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
