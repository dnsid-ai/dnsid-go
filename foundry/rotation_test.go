//go:build dnsid_foundry

package foundry

import (
	"context"
	"errors"
	"strings"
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
					return nil, &c2sptlog.ManagedKeyRotationActivationError{RetryPublication: true, Err: errors.New(lag + " is not visible")}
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
	stale := errors.New("ku is stale")
	if result, err := waitForRotation(ctx, func() (*c2sptlog.ManagedKeyRotationState, error) {
		return nil, &c2sptlog.ManagedKeyRotationActivationError{RetryPublication: true, Err: stale}
	}); result != nil || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, stale) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	rejected := &c2sptlog.ManagedKeyRotationSubmissionError{RetrySameBytes: false, Err: errors.New("rejected")}
	if _, err := waitForRotation(context.Background(), func() (*c2sptlog.ManagedKeyRotationState, error) { return nil, rejected }); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
}

func TestRotationProviderReusesPendingKeyAndRetainsPrevious(t *testing.T) {
	source := dnsid.GenerateEd25519KeyProvider()
	oldKid, _ := source.JWK().KeyID()
	intent := &RotationIntent{ID: "saved-operation"}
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
	if result, err := id.Rotate(context.Background()); result != nil || !isKind(err, Integrity) || !strings.Contains(err.Error(), "call Active before Rotate") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

type durabilityErrorProvider struct {
	dnsid.KeyProvider
	generated int
}

func (p *durabilityErrorProvider) GenerateKey(alg dnsid.JoseAlg) (string, error) {
	p.generated++
	kid, err := p.KeyProvider.GenerateKey(alg)
	if err != nil {
		return "", err
	}
	return kid, dnsid.ErrKeyStoreDurability
}

func TestRotationProviderKeepsKidReturnedWithError(t *testing.T) {
	source := &durabilityErrorProvider{KeyProvider: dnsid.GenerateEd25519KeyProvider()}
	intent := &RotationIntent{ID: "saved-operation"}
	provider := &rotationProvider{deadlineProvider: deadlineProvider{KeyProvider: source, ctx: context.Background()}, intent: intent,
		save: func() error { return nil }}
	if _, err := provider.GenerateKey(dnsid.JoseAlgEdDSA); !errors.Is(err, dnsid.ErrKeyStoreDurability) {
		t.Fatalf("provider error was not returned: %v", err)
	}
	kid, err := provider.GenerateKey(dnsid.JoseAlgEdDSA)
	if err != nil || kid == "" || kid != intent.Kid || source.generated != 1 {
		t.Fatalf("retry generated another key: kid=%q intent=%q generated=%d err=%v", kid, intent.Kid, source.generated, err)
	}
}
