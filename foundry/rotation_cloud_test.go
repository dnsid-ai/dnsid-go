//go:build dnsid_foundry

package foundry

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
)

var rotationCloudFactoryOnce sync.Once
var rotationCloudKeys sync.Map

type rotationCloudKey struct {
	provider    dnsid.KeyProvider
	opens       atomic.Int32
	generations atomic.Int32
}

type reopenedCloudProvider struct {
	dnsid.KeyProvider
	remote *rotationCloudKey
}

func (p *reopenedCloudProvider) GenerateKey(algorithm dnsid.JoseAlg) (string, error) {
	p.remote.generations.Add(1)
	return p.KeyProvider.GenerateKey(algorithm)
}

func TestRotateRefusesVolatileConfiguredCloudStateBeforeMutation(t *testing.T) {
	rotationCloudFactoryOnce.Do(func() {
		config.RegisterKeyProviderFactory("aws-kms", config.KeyProviderFactory{
			Validate: func(source config.KeySource) error {
				if source.KeyRef == "" {
					return fmt.Errorf("missing test cloud key reference")
				}
				return nil
			},
			Open: func(_ context.Context, source config.KeySource, _ string) (dnsid.KeyProvider, error) {
				value, ok := rotationCloudKeys.Load(source.KeyRef)
				if !ok {
					return nil, fmt.Errorf("unknown test cloud key reference")
				}
				remote := value.(*rotationCloudKey)
				remote.opens.Add(1)
				// A fresh process/provider handle, with only the selected immutable remote key.
				return &reopenedCloudProvider{KeyProvider: remote.provider, remote: remote}, nil
			},
		})
	})
	f := newFixture(t)
	reference := "arn:aws:kms:us-east-1:111122223333:key/test-rotation"
	remote := &rotationCloudKey{provider: f.operational}
	rotationCloudKeys.Store(reference, remote)
	t.Cleanup(func() { rotationCloudKeys.Delete(reference) })
	loaded, deps := f.client.loaded, f.client.deps
	loaded.KeySource = config.KeySource{Provider: "aws-kms", KeyRef: reference}
	deps.KeyProvider = nil
	var err error
	f.client, err = New(loaded, deps)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.client.Create(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = id.Active(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = id.Rotate(context.Background()); !isKind(err, UnsupportedContract) || !strings.Contains(err.Error(), "durable provider lifecycle recovery") {
		t.Fatalf("unsafe cloud rotation not rejected: %v", err)
	}
	doc := f.document("agent")
	if doc.SigningPaused || doc.Rotation != nil || doc.RotationIntent != nil || remote.generations.Load() != 0 {
		t.Fatal("cloud refusal mutated state or generated a remote key")
	}
	if _, err = id.Sign([]byte("still active")); err != nil {
		t.Fatal(err)
	}
	reopened, err := f.client.Create(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if remote.opens.Load() != 2 {
		t.Fatal("reopen did not use config.OperationalKeyProviderFrom")
	}
	if _, err = reopened.Sign([]byte("fresh configured provider")); err != nil {
		t.Fatal(err)
	}
}
