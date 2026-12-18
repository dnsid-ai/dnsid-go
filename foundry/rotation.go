//go:build dnsid_foundry

package foundry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// RotationResult confirms public log inclusion and publication at ku.
// The old key remains available for operator-controlled disablement.
type RotationResult struct {
	Success bool   `json:"success"`
	NewKid  string `json:"newKid"`
	OldKid  string `json:"oldKid"`
}

// RotationIntent identifies one pending provider key before signed bytes are fixed.
type RotationIntent struct {
	// ID is reused as the registry idempotency key.
	ID string `json:"id"`
	// Kid is the generated provider key's public identifier.
	Kid string `json:"kid,omitempty"`
}

// Rotate generates a key in the configured provider and waits for both public
// surfaces before enabling signing. An interrupted call resumes the saved rotation.
func (i *FoundryIdentity) Rotate(ctx context.Context) (result *RotationResult, err error) {
	ctx, cancel := operationContext(ctx, activeTimeout)
	defer cancel()
	var doc *RecoveryDocument
	defer func() {
		err = i.client.deadlineError(ctx, doc, err)
		if err != nil {
			result = nil
		}
	}()
	lease, err := i.client.deps.Store.Lock(ctx, i.key)
	if err != nil {
		return nil, i.client.wrap(nil, err)
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	doc, err = lease.Load(ctx)
	if err != nil || doc == nil {
		return nil, failure(Integrity, doc, errors.Join(err, fmt.Errorf("saved identity is missing")))
	}
	if doc.Domain != i.domain || doc.Phase != "complete" || doc.PublicationConfig == nil {
		return nil, failure(Integrity, doc, fmt.Errorf("call Active before Rotate"))
	}
	if doc.SigningPaused && doc.Rotation == nil && doc.RotationIntent == nil {
		return nil, failure(Unresolved, doc, fmt.Errorf("call Active to clear the saved signing pause before Rotate"))
	}
	if i.client.deps.KeyProvider == nil {
		source := doc.KeySource
		if doc.CurrentKeySource != nil {
			source = *doc.CurrentKeySource
		}
		if source.Provider != "" && source.Provider != "file" {
			return nil, failure(UnsupportedContract, doc, fmt.Errorf("config-loaded cloud rotation requires durable provider lifecycle recovery; inject a provider with operator-managed recovery state"))
		}
	}
	if _, err = i.client.onboarding(ctx, doc); err != nil {
		return nil, err
	}
	if err = registryOutcome(doc); err != nil {
		return nil, err
	}
	if doc.Rotation == nil {
		current, keyErr := providerPublic(ctx, i.signer.KeyProvider)
		if keyErr != nil {
			return nil, i.client.wrap(doc, keyErr)
		}
		if err = matchCurrentKey(doc, current); err != nil {
			return nil, err
		}
	} else if doc.Rotation.Domain != i.domain || doc.Rotation.LogReference != doc.PublicationConfig.LogRef {
		return nil, failure(Integrity, doc, fmt.Errorf("saved rotation identity or log changed"))
	}
	// Resolve every refusal before pausing so a refusal leaves state unchanged.
	if err = i.configureManager(doc); err != nil {
		return nil, err
	}
	manager, err := i.IdentityManager()
	if err != nil {
		return nil, err
	}
	trusted := i.logs
	if i.trust != nil {
		trusted, err = i.trust.get(ctx)
		if err != nil {
			return nil, err
		}
	}
	reader, err := trusted.NewReader(doc.PublicationConfig.LogRef)
	if err != nil {
		return nil, err
	}
	client, ok := reader.(*c2sptlog.Client)
	if !ok {
		return nil, failure(UnsupportedContract, doc, fmt.Errorf("rotation requires a trusted c2sp-tlog client"))
	}
	i.signer.pause("key rotation is pending")
	doc.SigningPaused = true
	if doc.RotationIntent == nil {
		var id [32]byte
		if _, err = rand.Read(id[:]); err != nil {
			return nil, err
		}
		doc.RotationIntent = &RotationIntent{ID: hex.EncodeToString(id[:])}
	}
	if err = lease.Save(ctx, doc); err != nil {
		return nil, err
	}
	provider := &rotationProvider{deadlineProvider: deadlineProvider{KeyProvider: i.signer.KeyProvider, ctx: ctx}, intent: doc.RotationIntent,
		save: func() error { return lease.Save(ctx, doc) }}
	store := c2sptlog.ManagedKeyRotationStoreFunc(func(ctx context.Context, state *c2sptlog.ManagedKeyRotationState) error {
		// Snapshot before retaining coordinator-owned state.
		raw, marshalErr := json.Marshal(state)
		if marshalErr != nil {
			return marshalErr
		}
		var saved c2sptlog.ManagedKeyRotationState
		if decodeErr := json.Unmarshal(raw, &saved); decodeErr != nil {
			return decodeErr
		}
		doc.Rotation = &saved
		return lease.Save(ctx, doc)
	})
	controller := c2sptlog.ApplicationSigningControllerFunc(func(ctx context.Context, paused bool) error {
		doc.SigningPaused = paused
		if paused {
			i.signer.pause("key rotation is pending")
			return lease.Save(ctx, doc)
		}
		key, keyErr := providerPublic(ctx, provider)
		if keyErr != nil {
			return keyErr
		}
		doc.CurrentPublicKey, keyErr = json.Marshal(key)
		if keyErr != nil {
			return keyErr
		}
		if saveErr := lease.Save(ctx, doc); saveErr != nil {
			return saveErr
		}
		return i.signer.enable(key)
	})
	state, err := waitForRotation(ctx, func() (*c2sptlog.ManagedKeyRotationState, error) {
		if doc.Rotation == nil {
			return c2sptlog.RotateManagedOperationalKey(ctx, c2sptlog.ManagedKeyRotationOptions{
				Domain: i.domain, Client: client, KeyProvider: provider, RegistryClient: i.client.deps.RegistryClient,
				IdempotencyKey: doc.RotationIntent.ID, Store: store, ApplicationSigning: controller, Publication: manager,
			})
		} else {
			return c2sptlog.ResumeManagedOperationalKeyRotation(ctx, c2sptlog.ResumeManagedKeyRotationOptions{
				KeyProvider: provider, RegistryClient: i.client.deps.RegistryClient, Rotation: doc.Rotation,
				Store: store, ApplicationSigning: controller, Publication: manager,
			})
		}
	})
	if err != nil {
		var argument *dnsid.ArgumentError
		var validation *dnsid.ValidationError
		var registryError *dnsid.RegistryAPIError
		rejected := doc.Rotation != nil && doc.Rotation.Submission != nil && doc.Rotation.Submission.State == dnsid.SubmissionStateRejected
		neverSubmitted := doc.Rotation == nil && (errors.As(err, &argument) || errors.As(err, &validation) || errors.As(err, &registryError) && registryError.StatusCode >= 400 && registryError.StatusCode < 500 && !registryError.Transient())
		if rejected || neverSubmitted {
			current, keyErr := providerPublic(ctx, provider)
			if keyErr == nil {
				keyErr = matchCurrentKey(doc, current)
			}
			if keyErr == nil {
				restored := *doc
				// A never-submitted attempt has no rotation to archive, so it keeps an earlier rejection.
				if doc.Rotation != nil {
					restored.FailedRotation = doc.Rotation
				}
				restored.LastRotationIntent = doc.RotationIntent
				restored.Rotation, restored.RotationIntent = nil, nil
				keyErr = i.observe(ctx, lease, &restored)
				if keyErr == nil {
					*doc = restored
				}
			}
			if keyErr != nil {
				return nil, failure(Unresolved, doc, errors.Join(err, keyErr))
			}
		}
		return nil, i.client.wrap(doc, err)
	}
	// A completed resume restores the handle signer even when no pause callback runs.
	key, keyErr := providerPublic(ctx, provider)
	if keyErr != nil {
		return nil, keyErr
	}
	doc.CurrentPublicKey, err = json.Marshal(key)
	if err != nil {
		return nil, err
	}
	doc.SigningPaused = false
	doc.LastRotation, doc.Rotation, doc.RotationIntent = state, nil, nil
	if err = lease.Save(ctx, doc); err != nil {
		return nil, err
	}
	if err = i.signer.enable(key); err != nil {
		return nil, err
	}
	return &RotationResult{Success: true, NewKid: state.NewKid, OldKid: state.PreviousKid}, nil
}

func waitForRotation(ctx context.Context, step func() (*c2sptlog.ManagedKeyRotationState, error)) (*c2sptlog.ManagedKeyRotationState, error) {
	var backoff pollBackoff
	var lastError error
	for {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, lastError)
		}
		state, err := step()
		lastError = err
		if err == nil && state != nil && state.Activated && !state.ApplicationSigningPaused {
			return state, nil
		}
		if err != nil {
			var activation *c2sptlog.ManagedKeyRotationActivationError
			var submission *c2sptlog.ManagedKeyRotationSubmissionError
			retry := retryable(ctx, err)
			if errors.As(err, &activation) {
				retry = activation.RetryPublication
			} else if errors.As(err, &submission) {
				retry = submission.ShouldRetrySameBytes()
			}
			if !retry {
				return nil, err
			}
		}
		if err = backoff.wait(ctx); err != nil {
			return nil, errors.Join(err, lastError)
		}
	}
}

type rotationProvider struct {
	deadlineProvider
	intent *RotationIntent
	save   func() error
}

func (p *rotationProvider) GenerateKey(alg dnsid.JoseAlg) (string, error) {
	if err := p.ctx.Err(); err != nil {
		return "", err
	}
	if p.intent.Kid == "" {
		kid, err := p.KeyProvider.GenerateKey(alg)
		if kid == "" {
			return "", err
		}
		// A provider can keep the new key and still return an error, for example
		// ErrKeyStoreDurability. Record the kid so a retry reuses that key.
		p.intent.Kid = kid
		if saveErr := p.save(); err != nil || saveErr != nil {
			return "", errors.Join(err, saveErr)
		}
	}
	return p.intent.Kid, p.ctx.Err()
}

func (p *rotationProvider) Supersede(string) error {
	// Retain old key material for operator-controlled disablement.
	return p.ctx.Err()
}
