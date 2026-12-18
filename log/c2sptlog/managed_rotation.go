package c2sptlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// ManagedKeyRotationState is the durable recovery record for one
// registry-managed operational-key rotation. EntryBytes and IdempotencyKey
// are immutable once first persisted and are retained for recovery. V1 sends
// the key on retries; v2 uses it only as the local operation key.
// Activated with ApplicationSigningPaused false is the terminal state.
type ManagedKeyRotationState struct {
	RegistryTarget           dnsid.RegistryConfig    `json:"registry_target"`
	Domain                   string                  `json:"domain"`
	LogReference             string                  `json:"log_reference"`
	PreviousKid              string                  `json:"previous_kid"`
	PreviousThumbprint       string                  `json:"previous_thumbprint"`
	NewKid                   string                  `json:"new_kid"`
	NewThumbprint            string                  `json:"new_thumbprint"`
	EntryBytes               []byte                  `json:"entry_bytes"`
	EntryHash                string                  `json:"entry_hash"`
	IdempotencyKey           string                  `json:"idempotency_key"`
	Submission               *dnsid.SubmissionResult `json:"submission,omitempty"`
	Activated                bool                    `json:"activated"`
	ApplicationSigningPaused bool                    `json:"application_signing_paused"`
}

// ManagedKeyRotationStore durably saves each recoverable rotation state.
type ManagedKeyRotationStore interface {
	PersistManagedKeyRotation(context.Context, *ManagedKeyRotationState) error
}

// ManagedKeyRotationStoreFunc adapts a function to ManagedKeyRotationStore.
type ManagedKeyRotationStoreFunc func(context.Context, *ManagedKeyRotationState) error

// PersistManagedKeyRotation calls f to persist state.
func (f ManagedKeyRotationStoreFunc) PersistManagedKeyRotation(ctx context.Context, state *ManagedKeyRotationState) error {
	if f == nil {
		return dnsid.NewArgumentError("dnsid: managed key rotation persistence function is required", nil)
	}
	return f(ctx, state)
}

// ApplicationSigningController pauses or resumes new application signatures.
type ApplicationSigningController interface {
	SetApplicationSigningPaused(context.Context, bool) error
}

// ApplicationSigningControllerFunc adapts a function to ApplicationSigningController.
type ApplicationSigningControllerFunc func(context.Context, bool) error

// SetApplicationSigningPaused calls f to update application-signing state.
func (f ApplicationSigningControllerFunc) SetApplicationSigningPaused(ctx context.Context, paused bool) error {
	if f == nil {
		return dnsid.NewArgumentError("dnsid: application-signing control function is required", nil)
	}
	return f(ctx, paused)
}

// ManagedKeyRotationOptions configures a new managed operational-key rotation.
// Store and ApplicationSigning are mandatory durability and safety boundaries.
type ManagedKeyRotationOptions struct {
	Domain             string
	Client             *Client
	KeyProvider        dnsid.KeyProvider
	RegistryClient     dnsid.RegistryPreparedEventClient
	IdempotencyKey     string
	Store              ManagedKeyRotationStore
	ApplicationSigning ApplicationSigningController
	// Publication confirms the new key's publication before activation.
	// Pass the identity's *dnsid.IdentityManager.
	Publication LocalPublicationVerifier
}

// ResumeManagedKeyRotationOptions resumes a previously persisted rotation.
type ResumeManagedKeyRotationOptions struct {
	// Client supplies verified history of the saved stream. Set it for v2 recovery;
	// a missing client raises an error if submission needs a history search.
	Client             *Client
	KeyProvider        dnsid.KeyProvider
	RegistryClient     dnsid.RegistryPreparedEventClient
	Rotation           *ManagedKeyRotationState
	Store              ManagedKeyRotationStore
	ApplicationSigning ApplicationSigningController
	// Publication confirms the new key's publication before activation.
	// Pass the identity's *dnsid.IdentityManager.
	Publication LocalPublicationVerifier
}

// LocalPublicationVerifier fully verifies new evidence for the local
// identity's own publication, without counterparty acceptance.
// *dnsid.IdentityManager implements it.
type LocalPublicationVerifier interface {
	VerifyLocalPublication(context.Context) (*dnsid.VerifiedDomain, error)
}

// ManagedKeyRotationSubmissionError reports a submission or persistence
// failure after exact completed entry bytes have been fixed.
type ManagedKeyRotationSubmissionError struct {
	Rotation         *ManagedKeyRotationState
	State            dnsid.SubmissionState
	TransientFailure bool
	RetrySameBytes   bool
	Err              error
}

func (e *ManagedKeyRotationSubmissionError) Error() string {
	if e == nil || e.Err == nil {
		return "dnsid: managed key rotation submission failed"
	}
	return "dnsid: managed key rotation submission failed: " + e.Err.Error()
}

func (e *ManagedKeyRotationSubmissionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Transient reports whether retrying the operation may succeed.
func (e *ManagedKeyRotationSubmissionError) Transient() bool { return e != nil && e.TransientFailure }

// ShouldRetrySameBytes reports whether this error recommends exact-byte replay.
// V2 registry errors return false because status must be reconciled first.
// Resume an indeterminate saved operation even when this flag is false; false
// never permits changing saved bytes or preparing a replacement.
func (e *ManagedKeyRotationSubmissionError) ShouldRetrySameBytes() bool {
	return e != nil && e.RetrySameBytes
}

// ManagedKeyRotationActivationError reports accepted registry submission with
// incomplete local activation, supersession, pause release, or persistence.
type ManagedKeyRotationActivationError struct {
	Rotation *ManagedKeyRotationState
	// RetryPublication permits polling only while public confirmation is incomplete.
	RetryPublication bool
	Err              error
}

func (e *ManagedKeyRotationActivationError) Error() string {
	if e == nil || e.Err == nil {
		return "dnsid: managed key rotation activation is incomplete"
	}
	return "dnsid: managed key rotation activation is incomplete: " + e.Err.Error()
}

func (e *ManagedKeyRotationActivationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// RotateManagedOperationalKey prepares and submits one registry-managed C2SP
// KEY_ROTATION. The registry exclusively owns publication and append recovery;
// this function activates locally only after an accepted result is bound to the
// exact persisted bytes and final event reference.
func RotateManagedOperationalKey(ctx context.Context, opts ManagedKeyRotationOptions) (*ManagedKeyRotationState, error) {
	if opts.RegistryClient != nil {
		if err := opts.RegistryClient.RegistryTarget().Validate(); err != nil {
			return nil, err
		}
	}

	if err := validateManagedRotationDependencies(opts.KeyProvider, opts.RegistryClient, opts.Store, opts.ApplicationSigning); err != nil {
		return nil, err
	}
	if opts.Publication == nil {
		return nil, dnsid.NewArgumentError("dnsid: managed rotation publication verifier is required", nil)
	}
	if opts.Client == nil {
		return nil, dnsid.NewArgumentError("dnsid: c2sp-tlog client is required", nil)
	}

	domain, err := dnsid.NormalizeFQDN(opts.Domain)
	if err != nil {
		return nil, err
	}
	if err := validateManagedIdempotencyKey(opts.IdempotencyKey); err != nil {
		return nil, err
	}
	previousKey := opts.KeyProvider.JWK()
	previousKid, previousThumb, algorithm, err := managedRotationKey(previousKey)
	if err != nil {
		return nil, err
	}
	newKid, err := opts.KeyProvider.GenerateKey(algorithm)
	if err != nil {
		return nil, err
	}
	newKey := opts.KeyProvider.JWK(newKid)
	providerNewKid, newThumb, _, err := managedRotationKey(newKey)
	if err != nil {
		return nil, err
	}
	if providerNewKid != newKid {
		return nil, dnsid.NewValidationError("dnsid: generated pending key kid does not match the KeyProvider result", nil)
	}
	if newThumb == previousThumb {
		return nil, dnsid.NewValidationError("dnsid: managed KEY_ROTATION requires a distinct pending operational key", nil)
	}

	raw, err := opts.RegistryClient.PrepareKeyRotation(ctx, domain, &dnsid.KeyRotationPreparationRequest{PreviousKeyID: previousThumb, PublicKey: newKey}, opts.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, dnsid.NewValidationError("dnsid: registry preparation returned no entry", nil)
	}
	prepared, err := opts.Client.ParsePreparedEvent(raw.EntryBytes)
	if err != nil {
		return nil, err
	}
	if err := validateManagedPreparedRotation(prepared, domain, previousThumb, newKid, newThumb, newKey); err != nil {
		return nil, err
	}
	prepared, err = opts.Client.SignPreparedEvent(ctx, prepared, SignerPreviousOperational, opts.KeyProvider)
	if err != nil {
		return nil, err
	}
	prepared, err = opts.Client.SignPreparedEventWithKey(ctx, prepared, SignerNewOperational, opts.KeyProvider, newKid)
	if err != nil {
		return nil, err
	}
	entryBytes, err := opts.Client.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		return nil, err
	}
	entryHash := sha256.Sum256(entryBytes)
	rotation := &ManagedKeyRotationState{
		RegistryTarget:           opts.RegistryClient.RegistryTarget(),
		Domain:                   domain,
		LogReference:             opts.Client.ref.String(),
		PreviousKid:              previousKid,
		PreviousThumbprint:       previousThumb,
		NewKid:                   newKid,
		NewThumbprint:            newThumb,
		EntryBytes:               append([]byte(nil), entryBytes...),
		EntryHash:                hex.EncodeToString(entryHash[:]),
		IdempotencyKey:           opts.IdempotencyKey,
		ApplicationSigningPaused: true,
	}
	if err := persistManagedRotation(ctx, opts.Store, rotation); err != nil {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: dnsid.SubmissionStatePrepared, TransientFailure: true, RetrySameBytes: true, Err: err}
	}
	if err := opts.ApplicationSigning.SetApplicationSigningPaused(ctx, true); err != nil {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: dnsid.SubmissionStatePrepared, TransientFailure: true, RetrySameBytes: true, Err: err}
	}
	return submitManagedRotation(ctx, opts.Client, opts.KeyProvider, opts.RegistryClient, rotation, opts.Store, opts.ApplicationSigning, opts.Publication)
}

// ResumeManagedOperationalKeyRotation continues a persisted rotation from its
// saved state:
//   - not accepted: pause signing and resubmit the exact saved bytes with the
//     same operation key through the adapter, which reconciles unknown outcomes;
//   - accepted, not activated: pause signing, verify the new publication, then
//     activate the new key and resume signing;
//   - activated, signing paused: resume signing without network calls;
//   - activated, signing resumed: return the state unchanged. This state is
//     terminal. Archive it; the next rotation starts with a new state.
//
// Every state first validates the provider against the saved keys.
func ResumeManagedOperationalKeyRotation(ctx context.Context, opts ResumeManagedKeyRotationOptions) (*ManagedKeyRotationState, error) {
	if err := validateManagedRotationDependencies(opts.KeyProvider, opts.RegistryClient, opts.Store, opts.ApplicationSigning); err != nil {
		return nil, err
	}
	rotation := cloneManagedRotation(opts.Rotation)
	if rotation == nil || rotation.Domain == "" || rotation.LogReference == "" || len(rotation.EntryBytes) == 0 || validateManagedIdempotencyKey(rotation.IdempotencyKey) != nil || rotation.PreviousKid == "" || rotation.PreviousThumbprint == "" || rotation.NewKid == "" || rotation.NewThumbprint == "" {
		return nil, dnsid.NewArgumentError("dnsid: complete persisted managed key rotation state is required", nil)
	}
	if err := validateManagedTarget(opts.RegistryClient, &rotation.RegistryTarget); err != nil {
		return rotation, err
	}

	if err := validatePersistedManagedRotation(rotation); err != nil {
		return nil, dnsid.NewValidationError("dnsid: persisted managed key rotation state failed integrity validation", err)
	}
	if opts.Publication == nil {
		return rotation, dnsid.NewArgumentError("dnsid: managed rotation publication verifier is required", nil)
	}
	if err := validateManagedProvider(opts.KeyProvider, rotation); err != nil {
		return rotation, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(rotation), Err: err}
	}
	if rotation.Activated {
		if !rotation.ApplicationSigningPaused {
			return rotation, nil
		}
		// Publication was verified before activation was saved; only signing remains.
		return releaseManagedSigning(ctx, rotation, opts.Store, opts.ApplicationSigning)
	}
	if rotation.Submission != nil && rotation.Submission.State == dnsid.SubmissionStateRejected {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: dnsid.SubmissionStateRejected, RetrySameBytes: false, Err: fmt.Errorf("registry rejected the prepared KEY_ROTATION: %s", rotation.Submission.ErrorCode)}
	}
	rotation.ApplicationSigningPaused = true
	state := dnsid.SubmissionStatePrepared
	if rotation.Submission != nil {
		state = rotation.Submission.State
	}
	if err := persistManagedRotation(ctx, opts.Store, rotation); err != nil {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: state, TransientFailure: true, RetrySameBytes: true, Err: err}
	}
	if err := opts.ApplicationSigning.SetApplicationSigningPaused(ctx, true); err != nil {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: state, TransientFailure: true, RetrySameBytes: true, Err: err}
	}
	if rotation.Submission != nil && rotation.Submission.State == dnsid.SubmissionStateAccepted {
		return finishManagedRotation(ctx, opts.KeyProvider, rotation, opts.Store, opts.ApplicationSigning, opts.Publication)
	}
	return submitManagedRotation(ctx, opts.Client, opts.KeyProvider, opts.RegistryClient, rotation, opts.Store, opts.ApplicationSigning, opts.Publication)
}

func submitManagedRotation(ctx context.Context, client *Client, provider dnsid.KeyProvider, registry dnsid.RegistryPreparedEventClient, rotation *ManagedKeyRotationState, store ManagedKeyRotationStore, signing ApplicationSigningController, publication LocalPublicationVerifier) (*ManagedKeyRotationState, error) {
	result, err := submitManagedEvent(ctx, registry, client, rotation.Domain, rotation.LogReference, rotation.EntryBytes, rotation.IdempotencyKey)
	if err != nil {
		state, transient, retry := managedSubmissionFailure(err)
		next := cloneManagedRotation(rotation)
		next.Submission = &dnsid.SubmissionResult{State: state, EntryHash: rotation.EntryHash, ErrorCode: managedSubmissionErrorCode(err)}
		if persistErr := persistManagedRotation(ctx, store, next); persistErr != nil {
			return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: state, TransientFailure: transient, RetrySameBytes: retry, Err: errors.Join(err, persistErr)}
		}
		return next, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(next), State: state, TransientFailure: transient, RetrySameBytes: retry, Err: err}
	}
	if err := validateManagedSubmission(rotation, result); err != nil {
		return rotation, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(rotation), State: dnsid.SubmissionStateRejected, RetrySameBytes: false, Err: err}
	}
	next := cloneManagedRotation(rotation)
	next.Submission = cloneSubmission(result)
	if err := persistManagedRotation(ctx, store, next); err != nil {
		return next, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(next), State: result.State, TransientFailure: true, RetrySameBytes: true, Err: err}
	}
	if result.State == dnsid.SubmissionStateRejected {
		return next, &ManagedKeyRotationSubmissionError{Rotation: cloneManagedRotation(next), State: result.State, RetrySameBytes: false, Err: fmt.Errorf("registry rejected the prepared KEY_ROTATION: %s", result.ErrorCode)}
	}
	if result.State != dnsid.SubmissionStateAccepted {
		return next, nil
	}

	return finishManagedRotation(ctx, provider, next, store, signing, publication)
}

func finishManagedRotation(ctx context.Context, provider dnsid.KeyProvider, next *ManagedKeyRotationState, store ManagedKeyRotationStore, signing ApplicationSigningController, publication LocalPublicationVerifier) (*ManagedKeyRotationState, error) {
	recoverable := next
	if err := verifyManagedPublication(ctx, next, publication); err != nil {
		var stale *operationalKeyMismatchError
		var temporary interface{ Transient() bool }
		// The log and ku publish independently, so either one can still show the
		// previous key while the other shows this exact successor.
		retry := errors.As(err, &stale) && isRotationPublicationLag(stale, next)
		if errors.As(err, &temporary) && temporary.Transient() {
			retry = true
		}
		return recoverable, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(recoverable), RetryPublication: retry, Err: err}
	}
	if err := reconcileManagedRotation(provider, next); err != nil {
		return recoverable, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(recoverable), Err: err}
	}
	activated := cloneManagedRotation(next)
	activated.Activated = true
	activated.ApplicationSigningPaused = true
	if err := persistManagedRotation(ctx, store, activated); err != nil {
		return recoverable, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(recoverable), Err: err}
	}
	return releaseManagedSigning(ctx, activated, store, signing)
}

func isRotationPublicationLag(stale *operationalKeyMismatchError, rotation *ManagedKeyRotationState) bool {
	kuLagsLog := stale.presented == rotation.PreviousThumbprint && stale.current == rotation.NewThumbprint
	logLagsKu := stale.presented == rotation.NewThumbprint && stale.current == rotation.PreviousThumbprint
	return kuLagsLog || logLagsKu
}

func releaseManagedSigning(ctx context.Context, activated *ManagedKeyRotationState, store ManagedKeyRotationStore, signing ApplicationSigningController) (*ManagedKeyRotationState, error) {
	if err := signing.SetApplicationSigningPaused(ctx, false); err != nil {
		return activated, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(activated), Err: err}
	}
	completed := cloneManagedRotation(activated)
	completed.ApplicationSigningPaused = false
	if err := persistManagedRotation(ctx, store, completed); err != nil {
		return activated, &ManagedKeyRotationActivationError{Rotation: cloneManagedRotation(activated), Err: err}
	}
	return completed, nil
}

func validateManagedRotationDependencies(provider dnsid.KeyProvider, registry dnsid.RegistryPreparedEventClient, store ManagedKeyRotationStore, signing ApplicationSigningController) error {
	switch {
	case provider == nil:
		return dnsid.NewArgumentError("dnsid: managed key rotation KeyProvider is required", nil)
	case registry == nil:
		return dnsid.NewArgumentError("dnsid: managed key rotation RegistryPreparedEventClient is required", nil)
	case store == nil:
		return dnsid.NewArgumentError("dnsid: managed key rotation persistence hook is required", nil)
	case signing == nil:
		return dnsid.NewArgumentError("dnsid: managed key rotation application-signing pause hook is required", nil)
	default:
		return nil
	}
}

func validateManagedIdempotencyKey(key string) error {
	if len(key) == 0 || len(key) > 200 || strings.TrimSpace(key) != key {
		return dnsid.NewArgumentError("dnsid: managed key rotation idempotency key must be 1 to 200 bytes without surrounding whitespace", nil)
	}
	return nil
}

func validatePersistedManagedRotation(rotation *ManagedKeyRotationState) error {
	if err := rotation.RegistryTarget.Validate(); err != nil {
		return err
	}
	if err := validateManagedIdempotencyKey(rotation.IdempotencyKey); err != nil {
		return err
	}
	domain, err := dnsid.NormalizeFQDN(rotation.Domain)
	if err != nil {
		return fmt.Errorf("invalid persisted domain: %w", err)
	}
	if domain != rotation.Domain {
		return fmt.Errorf("persisted domain is not normalized")
	}
	ref, err := ParseReference(rotation.LogReference)
	if err != nil {
		return fmt.Errorf("invalid persisted log reference: %w", err)
	}
	if ref.StreamID == domain {
		return fmt.Errorf("persisted stream ID equals the identity domain")
	}
	sum := sha256.Sum256(rotation.EntryBytes)
	if rotation.EntryHash != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("persisted entry hash does not match entry bytes")
	}
	payload, err := payloadObjectFromEntry(rotation.EntryBytes)
	if err != nil {
		return err
	}
	if bound, _ := payload["lr"].(string); bound != "" && bound != rotation.LogReference {
		return fmt.Errorf("persisted entry belongs to a different log reference")
	}
	event, err := LogEventFromEntry(rotation.EntryBytes)
	if err != nil {
		return err
	}
	if event.Type != dnsidlog.LogEventKeyRotation || event.Domain != domain || event.PreviousOperationalThumbprint != rotation.PreviousThumbprint || event.NewOperationalThumbprint != rotation.NewThumbprint {
		return fmt.Errorf("persisted rotation metadata does not match entry bytes")
	}
	newKid, newThumb, _, err := managedRotationKey(event.NewOperationalPublicKey)
	if err != nil {
		return err
	}
	if newKid != rotation.NewKid || newThumb != rotation.NewThumbprint {
		return fmt.Errorf("persisted new key does not match entry bytes")
	}
	return nil
}

func managedRotationKey(key jwk.Key) (string, string, dnsid.JoseAlg, error) {
	if key == nil {
		return "", "", "", dnsid.NewArgumentError("dnsid: managed key rotation key is required", nil)
	}
	kid, ok := key.KeyID()
	if !ok || kid == "" {
		return "", "", "", dnsid.NewValidationError("dnsid: managed key rotation key is missing kid", nil)
	}
	algorithm, ok := key.Algorithm()
	if !ok {
		return "", "", "", dnsid.NewValidationError("dnsid: managed key rotation key is missing alg", nil)
	}
	alg := dnsid.JoseAlg(algorithm.String())
	if !alg.Valid() {
		return "", "", "", dnsid.NewValidationError(fmt.Sprintf("dnsid: managed key rotation key uses unsupported alg %q", alg), nil)
	}
	thumb, err := thumbprint(key)
	if err != nil {
		return "", "", "", err
	}
	return kid, thumb, alg, nil
}

func validateManagedPreparedRotation(prepared *PreparedEvent, domain, previousThumb, newKid, newThumb string, newKey jwk.Key) error {
	event, err := prepared.Event()
	if err != nil {
		return err
	}
	if event.Type != dnsidlog.LogEventKeyRotation || event.Domain != domain {
		return dnsid.NewValidationError("dnsid: registry preparation is not the expected KEY_ROTATION", nil)
	}
	if event.PreviousOperationalThumbprint != previousThumb {
		return dnsid.NewValidationError("dnsid: registry KEY_ROTATION previous thumbprint does not match the active key", nil)
	}
	actualKid, actualThumb, _, err := managedRotationKey(event.NewOperationalPublicKey)
	if err != nil {
		return err
	}
	expectedKid, expectedThumb, _, err := managedRotationKey(newKey)
	if err != nil {
		return err
	}
	if actualKid != newKid || expectedKid != newKid || actualThumb != newThumb || expectedThumb != newThumb || event.NewOperationalThumbprint != newThumb {
		return dnsid.NewValidationError("dnsid: registry KEY_ROTATION new key does not match the generated pending key", nil)
	}
	return nil
}

func validateManagedSubmission(rotation *ManagedKeyRotationState, result *dnsid.SubmissionResult) error {
	if result == nil {
		return dnsid.NewValidationError("dnsid: registry returned no managed key rotation submission result", nil)
	}
	if rotation.Submission != nil && rotation.Submission.EntryHash != "" && result.EntryHash != "" && rotation.Submission.EntryHash != result.EntryHash {
		return dnsid.NewValidationError("dnsid: registry reconciled a different entry hash for this managed key rotation", nil)
	}
	switch result.State {
	case dnsid.SubmissionStatePrepared, dnsid.SubmissionStateSubmitting, dnsid.SubmissionStatePending, dnsid.SubmissionStateIndeterminate, dnsid.SubmissionStateRejected:
		return nil
	case dnsid.SubmissionStateAccepted:
	default:
		return dnsid.NewValidationError(fmt.Sprintf("dnsid: unknown managed key rotation submission state %q", result.State), nil)
	}
	sum := sha256.Sum256(rotation.EntryBytes)
	expectedHash := hex.EncodeToString(sum[:])
	if rotation.EntryHash != expectedHash || result.EntryHash != expectedHash {
		return dnsid.NewValidationError("dnsid: accepted submission entry hash does not match the exact managed key rotation bytes", nil)
	}
	if result.KeyID != rotation.NewKid {
		return dnsid.NewValidationError("dnsid: accepted submission key_id does not match the pending key", nil)
	}
	if result.Index == nil || result.LogRef == "" {
		return dnsid.NewValidationError("dnsid: accepted submission is missing its final c2sp-tlog reference", nil)
	}
	ref, index, err := ParseFinalEventRef(dnsidlog.LogRef(result.LogRef))
	if err != nil || ref.String() != rotation.LogReference || index != *result.Index {
		return dnsid.NewValidationError("dnsid: accepted submission final reference does not match the managed key rotation stream and index", err)
	}
	return nil
}

func verifyManagedPublication(ctx context.Context, rotation *ManagedKeyRotationState, publication LocalPublicationVerifier) error {
	if rotation.Submission == nil || rotation.Submission.State != dnsid.SubmissionStateAccepted {
		return dnsid.NewValidationError("dnsid: activation requires saved acceptance", nil)
	}
	if err := validateManagedSubmission(rotation, rotation.Submission); err != nil {
		return err
	}
	observed, err := publication.VerifyLocalPublication(ctx)
	if err != nil {
		return err
	}
	if observed == nil || observed.CachedState() != "fresh" || observed.Domain() != rotation.Domain || observed.Record() == nil || observed.Record().LogRef != rotation.LogReference || observed.KeySet() == nil || observed.LogReader() == nil {
		return dnsid.NewValidationError("dnsid: current signed publication does not match managed rotation", nil)
	}
	key, err := observed.KeySet().CurrentOperationalSigningKey(observed.Record().Version)
	if err != nil {
		return err
	}
	thumb, err := key.Thumbprint()
	if err == nil && key.Kid() == rotation.PreviousKid && thumb == rotation.PreviousThumbprint {
		return dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "dnsid: accepted rotation is not published at ku yet", nil)
	}
	if err != nil || key.Kid() != rotation.NewKid || thumb != rotation.NewThumbprint {
		return dnsid.NewValidationError("dnsid: published operational key does not match managed rotation", err)
	}
	expected, err := LogEventFromEntry(rotation.EntryBytes)
	if err != nil {
		return err
	}
	event, err := observed.LogReader().ReadEvent(ctx, dnsidlog.LogRef(rotation.Submission.LogRef))
	if err != nil {
		return err
	}
	if event.Type != expected.Type || event.Domain != expected.Domain || !event.Timestamp.Equal(expected.Timestamp) || event.PreviousOperationalThumbprint != expected.PreviousOperationalThumbprint || event.NewOperationalThumbprint != expected.NewOperationalThumbprint || event.NewOperationalKid != expected.NewOperationalKid || event.PreviousOperationalSignature != expected.PreviousOperationalSignature || event.NewOperationalSignature != expected.NewOperationalSignature {
		return dnsid.NewValidationError("dnsid: accepted managed rotation continuity mismatch", nil)
	}
	return nil
}

func validateManagedProvider(provider dnsid.KeyProvider, rotation *ManagedKeyRotationState) error {
	accepted := rotation.Submission != nil && rotation.Submission.State == dnsid.SubmissionStateAccepted
	if rotation.Submission != nil {
		if err := validateManagedSubmission(rotation, rotation.Submission); err != nil {
			return err
		}
	}
	if rotation.Activated && !accepted {
		return dnsid.NewValidationError("dnsid: activated rotation has no saved acceptance", nil)
	}
	kid, thumb, _, err := managedRotationKey(provider.JWK())
	if err != nil {
		return err
	}
	newActive := kid == rotation.NewKid && thumb == rotation.NewThumbprint
	previousActive := kid == rotation.PreviousKid && thumb == rotation.PreviousThumbprint
	if (!previousActive && (!accepted || !newActive)) || (rotation.Activated && !newActive) {
		return dnsid.NewValidationError("dnsid: active provider does not match saved rotation", nil)
	}
	newKid, newThumb, _, err := managedRotationKey(provider.JWK(rotation.NewKid))
	if err != nil || newKid != rotation.NewKid || newThumb != rotation.NewThumbprint {
		return dnsid.NewValidationError("dnsid: target provider does not match saved rotation", err)
	}
	for _, listed := range provider.ListKeyIds() {
		if listed == rotation.PreviousKid {
			previousKid, previousThumb, _, err := managedRotationKey(provider.JWK(listed))
			if err != nil || previousKid != rotation.PreviousKid || previousThumb != rotation.PreviousThumbprint {
				return dnsid.NewValidationError("dnsid: saved previous key is unavailable or changed", err)
			}
			return nil
		}
	}
	if !accepted || !newActive {
		return dnsid.NewValidationError("dnsid: previous key is absent before accepted activation", nil)
	}
	return nil
}

func reconcileManagedRotation(provider dnsid.KeyProvider, rotation *ManagedKeyRotationState) error {
	if err := validateManagedProvider(provider, rotation); err != nil {
		return err
	}
	activeKid, _ := provider.JWK().KeyID()
	if activeKid != rotation.NewKid {
		if err := provider.Activate(rotation.NewKid); err != nil {
			return err
		}
	}
	kid, thumb, _, err := managedRotationKey(provider.JWK())
	if err != nil || kid != rotation.NewKid || thumb != rotation.NewThumbprint {
		return dnsid.NewValidationError("dnsid: activated key does not match saved rotation", err)
	}
	for _, kid := range provider.ListKeyIds() {
		if kid == rotation.PreviousKid {
			return provider.Supersede(rotation.PreviousKid)
		}
	}
	return nil
}

func persistManagedRotation(ctx context.Context, store ManagedKeyRotationStore, rotation *ManagedKeyRotationState) error {
	if err := store.PersistManagedKeyRotation(ctx, cloneManagedRotation(rotation)); err != nil {
		return fmt.Errorf("dnsid: persisting managed key rotation: %w", err)
	}
	return nil
}

func cloneManagedRotation(rotation *ManagedKeyRotationState) *ManagedKeyRotationState {
	if rotation == nil {
		return nil
	}
	copy := *rotation
	copy.EntryBytes = append([]byte(nil), rotation.EntryBytes...)
	copy.Submission = cloneSubmission(rotation.Submission)
	return &copy
}

func cloneSubmission(result *dnsid.SubmissionResult) *dnsid.SubmissionResult {
	if result == nil {
		return nil
	}
	copy := *result
	if result.Index != nil {
		index := *result.Index
		copy.Index = &index
	}
	return &copy
}
