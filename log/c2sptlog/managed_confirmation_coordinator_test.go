package c2sptlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	formatlog "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

type coordinatorRegistry struct {
	dnsid.RegistryPreparedEventClient
	api         dnsid.RegistryAPI
	posts       int
	entry       []byte
	outcome     string
	afterSubmit func()
}

func (r *coordinatorRegistry) RegistryTarget() dnsid.RegistryConfig {
	return dnsid.RegistryConfig{RegistryURL: "https://registry.example", API: r.api}
}
func (r *coordinatorRegistry) SubmitPreparedEvent(_ context.Context, _ string, entry []byte, _ string) (*dnsid.SubmissionResult, error) {
	r.posts++
	r.entry = append([]byte(nil), entry...)
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	if r.afterSubmit != nil {
		r.afterSubmit()
	}
	switch r.outcome {
	case "accepted":
		return &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hash}, nil
	case "wrong_state":
		return nil, &dnsid.RegistryAPIError{StatusCode: 409, Code: "wrong_state"}
	case "lost_response":
		return nil, &dnsid.RegistryAPIError{Cause: io.ErrUnexpectedEOF}
	default:
		return &dnsid.SubmissionResult{State: dnsid.SubmissionStateSubmitting, EntryHash: hash}, nil
	}
}

func coordinatorConfirmation(t *testing.T, client *Client) *ManagedSubmissionConfirmation {
	t.Helper()
	origin, err := client.ref.Origin()
	if err != nil {
		t.Fatal(err)
	}
	_, verifier := signedSingleEntryProof(t, origin, []byte("pending"), 0)
	reader, err := New(client.ref.String(), WithPolicy(Policy{LogVerifier: verifier}), WithSource(rotationSource{memorySource{}}), WithTrustedCheckpointStore(NewMemoryTrustedC2spCheckpointStore()))
	if err != nil {
		t.Fatal(err)
	}
	return &ManagedSubmissionConfirmation{Client: reader, Registry: confirmationStatus{&dnsid.AgentDetail{Domain: "agent.example.com", PublicationConfig: dnsid.PublicationConfig{LogRef: client.ref.String()}}}, Timeout: 25 * time.Millisecond, PollInterval: time.Millisecond}
}

func publishCoordinatorEntries(t *testing.T, confirmation *ManagedSubmissionConfirmation, entries ...[]byte) {
	t.Helper()
	origin, err := confirmation.Client.ref.Origin()
	if err != nil {
		t.Fatal(err)
	}
	policy, resources := scanFixtureForOrigin(t, entries, origin)
	policy.CheckpointTime = func(*formatlog.Checkpoint, *note.Note) (time.Time, error) { return time.Now(), nil }
	source, err := NewScanSource(policy, ScanSourceConfig{Transport: scanHTTPClient(resources).Transport})
	if err != nil {
		t.Fatal(err)
	}
	confirmation.Client.policy = policy
	confirmation.Client.source = source
	confirmation.Timeout = time.Second
}

func requireConfirmationError(t *testing.T, err error) {
	t.Helper()
	var argument *dnsid.ArgumentError
	if !errors.As(err, &argument) || !strings.Contains(err.Error(), "proof-backed submission confirmation is required") {
		t.Fatalf("expected required-confirmation argument error, got %v", err)
	}
}

func TestManagedSubmissionConfirmation_V1AcceptedResponseWithoutChainHead(t *testing.T) {
	confirmation, entry, _ := confirmationFixture(t)
	confirmation.Registry = confirmationStatus{&dnsid.AgentDetail{Domain: "agent.example.com", PublicationConfig: dnsid.PublicationConfig{LogRef: confirmation.Client.ref.String()}}}
	registry := &coordinatorRegistry{api: dnsid.RegistryAPIV1, outcome: "accepted"}
	result, err := submitOrConfirmManagedEvent(context.Background(), registry, confirmation, "agent.example.com", entry, "key", nil, func(*dnsid.SubmissionResult) error { return nil })
	if err != nil || result.Index == nil || *result.Index != 0 || result.EntryHash == "" || registry.posts != 1 {
		t.Fatalf("result=%+v posts=%d err=%v", result, registry.posts, err)
	}
}

func TestManagedCoordinators_V2RequiresConfirmationBeforePreparation(t *testing.T) {
	t.Run("issuance", func(t *testing.T) {
		client, entity, provider := managedIssuanceFixture(t)
		base := &managedIssuanceRegistry{client: client, entity: entity, operational: provider.JWK(), governanceID: "example.com"}
		registry := &coordinatorRegistry{RegistryPreparedEventClient: base, api: dnsid.RegistryAPIV2}
		store := &memoryManagedIssuanceStore{}
		_, err := BeginManagedIssuance(context.Background(), ManagedIssuanceOptions{Domain: "agent.example.com", GovernanceID: "example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: provider, RegistryClient: struct {
			dnsid.RegistryPreparedEventClient
		}{registry}, IdempotencyKey: "issuance", Store: store, ActivationControl: ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil })})
		requireConfirmationError(t, err)
		if base.prepareCalls != 0 || registry.posts != 0 || store.state != nil {
			t.Fatal("missing confirmation allowed preparation or persistence")
		}
	})
	t.Run("rotation", func(t *testing.T) {
		client, provider, publication := managedRotationFixture(t)
		base := &managedRotationRegistry{client: client}
		registry := &coordinatorRegistry{RegistryPreparedEventClient: base, api: dnsid.RegistryAPIV2}
		persisted := false
		_, err := RotateManagedOperationalKey(context.Background(), ManagedKeyRotationOptions{Domain: "agent.example.com", Client: client, KeyProvider: provider, RegistryClient: struct {
			dnsid.RegistryPreparedEventClient
		}{registry}, IdempotencyKey: "rotation", Store: ManagedKeyRotationStoreFunc(func(context.Context, *ManagedKeyRotationState) error { persisted = true; return nil }), ApplicationSigning: ApplicationSigningControllerFunc(func(context.Context, bool) error { return nil }), Publication: publication})
		requireConfirmationError(t, err)
		if base.prepareCalls != 0 || registry.posts != 0 || persisted {
			t.Fatal("missing confirmation allowed preparation or persistence")
		}
	})
}

func TestManagedIssuance_ConfirmationRecovery(t *testing.T) {
	for _, outcome := range []string{"submitting", "wrong_state", "lost_response"} {
		t.Run(outcome, func(t *testing.T) {
			client, entity, provider := managedIssuanceFixture(t)
			base := &managedIssuanceRegistry{client: client, entity: entity, operational: provider.JWK(), governanceID: "example.com"}
			registry := &coordinatorRegistry{RegistryPreparedEventClient: base, api: dnsid.RegistryAPIV2, outcome: outcome}
			confirmation := coordinatorConfirmation(t, client)
			store := &memoryManagedIssuanceStore{}
			blocked := false
			activation := ManagedIssuanceActivationControllerFunc(func(_ context.Context, value bool) error { blocked = value; return nil })
			state, err := BeginManagedIssuance(context.Background(), ManagedIssuanceOptions{Domain: "agent.example.com", GovernanceID: "example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "issuance", Store: store, ActivationControl: activation, Confirmation: confirmation})
			var operation *ManagedIssuanceOperationError
			want := dnsid.SubmissionStateSubmitting
			if outcome == "lost_response" {
				want = dnsid.SubmissionStateIndeterminate
			}
			if !errors.As(err, &operation) || state == nil || state.Submission.State != want || !store.state.ConfirmByPolling || !blocked {
				t.Fatalf("state=%+v blocked=%v err=%v", state, blocked, err)
			}
			// A new contract cannot retarget the saved operation.
			registry.api = dnsid.RegistryAPIV1
			opts := ResumeManagedIssuanceOptions{Domain: "agent.example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: provider, RegistryClient: registry, Store: store, ActivationControl: activation}
			_, err = ResumeManagedIssuance(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "registry target") {
				t.Fatalf("accepted changed API: %v", err)
			}
			registry.api = dnsid.RegistryAPIV2
			_, err = ResumeManagedIssuance(context.Background(), opts)
			requireConfirmationError(t, err)
			if registry.posts != 1 {
				t.Fatal("resume without confirmation submitted again")
			}
			publishCoordinatorEntries(t, confirmation, registry.entry)
			opts.Confirmation = confirmation
			state, err = ResumeManagedIssuance(context.Background(), opts)
			if err != nil || state.Submission.State != dnsid.SubmissionStateAccepted || !state.ConfirmByPolling || !state.ActivationBlocked || !blocked || registry.posts != 1 || base.prepareCalls != 1 {
				t.Fatalf("state=%+v posts=%d err=%v", state, registry.posts, err)
			}
		})
	}
}

func TestManagedOperationalKeyRotation_ConfirmationRecovery(t *testing.T) {
	for _, outcome := range []string{"submitting", "wrong_state", "lost_response"} {
		t.Run(outcome, func(t *testing.T) {
			client, provider, publication := managedRotationFixture(t)
			base := &managedRotationRegistry{client: client}
			registry := &coordinatorRegistry{RegistryPreparedEventClient: base, api: dnsid.RegistryAPIV2, outcome: outcome}
			confirmation := coordinatorConfirmation(t, client)
			var saved *ManagedKeyRotationState
			store := ManagedKeyRotationStoreFunc(func(_ context.Context, state *ManagedKeyRotationState) error {
				saved = cloneManagedRotation(state)
				return nil
			})
			paused := false
			signing := ApplicationSigningControllerFunc(func(_ context.Context, value bool) error { paused = value; return nil })
			state, err := RotateManagedOperationalKey(context.Background(), ManagedKeyRotationOptions{Domain: "agent.example.com", Client: client, KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "rotation", Store: store, ApplicationSigning: signing, Publication: publication, Confirmation: confirmation})
			var operation *ManagedKeyRotationSubmissionError
			want := dnsid.SubmissionStateSubmitting
			if outcome == "lost_response" {
				want = dnsid.SubmissionStateIndeterminate
			}
			if !errors.As(err, &operation) || state == nil || state.Submission.State != want || !saved.ConfirmByPolling || !paused {
				t.Fatalf("state=%+v paused=%v err=%v", state, paused, err)
			}
			registry.api = dnsid.RegistryAPIV1
			opts := ResumeManagedKeyRotationOptions{Rotation: saved, KeyProvider: provider, RegistryClient: registry, Store: store, ApplicationSigning: signing, Publication: publication}
			_, err = ResumeManagedOperationalKeyRotation(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "registry target") {
				t.Fatalf("accepted changed API: %v", err)
			}
			registry.api = dnsid.RegistryAPIV2
			_, err = ResumeManagedOperationalKeyRotation(context.Background(), opts)
			requireConfirmationError(t, err)
			if registry.posts != 1 {
				t.Fatal("resume without confirmation submitted again")
			}
			history := client.source.(rotationSource)
			publishCoordinatorEntries(t, confirmation, history.entries[0].Entry, registry.entry)
			history.entries = append(history.entries, ProvenEntry{Index: 1, Entry: registry.entry})
			client.source = history
			opts.Rotation = saved
			opts.Confirmation = confirmation
			state, err = ResumeManagedOperationalKeyRotation(context.Background(), opts)
			if err != nil || state.Submission.State != dnsid.SubmissionStateAccepted || !state.ConfirmByPolling || !state.Activated || state.ApplicationSigningPaused || paused || registry.posts != 1 || base.prepareCalls != 1 {
				t.Fatalf("state=%+v posts=%d err=%v", state, registry.posts, err)
			}
		})
	}
}
