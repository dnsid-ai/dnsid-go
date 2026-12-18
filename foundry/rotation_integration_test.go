//go:build dnsid_foundry

package foundry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	formatlog "github.com/transparency-dev/formats/log"
	formatproof "github.com/transparency-dev/formats/proof"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Real signed checkpoints and inclusion paths, rather than a proof-verification bypass.
// Two entries suffice for each test's ISSUANCE and one KEY_ROTATION.
type rotationLogSource struct {
	entries [][]byte
	signer  note.Signer
}

func (s *rotationLogSource) proven() ([]c2sptlog.ProvenEntry, []byte, error) {
	hashes := make([]tlog.Hash, len(s.entries))
	for i, raw := range s.entries {
		hashes[i] = c2sptlog.LeafHash(raw)
	}
	root := hashes[0]
	if len(hashes) == 2 {
		root = tlog.NodeHash(hashes[0], hashes[1])
	}
	checkpoint := formatlog.Checkpoint{Origin: "log.example", Size: uint64(len(hashes)), Hash: root[:]}
	signed, err := note.Sign(&note.Note{Text: string(checkpoint.Marshal())}, s.signer)
	if err != nil {
		return nil, nil, err
	}
	result := make([]c2sptlog.ProvenEntry, len(s.entries))
	for i, raw := range s.entries {
		proof := formatproof.TLogProof{Index: uint64(i), Checkpoint: signed}
		if len(hashes) == 2 {
			proof.Hashes = append(proof.Hashes, hashes[1-i])
		}
		result[i] = c2sptlog.ProvenEntry{Index: uint64(i), Entry: bytes.Clone(raw), Proof: proof.Marshal()}
	}
	return result, signed, nil
}
func (s *rotationLogSource) RebuildHistory(context.Context, c2sptlog.Reference, string) ([]c2sptlog.ProvenEntry, error) {
	entries, _, err := s.proven()
	return entries, err
}
func (s *rotationLogSource) ReadEvent(_ context.Context, ref dnsidlog.LogRef) (c2sptlog.ProvenEntry, error) {
	entries, _, err := s.proven()
	if err != nil {
		return c2sptlog.ProvenEntry{}, err
	}
	for _, entry := range entries {
		if string(ref) == fmt.Sprintf("%s@%d", testLR, entry.Index) {
			return entry, nil
		}
	}
	return c2sptlog.ProvenEntry{}, fmt.Errorf("entry is not integrated")
}
func (s *rotationLogSource) RebuildCompleteHistory(context.Context, c2sptlog.Reference, string) (c2sptlog.CompleteHistoryResult, error) {
	entries, checkpoint, err := s.proven()
	return c2sptlog.CompleteHistoryResult{Entries: entries, Checkpoint: checkpoint, CompleteThrough: uint64(len(entries)), CompletenessMode: "test-complete", FreshnessTime: time.Now()}, err
}

type rotationTestRegistry struct {
	*fakeRegistry
	source      *rotationLogSource
	client      *c2sptlog.Client
	mode        string
	submissions [][]byte
	ids         []string
	newKey      jwk.Key
}

func (r *rotationTestRegistry) PrepareKeyRotation(ctx context.Context, domain string, request *dnsid.KeyRotationPreparationRequest, _ string) (*dnsid.PreparedRegistryEvent, error) {
	if r.mode == "prepare-denied" {
		return nil, &dnsid.RegistryAPIError{StatusCode: 403, Code: "FORBIDDEN"}
	}
	if r.mode == "invalid-prepare" {
		return nil, dnsid.NewValidationError("preparation invalid", nil)
	}
	r.newKey = request.PublicKey.(jwk.Key)
	thumb, err := keyThumb(r.newKey)
	if err != nil {
		return nil, err
	}
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventKeyRotation, Domain: domain, Timestamp: time.Now().UTC().Truncate(time.Second), PreviousOperationalThumbprint: request.PreviousKeyID, NewOperationalPublicKey: r.newKey, NewOperationalThumbprint: thumb}
	chain, err := r.client.ChainForWrite(ctx, event)
	if err != nil {
		return nil, err
	}
	prepared, err := r.client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, err
	}
	raw, err := prepared.Bytes()
	return &dnsid.PreparedRegistryEvent{EntryBytes: raw}, err
}

type rotationPublicationKey struct {
	dnsid.KeyProvider
	selected jwk.Key
}

func (p rotationPublicationKey) JWK(...string) jwk.Key { return p.selected }

func (r *rotationTestRegistry) SubmitPreparedEvent(_ context.Context, _ string, raw []byte, id string, _ dnsid.SubmissionSearch) (*dnsid.SubmissionResult, error) {
	r.submissions = append(r.submissions, bytes.Clone(raw))
	r.ids = append(r.ids, id)
	saved := r.f.document("agent")
	if saved.Rotation == nil || !bytes.Equal(saved.Rotation.EntryBytes, raw) || !saved.SigningPaused {
		return nil, errors.New("rotation submitted before durable bytes and pause")
	}
	sum := sha256.Sum256(raw)
	result := &dnsid.SubmissionResult{State: dnsid.SubmissionStateAccepted, EntryHash: hex.EncodeToString(sum[:])}
	if r.mode == "rejected" {
		result.State = dnsid.SubmissionStateRejected
		return result, nil
	}
	if r.mode == "pending" && len(r.submissions) == 1 {
		result.State = dnsid.SubmissionStatePending
		return result, nil
	}
	index := uint64(1)
	result.Index, result.LogRef = &index, testLR+"@1"
	result.KeyID, _ = r.newKey.KeyID()
	if len(r.source.entries) == 1 {
		r.source.entries = append(r.source.entries, bytes.Clone(raw))
	}
	if r.mode != "ku-lag" {
		r.f.publish(rotationPublicationKey{r.f.operational, r.newKey}, r.f.gi, testLR, dnsid.AgentStateActive)
	}
	return result, nil
}

type rotationLagHTTPS struct {
	dnsid.HTTPSFetcher
	registry *rotationTestRegistry
	switched bool
}

func (h *rotationLagHTTPS) FetchJSON(ctx context.Context, url string, options dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	data, cert, err := h.HTTPSFetcher.FetchJSON(ctx, url, options)
	if err == nil && url == "https://agent.example/ku" && !h.switched {
		// Return the old signed-publication snapshot once, then serve the accepted key.
		h.switched = true
		h.registry.f.mu.Lock()
		h.registry.f.publish(rotationPublicationKey{h.registry.f.operational, h.registry.newKey}, h.registry.f.gi, testLR, dnsid.AgentStateActive)
		h.registry.f.mu.Unlock()
	}
	return data, cert, err
}

type interruptRotationStore struct {
	FoundryStore
	provider    dnsid.KeyProvider
	mode        string
	cancel      context.CancelFunc
	interrupted bool
}

func (s *interruptRotationStore) Lock(ctx context.Context, key OperationKey) (FoundryLease, error) {
	lease, err := s.FoundryStore.Lock(ctx, key)
	return &interruptRotationLease{FoundryLease: lease, store: s}, err
}

type interruptRotationLease struct {
	FoundryLease
	store *interruptRotationStore
}

func (l *interruptRotationLease) Save(ctx context.Context, doc *RecoveryDocument) error {
	if err := l.FoundryLease.Save(ctx, doc); err != nil {
		return err
	}
	s := l.store
	if s.interrupted || doc.Rotation == nil || doc.Rotation.Submission == nil {
		return nil
	}
	state := doc.Rotation.Submission.State
	if (s.mode == "activated-crash" && state == dnsid.SubmissionStateAccepted) || (s.mode == "pending" && state == dnsid.SubmissionStatePending) {
		s.interrupted = true
		if s.mode == "activated-crash" {
			if err := s.provider.Activate(doc.Rotation.NewKid); err != nil {
				return err
			}
		}
		s.cancel()
		return ctx.Err()
	}
	return nil
}

func TestRotateRealTransactionAndRecovery(t *testing.T) {
	for _, mode := range []string{"complete", "pending", "activated-crash", "rejected", "invalid-prepare", "prepare-denied", "ku-lag"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			id, err := f.client.Create(context.Background(), "agent")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = id.Active(context.Background()); err != nil {
				t.Fatal(err)
			}
			oldKid, _ := f.operational.JWK().KeyID()
			sk, vk, err := note.GenerateKey(rand.Reader, "log.example")
			if err != nil {
				t.Fatal(err)
			}
			signer, err := note.NewSigner(sk)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := note.NewVerifier(vk)
			if err != nil {
				t.Fatal(err)
			}
			source := &rotationLogSource{entries: [][]byte{bytes.Clone(f.document("agent").Issuance.Operation.EntryBytes)}, signer: signer}
			policy := c2sptlog.Policy{LogVerifier: verifier, MaxCheckpointAge: time.Minute, CheckpointTime: func(*formatlog.Checkpoint, *note.Note) (time.Time, error) { return time.Now(), nil }}
			makeClient := func() *c2sptlog.Client {
				client, err := c2sptlog.New(testLR, c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy))
				if err != nil {
					t.Fatal(err)
				}
				return client
			}
			if err = f.client.deps.LogRegistry.Register("c2sp-tlog", func(string) dnsidlog.LogReader { return makeClient() }); err != nil {
				t.Fatal(err)
			}
			registry := &rotationTestRegistry{fakeRegistry: f.registry, source: source, client: makeClient(), mode: mode}
			f.client.deps.RegistryClient = registry
			if mode == "ku-lag" {
				f.client.deps.HTTPSFetcher = &rotationLagHTTPS{HTTPSFetcher: fakeHTTPS{f}, registry: registry}
				id, err = f.client.Create(context.Background(), "agent")
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "rejected" || mode == "invalid-prepare" || mode == "prepare-denied" {
				lease, err := f.store.Lock(context.Background(), id.key)
				if err != nil {
					t.Fatal(err)
				}
				doc, err := lease.Load(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				doc.LastRotation = &c2sptlog.ManagedKeyRotationState{PreviousKid: "last-completed-old-key", NewKid: oldKid, Activated: true}
				doc.FailedRotation = &c2sptlog.ManagedKeyRotationState{PreviousKid: "earlier-rejected-old-key"}
				if err = lease.Save(context.Background(), doc); err != nil {
					t.Fatal(err)
				}
				if err = lease.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			interruption := &interruptRotationStore{FoundryStore: f.store, provider: f.operational, mode: mode, cancel: cancel}
			f.client.deps.Store = interruption
			result, err := id.Rotate(ctx)
			if mode == "rejected" || mode == "invalid-prepare" || mode == "prepare-denied" {
				if err == nil || result != nil {
					t.Fatalf("failure returned success: %+v %v", result, err)
				}
				doc := f.document("agent")
				if doc.Rotation != nil || doc.RotationIntent != nil || doc.SigningPaused || doc.LastRotationIntent == nil {
					t.Fatalf("failed rotation not archived/restored: %+v %v", doc.Rotation, err)
				}
				if doc.LastRotation == nil || doc.LastRotation.PreviousKid != "last-completed-old-key" {
					t.Fatal("last completed rotation was erased")
				}
				if mode == "rejected" && (doc.FailedRotation == nil || doc.FailedRotation.Submission.State != dnsid.SubmissionStateRejected) {
					t.Fatal("rejection not archived separately")
				}
				if mode != "rejected" && (doc.FailedRotation == nil || doc.FailedRotation.PreviousKid != "earlier-rejected-old-key") {
					t.Fatal("never-submitted failure erased the earlier rejected rotation")
				}
				if _, err = id.Sign([]byte("old key restored")); err != nil {
					t.Fatal(err)
				}
				if _, err = id.Active(context.Background()); err != nil {
					t.Fatal(err)
				}
				return
			}
			if mode == "pending" || mode == "activated-crash" {
				if err == nil || result != nil {
					t.Fatalf("interruption returned success: %+v", result)
				}
				// Pending state alone must guard reopen, even with a stale false pause flag.
				var lease FoundryLease
				lease, err = f.store.Lock(context.Background(), id.key)
				if err != nil {
					t.Fatal(err)
				}
				var doc *RecoveryDocument
				doc, err = lease.Load(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				doc.SigningPaused = false
				if err = lease.Save(context.Background(), doc); err != nil {
					t.Fatal(err)
				}
				if err = lease.Close(); err != nil {
					t.Fatal(err)
				}
				id, err = f.client.Create(context.Background(), "agent")
				if err != nil {
					t.Fatal(err)
				}
				var paused *SigningPaused
				if _, err = id.Sign([]byte("pending")); !errors.As(err, &paused) {
					t.Fatalf("pending reopen enabled signing: %v", err)
				}
				if _, err = id.Active(context.Background()); err == nil || !isKind(err, Unresolved) {
					t.Fatalf("Active bypassed rotation: %v", err)
				}
				result, err = id.Rotate(context.Background())
			}
			if err != nil {
				t.Fatal(err)
			}
			newKid, _ := f.operational.JWK().KeyID()
			if !result.Success || result.OldKid != oldKid || result.NewKid != newKid || newKid == oldKid {
				t.Fatalf("wrong result: %+v", result)
			}
			if mode == "ku-lag" && len(registry.submissions) != 1 {
				t.Fatal("publication lag resubmitted an accepted rotation")
			}
			for n, raw := range registry.submissions {
				if !bytes.Equal(raw, registry.submissions[0]) || registry.ids[n] != registry.ids[0] {
					t.Fatal("retry changed exact bytes or idempotency key")
				}
			}
			doc := f.document("agent")
			if doc.Rotation != nil || doc.RotationIntent != nil || doc.SigningPaused || doc.LastRotation == nil {
				t.Fatal("completion not archived")
			}
			if f.operational.JWK(oldKid) == nil {
				t.Fatal("old key removed")
			}
			if _, err = id.Sign([]byte("confirmed")); err != nil {
				t.Fatal(err)
			}
			reopened, err := f.client.Create(context.Background(), "agent")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = reopened.Sign([]byte("reopened")); err != nil {
				t.Fatal(err)
			}
		})
	}
}
