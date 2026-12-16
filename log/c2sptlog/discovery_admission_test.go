package c2sptlog

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/logadmission"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

const discoveryDomain = "agent.example.com"

func (f *discoveryFixture) discoveryConfig() VerificationRegistryConfig {
	return VerificationRegistryConfig{Discovery: true, Transport: f.transport, MaxBundleLifetime: 10 * time.Minute, CheckpointMaxAge: 10 * time.Minute}
}

func (f *discoveryFixture) registry(t *testing.T, store TrustedC2spCheckpointStore) *dnsidlog.LogRegistry {
	t.Helper()
	cfg := f.discoveryConfig()
	cfg.TrustedCheckpointStore = store
	registry, err := NewVerificationRegistry(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func (f *discoveryFixture) requireProfiles(t *testing.T, want int) {
	t.Helper()
	if got, _ := f.requestCount(); got != want {
		t.Fatalf("%s profile requests = %d, want %d", f.prefix, got, want)
	}
}

func requireOrigins(t *testing.T, store *MemoryTrustedC2spCheckpointStore, want int) {
	t.Helper()
	if store.discoveredOrigins != want || len(store.checkpoints) != want {
		t.Fatalf("admissions = %d, checkpoints = %d, want %d", store.discoveredOrigins, len(store.checkpoints), want)
	}
}

func requirePermanentCode(t *testing.T, err error, code dnsid.VerificationCode) {
	t.Helper()
	checkpointCode(t, err, code, false)
}

type publicationStore struct {
	*MemoryTrustedC2spCheckpointStore
	attempts  atomic.Int32
	firstLoad atomic.Bool
	before    func(context.Context, int32) error
}

func (s *publicationStore) LoadContext(ctx context.Context, origin string) (*TrustedC2spCheckpoint, error) {
	if s.firstLoad.CompareAndSwap(true, false) {
		if err := s.before(ctx, 0); err != nil {
			return nil, err
		}
	}
	return s.MemoryTrustedC2spCheckpointStore.LoadContext(ctx, origin)
}

func (s *publicationStore) CompareAndSwapContext(ctx context.Context, origin string, expected *TrustedC2spCheckpoint, next TrustedC2spCheckpoint) (bool, error) {
	if err := s.before(ctx, s.attempts.Add(1)); err != nil {
		return false, err
	}
	return s.MemoryTrustedC2spCheckpointStore.CompareAndSwapContext(ctx, origin, expected, next)
}

func TestDiscovery_StagedBundleExpiresBeforePublication(t *testing.T) {
	f := newDiscoveryFixture(t, true)
	store := NewMemoryTrustedC2spCheckpointStore()
	reader, _ := f.registry(t, store).NewReader(f.lr)
	ctx, scope := logadmission.Begin(t.Context())
	defer scope.Close()
	client, err := reader.(*discoveryReader).client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RebuildHistory(ctx, discoveryDomain); err != nil {
		t.Fatal(err)
	}
	if !scope.Pending() {
		t.Fatal("missing staged checkpoint")
	}
	// Bundle lasts five minutes, checkpoint ten.
	client.policy.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	requirePermanentCode(t, scope.Commit(ctx), dnsid.VerificationCodeLogError)
	requireOrigins(t, store, 0)
}

func TestDiscovery_CancelAtPublication(t *testing.T) {
	f := newDiscoveryFixture(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := &publicationStore{MemoryTrustedC2spCheckpointStore: NewMemoryTrustedC2spCheckpointStore(), before: func(_ context.Context, n int32) error {
		if n == 1 {
			cancel()
		}
		return nil
	}}
	registry := f.registry(t, store)
	reader, _ := registry.NewReader(f.lr)
	if _, err := reader.(*discoveryReader).PreloadHistory(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 0)
	manager := f.verifier(t, registry, f.record, false)
	if result, err := manager.VerifyDomain(ctx, discoveryDomain); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatalf("cancel: %v, %v", result, err)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 0)
	f.requireProfiles(t, 2)
	if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 1)
	f.requireProfiles(t, 3)
}

// Hold the first invocation during acquisition (0) or at its first CAS (1).
func pauseAdmission(t *testing.T, at int32) (*publicationStore, <-chan struct{}, func()) {
	t.Helper()
	entered, resume := make(chan struct{}), make(chan struct{})
	store := &publicationStore{MemoryTrustedC2spCheckpointStore: NewMemoryTrustedC2spCheckpointStore(), before: func(ctx context.Context, n int32) error {
		if n == at {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}
	store.firstLoad.Store(at == 0)
	return store, entered, func() { close(resume) }
}

func TestDiscovery_LocalConfirmationIsolatedFromDeniedVerification(t *testing.T) {
	for _, composed := range []bool{false, true} {
		t.Run(fmt.Sprintf("composed=%t", composed), func(t *testing.T) {
			f := newDiscoveryFixture(t, false)
			store, entered, resume := pauseAdmission(t, 0)
			registry := f.registry(t, store)
			if composed {
				inner := registry
				registry = dnsidlog.NewLogRegistry()
				if err := registry.Register(Method, func(lr string) dnsidlog.LogReader {
					r, err := inner.NewReader(lr)
					if err != nil {
						t.Error(err)
					}
					return r
				}); err != nil {
					t.Fatal(err)
				}
			}
			manager := f.manager(t, registry, f.record, dnsid.Config{Identity: f.identity, Verification: dnsid.VerificationConfig{TrustedEntities: []dnsid.TrustedEntity{}}})
			done := make(chan error, 1)
			go func() { _, err := manager.VerifyLocalPublication(t.Context()); done <- err }()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("confirmation ended before publication: %v", err)
			}
			for range 2 {
				result, err := manager.RefreshDomain(t.Context(), discoveryDomain, dnsid.VerifyDomainOpts{})
				if result != nil || !errors.Is(err, dnsid.ErrCounterpartyNotAccepted) {
					t.Errorf("concurrent denial: %v, %v", result, err)
				}
			}
			if store.attempts.Load() != 0 {
				t.Error("denied call attempted publication")
			}
			requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 0)
			f.requireProfiles(t, 3)
			resume()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 1)
			if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); !errors.Is(err, dnsid.ErrCounterpartyNotAccepted) {
				t.Fatalf("local publication bypassed acceptance: %v", err)
			}
			f.requireProfiles(t, 3)
		})
	}
}

func TestDiscovery_PartialPublicationReconcilesWithoutReset(t *testing.T) {
	prev, dest := migrationFixtures(t, false)
	failure := errors.New("second write unavailable")
	store := &publicationStore{MemoryTrustedC2spCheckpointStore: NewMemoryTrustedC2spCheckpointStore(), before: func(_ context.Context, n int32) error {
		if n == 2 {
			return failure
		}
		return nil
	}}
	manager := dest.verifier(t, dest.registry(t, store), dest.record, false)
	result, err := manager.VerifyDomain(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeCheckpointStore)
	if result != nil || !errors.Is(err, failure) {
		t.Fatalf("partial publication: %v, %v", result, err)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 1)
	var retained TrustedC2spCheckpoint
	for _, v := range store.checkpoints {
		retained = v
	}
	before, _ := prev.requestCount()
	if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	prev.requireProfiles(t, before+1)
	dest.requireProfiles(t, 2)
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 2)
	if store.attempts.Load() != 3 || !trustedCheckpointsEqual(retained, store.checkpoints[retained.Origin]) {
		t.Fatal("recovery replaced committed trust")
	}
	if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	dest.requireProfiles(t, 2)
}

func TestDiscovery_ConcurrentPeerChecks(t *testing.T) {
	f := newDiscoveryFixture(t, false)
	f.identity.PolicyFlags = []dnsid.PolicyFlag{dnsid.PolicyFlagMTLS}
	publisher, err := dnsid.NewIdentityManager(dnsid.Config{Identity: f.identity}, f.publisher.KeyProvider(), dnsid.WithEntityKeyProvider(f.entity), dnsid.WithMasterKeyProvider(f.master))
	if err != nil {
		t.Fatal(err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatal(err)
	}
	store, entered, resume := pauseAdmission(t, 1)
	manager := f.verifier(t, f.registry(t, store), record, false)
	done := make(chan error, 1)
	go func() {
		_, err := manager.VerifyDomainWithOptions(t.Context(), discoveryDomain, dnsid.VerifyDomainOpts{VerifiedPeerCertificateChains: [][]*x509.Certificate{{{DNSNames: []string{discoveryDomain}}}}})
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("accepted peer ended before publication: %v", err)
	}
	for range 2 {
		_, err = manager.VerifyDomain(t.Context(), discoveryDomain)
		requirePermanentCode(t, err, dnsid.VerificationCodeTLSError)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 0)
	f.requireProfiles(t, 3)
	resume()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 1)
	_, err = manager.VerifyDomain(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeTLSError)
	f.requireProfiles(t, 3)
}

func TestDiscovery_DeniedOriginsDoNotExhaustCapacity(t *testing.T) {
	store := NewMemoryTrustedC2spCheckpointStore()
	first := newDiscoveryFixture(t, false)
	registry := first.registry(t, store)
	for _, entity := range []dnsid.TrustedEntity{{GovernanceID: "other.example"}, {GovernanceID: "example.com", EntityKeyThumbprints: []string{strings.Repeat("A", 43)}}} {
		f := newDiscoveryFixture(t, false)
		manager := f.manager(t, registry, f.record, dnsid.Config{Verification: dnsid.VerificationConfig{TrustedEntities: []dnsid.TrustedEntity{entity}}})
		for range 2 {
			if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); !errors.Is(err, dnsid.ErrCounterpartyNotAccepted) {
				t.Fatal(err)
			}
		}
		f.requireProfiles(t, 2)
		requireOrigins(t, store, 0)
	}
	manager := first.manager(t, registry, first.record, dnsid.Config{Verification: dnsid.VerificationConfig{TrustedEntities: []dnsid.TrustedEntity{{GovernanceID: "example.com"}}}})
	if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	requireOrigins(t, store, 1)
}

func TestDiscovery_PinnedNamespaceAndCacheIsolation(t *testing.T) {
	for _, discoveryFirst := range []bool{true, false} {
		f := newDiscoveryFixture(t, false)
		store := NewMemoryTrustedC2spCheckpointStore()
		cache := dnsid.NewIdentityCache(time.Minute)
		cfg := f.discoveryConfig()
		cfg.Discovery = false
		cfg.TrustProfiles = []TrustProfile{f.profile}
		cfg.TrustedCheckpointStore = store
		pinned, err := NewVerificationRegistry(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		first, second := pinned, f.registry(t, store)
		if discoveryFirst {
			first, second = second, first
		}
		verify := func(registry *dnsidlog.LogRegistry) error {
			m := f.manager(t, registry, f.record, dnsid.Config{}, dnsid.WithIdentityCache(cache))
			_, err := m.VerifyDomain(t.Context(), discoveryDomain)
			return err
		}
		if err := verify(first); err != nil {
			t.Fatal(err)
		}
		origin := strings.TrimPrefix(f.prefix, "https://")
		old := store.checkpoints[origin]
		before := store.discoveredOrigins
		requirePermanentCode(t, verify(second), dnsid.VerificationCodeCheckpointStore)
		f.requireProfiles(t, 1)
		if before != store.discoveredOrigins || !trustedCheckpointsEqual(old, store.checkpoints[origin]) {
			t.Fatal("adopted another trust namespace")
		}
	}
}

func TestDiscovery_CompetingScopesAndReopening(t *testing.T) {
	f := newDiscoveryFixture(t, false)
	store, entered, resume := pauseAdmission(t, 1)
	read := func(reg *dnsidlog.LogRegistry, lr string) error {
		reader, err := reg.NewReader(lr)
		if err != nil {
			return err
		}
		_, err = reader.RebuildHistory(t.Context(), discoveryDomain)
		return err
	}
	public := f.lr
	first := f.registry(t, store)
	done := make(chan error, 1)
	go func() { done <- read(first, public) }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("first writer: %v", err)
	}
	f.lr = strings.Replace(public, ":public:", ":testnet:", 1)
	f.issue(t, false)
	if err := read(f.registry(t, store), f.lr); err != nil {
		t.Fatal(err)
	}
	resume()
	requirePermanentCode(t, <-done, dnsid.VerificationCodeCheckpointStore)
	requireOrigins(t, store.MemoryTrustedC2spCheckpointStore, 1)
	origin := strings.TrimPrefix(f.prefix, "https://")
	winner := store.checkpoints[origin]
	if winner.DiscoveryScope != "testnet" || store.attempts.Load() != 2 {
		t.Fatal("race did not preserve winner")
	}
	f.lr = public
	f.issue(t, false)
	requirePermanentCode(t, read(f.registry(t, store), public), dnsid.VerificationCodeCheckpointStore)
	f.requireProfiles(t, 3)
	if !trustedCheckpointsEqual(winner, store.checkpoints[origin]) {
		t.Fatal("reopening reset scope")
	}
}
