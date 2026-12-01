package c2sptlog

import (
	"context"
	"errors"
	"net/http"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

type confirmationStatusFunc func(context.Context, string) (*dnsid.AgentDetail, error)

func (f confirmationStatusFunc) GetAgentStatus(ctx context.Context, domain string) (*dnsid.AgentDetail, error) {
	return f(ctx, domain)
}

type confirmationHistoryCounter struct {
	Source
	rebuilds int
}

func (s *confirmationHistoryCounter) RebuildHistory(ctx context.Context, ref Reference, domain string) ([]ProvenEntry, error) {
	s.rebuilds++
	return s.Source.RebuildHistory(ctx, ref, domain)
}

func TestManagedSubmissionConfirmation_ManagementHintsAreOptional(t *testing.T) {
	for _, scenario := range []string{"absent", "nil detail", "other domain", "401", "503", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			confirmation, entry, _ := confirmationFixture(t)
			confirmation.Registry = confirmationStatusFunc(func(ctx context.Context, _ string) (*dnsid.AgentDetail, error) {
				switch scenario {
				case "other domain":
					return &dnsid.AgentDetail{Domain: "replacement.example"}, nil
				case "401":
					return nil, &dnsid.RegistryAPIError{StatusCode: http.StatusUnauthorized}
				case "503":
					return nil, &dnsid.RegistryAPIError{StatusCode: http.StatusServiceUnavailable}
				case "timeout":
					<-ctx.Done()
					return nil, ctx.Err()
				default:
					return nil, nil
				}
			})
			if scenario == "absent" {
				confirmation.Registry = nil
			}
			result, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry)
			if err != nil || result == nil || result.State != dnsid.SubmissionStateAccepted {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestManagedSubmissionConfirmation_HeadLocatorAvoidsHistoryDiscovery(t *testing.T) {
	for _, wrongIndex := range []bool{false, true} {
		confirmation, entry, _ := confirmationFixture(t)
		source := &confirmationHistoryCounter{Source: confirmation.Client.source}
		confirmation.Client.source = source
		index := uint64(0)
		if wrongIndex {
			index = 100
		}
		confirmation.Registry = confirmationStatus{&dnsid.AgentDetail{Domain: "agent.example.com", PublicationConfig: dnsid.PublicationConfig{LogRef: confirmation.Client.ref.String()}, ChainHead: &dnsid.RegistryChainHead{Type: "ISSUANCE", Index: index, LogRef: string(confirmation.Client.ref.FinalEventRef(index))}}}
		result, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry)
		if err != nil || result == nil || *result.Index != 0 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		if !wrongIndex && source.rebuilds != 1 {
			t.Fatalf("head lookup fetched history %d times", source.rebuilds)
		}
	}
}

func TestManagedIssuance_CrashRecovery(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown attempt", true: "acknowledged"}[acknowledged], func(t *testing.T) {
			ctx := context.Background()
			client, entity, provider := managedIssuanceFixture(t)
			base := &managedIssuanceRegistry{client: client, entity: entity, operational: provider.JWK(), governanceID: "example.com"}
			registry := &coordinatorRegistry{RegistryPreparedEventClient: base, api: dnsid.RegistryAPIV2, outcome: "submitting"}
			confirmation := coordinatorConfirmation(t, client)
			store := &memoryManagedIssuanceStore{}
			activation := ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil })
			crash := errors.New("process stopped before polling")
			if !acknowledged {
				registry.afterSubmit = func() {
					if store.state.Submission == nil || store.state.Submission.State != dnsid.SubmissionStateIndeterminate {
						t.Fatal("attempt was not durable before POST")
					}
					panic(crash)
				}
			}
			confirmation.Registry = confirmationStatusFunc(func(context.Context, string) (*dnsid.AgentDetail, error) {
				if store.state.Submission == nil || store.state.Submission.State != dnsid.SubmissionStateSubmitting || store.state.Submission.EntryHash != store.state.EntryHash {
					t.Fatal("journal acknowledgment was not durable before polling")
				}
				panic(crash)
			})
			func() {
				defer func() {
					got := recover()
					if err, ok := got.(error); !ok || !errors.Is(err, crash) {
						t.Fatalf("expected simulated crash, got %v", got)
					}
				}()
				_, _ = BeginManagedIssuance(ctx, ManagedIssuanceOptions{Domain: "agent.example.com", GovernanceID: "example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: provider, RegistryClient: registry, IdempotencyKey: "crash", Store: store, ActivationControl: activation, Confirmation: confirmation})
			}()
			if registry.posts != 1 || !store.state.ConfirmByPolling {
				t.Fatal("missing acknowledged operation")
			}
			registry.afterSubmit = nil
			publishCoordinatorEntries(t, confirmation, registry.entry)
			confirmation.Registry = nil
			state, err := ResumeManagedIssuance(ctx, ResumeManagedIssuanceOptions{Domain: "agent.example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: provider, RegistryClient: registry, Store: store, ActivationControl: activation, Confirmation: confirmation})
			if err != nil || state.Submission.State != dnsid.SubmissionStateAccepted || registry.posts != 1 {
				t.Fatalf("posts=%d state=%+v err=%v", registry.posts, state, err)
			}
		})
	}
}

func TestManagedSubmissionConfirmation_RejectsMissingCheckpointStore(t *testing.T) {
	confirmation, entry, _ := confirmationFixture(t)
	confirmation.Client.checkpointStore = nil
	if _, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry); err == nil {
		t.Fatal("accepted confirmation without rollback protection")
	}
}

func TestManagedSubmissionConfirmation_PersistenceFailureStopsProgress(t *testing.T) {
	for _, phase := range []dnsid.SubmissionState{dnsid.SubmissionStateIndeterminate, dnsid.SubmissionStateSubmitting} {
		confirmation, entry, _ := confirmationFixture(t)
		confirmation.Registry = confirmationStatusFunc(func(context.Context, string) (*dnsid.AgentDetail, error) {
			t.Fatal("polled after failed acknowledgment persistence")
			return nil, nil
		})
		registry := &coordinatorRegistry{api: dnsid.RegistryAPIV2}
		failure := errors.New("storage unavailable")
		_, err := submitOrConfirmManagedEvent(context.Background(), registry, confirmation, "agent.example.com", entry, "key", nil, func(result *dnsid.SubmissionResult) error {
			if result.State == phase {
				return failure
			}
			return nil
		})
		wantPosts := 0
		if phase == dnsid.SubmissionStateSubmitting {
			wantPosts = 1
		}
		if !errors.Is(err, failure) || registry.posts != wantPosts {
			t.Fatalf("phase=%s posts=%d err=%v", phase, registry.posts, err)
		}
	}
}

func TestManagedSubmissionConfirmation_AggregateScanBudget(t *testing.T) {
	confirmation, _, resources := confirmationFixture(t)
	source := confirmation.Client.source.(*ScanSource)
	source.maxTotalEntryBytes = int64(len(resources["/log/tile/entries/000.p/2"]))
	ctx := withConfirmationEvidence(context.Background())
	if _, err := source.RebuildHistory(ctx, confirmation.Client.ref, "agent.example.com"); err != nil {
		t.Fatal(err)
	}
	// A changed checkpoint invalidates the cached scan, not its consumed budget.
	ctx.Value(scanEvidenceKey{}).(*scanEvidence).scan = nil
	if _, err := source.RebuildHistory(ctx, confirmation.Client.ref, "agent.example.com"); err == nil {
		t.Fatal("resetting the scan reset its aggregate byte budget")
	}
}

func TestManagedTarget_RejectsChangedOrMissingBindings(t *testing.T) {
	client := &coordinatorRegistry{api: dnsid.RegistryAPIV2}
	for _, saved := range []dnsid.RegistryConfig{{}, {RegistryURL: "https://other.example", API: dnsid.RegistryAPIV2}, {RegistryURL: "https://registry.example", API: dnsid.RegistryAPIV1}} {
		if validateManagedTarget(client, saved) == nil {
			t.Fatalf("accepted saved target %+v", saved)
		}
	}
}
