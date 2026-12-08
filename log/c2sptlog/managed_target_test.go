package c2sptlog

import (
	"bytes"
	"context"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

type targetedRegistry struct {
	dnsid.RegistryPreparedEventClient
	target dnsid.RegistryConfig
}

func (r targetedRegistry) RegistryTarget() dnsid.RegistryConfig { return r.target }

func TestManagedRecovery_RegistryBindings(t *testing.T) {
	v1 := dnsid.RegistryConfig{RegistryURL: "https://registry.example", API: dnsid.RegistryAPIV1}
	v2 := dnsid.RegistryConfig{RegistryURL: v1.RegistryURL, API: dnsid.RegistryAPIV2}
	for _, tc := range []struct {
		name          string
		saved, client dnsid.RegistryConfig
		valid         bool
	}{
		{"legacy missing target", dnsid.RegistryConfig{}, v1, true},
		{"legacy missing API", dnsid.RegistryConfig{RegistryURL: v1.RegistryURL}, v1, true},
		{"legacy missing URL", dnsid.RegistryConfig{API: dnsid.RegistryAPIV1}, v1, true},
		{"v1", v1, v1, true},
		{"v2", v2, v2, true},
		{"legacy cannot inherit v2", dnsid.RegistryConfig{}, v2, false},
		{"missing API means v1", dnsid.RegistryConfig{RegistryURL: v2.RegistryURL}, v2, false},
		{"v2 missing URL", dnsid.RegistryConfig{API: dnsid.RegistryAPIV2}, v2, false},
		{"changed URL", dnsid.RegistryConfig{RegistryURL: "https://other.example", API: dnsid.RegistryAPIV1}, v1, false},
		{"changed API", v1, v2, false},
		{"unknown API", dnsid.RegistryConfig{RegistryURL: v1.RegistryURL, API: "v3"}, v1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("issuance", func(t *testing.T) {
				ctx := context.Background()
				client, entity, key := managedIssuanceFixture(t)
				registry := &managedIssuanceRegistry{client: client, entity: entity, operational: key.JWK(), governanceID: "example.com", state: dnsid.SubmissionStateSubmitting}
				store := &memoryManagedIssuanceStore{}
				controls := 0
				activation := ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { controls++; return nil })
				_, err := BeginManagedIssuance(ctx, ManagedIssuanceOptions{Domain: "agent.example.com", GovernanceID: "example.com", Client: client, EntityPublicKey: entity.JWK(), KeyProvider: key, RegistryClient: registry, OperationID: "issuance", IdempotencyKey: "issuance", Store: store, ActivationControl: activation})
				if err != nil {
					t.Fatal(err)
				}
				store.state.RegistryTarget = tc.saved
				if tc.saved.API == dnsid.RegistryAPIV2 {
					store.state.IdempotencyKey = ""
				}
				before := cloneManagedIssuance(store.state)
				writes, calls := len(store.persisted), controls
				result, err := ResumeManagedIssuance(ctx, ResumeManagedIssuanceOptions{Domain: before.Domain, Client: client, EntityPublicKey: entity.JWK(), KeyProvider: key, RegistryClient: targetedRegistry{registry, tc.client}, Store: store, ActivationControl: activation})
				if (err == nil) != tc.valid {
					t.Fatalf("valid=%v result=%+v err=%v", tc.valid, result, err)
				}
				if registry.prepareCalls != 1 || !bytes.Equal(store.state.EntryBytes, before.EntryBytes) {
					t.Fatal("recovery prepared or changed bytes")
				}
				if tc.valid {
					if result.RegistryTarget != tc.client || result.OperationID != before.OperationID || len(registry.submissions) != 2 || !bytes.Equal(registry.submissions[0], registry.submissions[1]) || registry.idempotencyKeys[1] != before.IdempotencyKey {
						t.Fatalf("recovery lost bindings: %+v", result)
					}
				} else if len(registry.submissions) != 1 || len(store.persisted) != writes || controls != calls || store.state.RegistryTarget != tc.saved {
					t.Fatal("target mismatch changed state or called dependencies")
				}
			})
			t.Run("rotation", func(t *testing.T) {
				ctx := context.Background()
				client, key, publication := managedRotationFixture(t)
				registry := &managedRotationRegistry{client: client, state: dnsid.SubmissionStateSubmitting}
				writes, controls := 0, 0
				store := ManagedKeyRotationStoreFunc(func(context.Context, *ManagedKeyRotationState) error { writes++; return nil })
				signing := ApplicationSigningControllerFunc(func(context.Context, bool) error { controls++; return nil })
				rotation, err := RotateManagedOperationalKey(ctx, ManagedKeyRotationOptions{Domain: "agent.example.com", Client: client, KeyProvider: key, RegistryClient: registry, OperationID: "rotation", IdempotencyKey: "rotation", Store: store, ApplicationSigning: signing, Publication: publication})
				if err != nil {
					t.Fatal(err)
				}
				rotation.RegistryTarget = tc.saved
				if tc.saved.API == dnsid.RegistryAPIV2 {
					rotation.IdempotencyKey = ""
				}
				before := cloneManagedRotation(rotation)
				oldWrites, oldControls := writes, controls
				result, err := ResumeManagedOperationalKeyRotation(ctx, ResumeManagedKeyRotationOptions{Client: client, Rotation: rotation, KeyProvider: key, RegistryClient: targetedRegistry{registry, tc.client}, Store: store, ApplicationSigning: signing, Publication: publication})
				if (err == nil) != tc.valid {
					t.Fatalf("valid=%v result=%+v err=%v", tc.valid, result, err)
				}
				active, _ := key.JWK().KeyID()
				if active != before.PreviousKid || registry.prepareCalls != 1 || !bytes.Equal(rotation.EntryBytes, before.EntryBytes) || key.JWK(before.NewKid) == nil {
					t.Fatal("recovery changed keys, prepared, or changed bytes")
				}
				if tc.valid {
					if result.RegistryTarget != tc.client || result.OperationID != before.OperationID || len(registry.submissions) != 2 || !bytes.Equal(registry.submissions[0], registry.submissions[1]) || registry.idempotencyKeys[1] != before.IdempotencyKey {
						t.Fatalf("recovery lost bindings: %+v", result)
					}
				} else if len(registry.submissions) != 1 || writes != oldWrites || controls != oldControls {
					t.Fatal("target mismatch changed state or called dependencies")
				}
			})
		})
	}
}
