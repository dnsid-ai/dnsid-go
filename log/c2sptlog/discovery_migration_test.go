package c2sptlog

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

func TestDiscovery_CumulativeMigrationResponseBytes(t *testing.T) {
	prev, dest := migrationFixtures(t, false)
	store := NewMemoryTrustedC2spCheckpointStore()
	cfg := dest.discoveryConfig()
	cfg.MaxPolicyBytes = defaultMaxMigrationResponseBytes / 2
	cfg.TrustedCheckpointStore = store
	registry, err := NewVerificationRegistry(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := registry.NewReader(dest.lr)
	if err != nil {
		t.Fatal(err)
	}
	// Each profile fits. Together with the two complete scans, the last
	// 32-byte hash tile exceeds the remaining budget by exactly one byte.
	remaining := defaultMaxMigrationResponseBytes + 1
	for _, f := range []*discoveryFixture{dest, prev} {
		for _, data := range f.resources {
			remaining -= len(data)
		}
	}
	const path = "/log/dnsid-trust-profile"
	dest.resources[path] = append(dest.resources[path], bytes.Repeat([]byte(" "), remaining/2)...)
	prev.resources[path] = append(prev.resources[path], bytes.Repeat([]byte(" "), remaining-remaining/2)...)
	before, _ := prev.requestCount()
	_, err = reader.RebuildHistory(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeInvalidMigration)
	var limit *ResourceFetchError
	if !errors.As(err, &limit) || limit.Kind != ResourceFetchResponseLimit || limit.MaximumBytes != 31 || limit.URL != prev.prefix+"/tile/0/000.p/1" {
		t.Fatalf("unexpected failing request: %v", err)
	}
	requireOrigins(t, store, 0)
	dest.requireProfiles(t, 1)
	prev.requireProfiles(t, before+1)
	prev.mu.Lock()
	prev.resources[path] = prev.resources[path][:len(prev.resources[path])-1]
	prev.mu.Unlock()
	if history, err := reader.RebuildHistory(t.Context(), discoveryDomain); err != nil || len(history) != 2 {
		t.Fatalf("exact budget: %v", err)
	}
	requireOrigins(t, store, 2)
	dest.requireProfiles(t, 2)
	prev.requireProfiles(t, before+2)
}

func TestDiscovery_PredecessorFailureClassification(t *testing.T) {
	prev, dest := migrationFixtures(t, false)
	store := NewMemoryTrustedC2spCheckpointStore()
	reader, _ := dest.registry(t, store).NewReader(dest.lr)
	prev.mu.Lock()
	prev.status = 503
	prev.mu.Unlock()
	_, err := reader.RebuildHistory(t.Context(), discoveryDomain)
	checkpointCode(t, err, dnsid.VerificationCodeLogError, true)
	requireOrigins(t, store, 0)
	prev.mu.Lock()
	prev.status = 200
	prev.mu.Unlock()
	origin := strings.TrimPrefix(prev.prefix, "https://")
	unmarked := TrustedC2spCheckpoint{Origin: origin, RootHash: merkleRoot(nil), WitnessTime: time.Now()}
	if ok, err := store.CompareAndSwap(origin, nil, unmarked); err != nil || !ok {
		t.Fatal(err)
	}
	_, err = reader.RebuildHistory(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeCheckpointStore)
	if store.discoveredOrigins != 0 || len(store.checkpoints) != 1 || !trustedCheckpointsEqual(unmarked, store.checkpoints[origin]) {
		t.Fatal("adopted unmarked predecessor")
	}
}

func TestDiscovery_IgnoredMigrationCannotAdmitPredecessor(t *testing.T) {
	prev, dest := migrationFixtures(t, false)
	payload, err := payloadObjectFromEntry(dest.resources["/log/tile/entries/000.p/1"][2:])
	if err != nil {
		t.Fatal(err)
	}
	payload["sigs"].(map[string]any)["ae"].(map[string]any)["sig"] = strings.Repeat("A", 86)
	forged, err := canonicalJSON(payload)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryTrustedC2spCheckpointStore()
	reader, _ := dest.registry(t, store).NewReader(dest.lr)
	before, _ := prev.requestCount()
	dest.rekey(t, false, [][]byte{forged})
	_, err = reader.RebuildHistory(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeInvalidMigration)
	requireOrigins(t, store, 0)
	dest.rekey(t, false, [][]byte{forged, dest.entry})
	history, err := reader.RebuildHistory(t.Context(), discoveryDomain)
	if err != nil || len(history) != 1 || history[0].Type != dnsidlog.LogEventIssuance {
		t.Fatalf("valid genesis after forged migration: %v", err)
	}
	prev.requireProfiles(t, before+2)
	requireOrigins(t, store, 1)
	if store.checkpoints[strings.TrimPrefix(dest.prefix, "https://")].TreeSize != 2 {
		t.Fatal("admitted the wrong origin")
	}
}

func TestTrustCatalog_MigrationRouting(t *testing.T) {
	for _, bundles := range []bool{false, true} {
		t.Run(fmt.Sprintf("bundles=%t", bundles), func(t *testing.T) {
			prev, dest := migrationFixtures(t, bundles)
			before, _ := prev.requestCount()
			for _, known := range []bool{false, true} {
				cfg := dest.discoveryConfig()
				cfg.Discovery = false
				cfg.RequireStreamBundle = bundles
				cfg.TrustProfiles = []TrustProfile{dest.profile}
				if known {
					cfg.TrustProfiles = append(cfg.TrustProfiles, prev.profile)
				}
				registry, err := NewVerificationRegistry(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				reader, err := registry.NewReader(dest.lr)
				if err != nil {
					t.Fatal(err)
				}
				history, err := reader.RebuildHistory(t.Context(), discoveryDomain)
				if !known {
					requirePermanentCode(t, err, dnsid.VerificationCodeInvalidMigration)
				} else if err != nil || len(history) != 2 || history[1].FinalEntryRef != prev.lr+"@0" {
					t.Fatalf("catalog migration: %v", err)
				}
				dest.requireProfiles(t, 0)
				prev.requireProfiles(t, before)
			}
			store := NewMemoryTrustedC2spCheckpointStore()
			manager := dest.verifier(t, dest.registry(t, store), dest.record, false)
			if _, err := manager.VerifyDomain(t.Context(), discoveryDomain); err != nil {
				t.Fatal(err)
			}
			requireOrigins(t, store, 2)
			dest.requireProfiles(t, 1)
			prev.requireProfiles(t, before+1)
		})
	}
}
