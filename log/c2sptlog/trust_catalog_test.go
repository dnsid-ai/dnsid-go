package c2sptlog

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	formatlog "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

func testTrustProfile(t *testing.T, scope, prefix string) TrustProfile {
	t.Helper()
	ref, err := ParseReference(Method + ":" + scope + ":" + prefix + "#test")
	if err != nil {
		t.Fatal(err)
	}
	origin, err := ref.Origin()
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := standardResourceFixture(t, nil, origin)
	return TrustProfile{Version: 1, Scope: scope, LogPrefix: prefix, PolicyDocument: string(policy), BundleVerifierKeys: []string{}}
}

func TestTrustCatalog_ExactSelectionAndIndependentPolicies(t *testing.T) {
	profiles := []TrustProfile{
		testTrustProfile(t, "public", "https://first.example/log"),
		testTrustProfile(t, "public", "https://second.example/log"),
	}
	// A policy can name several logs, but its bound origin must select the key.
	profiles[0].PolicyDocument = strings.Split(profiles[1].PolicyDocument, "\n")[0] + "\n" + profiles[0].PolicyDocument
	registry, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{TrustProfiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	first := verificationClient(t, registry, Method+":public:https://first.example/log#one")
	second := verificationClient(t, registry, Method+":public:https://second.example/log#two")
	if first.policy.LogVerifier.Name() != "first.example/log" || second.policy.LogVerifier.Name() != "second.example/log" || first.checkpointStore != second.checkpointStore {
		t.Fatal("catalog mixed policies or checkpoint stores")
	}
	if first.source.(*ScanSource).fetcher != second.source.(*ScanSource).fetcher {
		t.Fatal("catalog did not share its fetcher")
	}
	profiles[0].PolicyDocument = "changed after construction"
	for _, lr := range []string{
		Method + ":public:https://unknown.example/log#one",
		Method + ":testnet:https://first.example/log#one",
		Method + ":public:https://first.example.evil/log#one",
		Method + ":public:https://first.example/log-extra#one",
		Method + ":public:https://first.example/log/#one",
	} {
		reader, err := registry.NewReader(lr)
		if err == nil {
			_, err = reader.RebuildHistory(context.Background(), "agent.example")
		}
		if err == nil {
			t.Fatalf("accepted unknown selector %q", lr)
		}
	}
}

func TestTrustCatalog_RejectsOtherLogSignatureWithoutFallback(t *testing.T) {
	f := newDiscoveryFixture(t, false)
	other := testTrustProfile(t, "public", "https://other.example/log")
	secret, key, err := note.GenerateKey(rand.Reader, "other.example/log")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(secret)
	if err != nil {
		t.Fatal(err)
	}
	other.PolicyDocument = "log " + key + "\n" + strings.SplitN(other.PolicyDocument, "\n", 2)[1]
	first := f.profile
	first.PolicyDocument = "log " + key + "\n" + strings.Replace(first.PolicyDocument, "\n", " https://never-fetch.example/\n", 1)
	store := NewMemoryTrustedC2spCheckpointStore()
	registry, err := NewDnsidManagedVerificationRegistry(t.Context(), DnsidManagedVerificationConfig{
		Transport: f.transport, AdditionalProfiles: []TrustProfile{first, other}, TrustedCheckpointStore: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := verificationClient(t, registry, f.lr)
	// Keep the valid witness cosignature and replace only the log signature.
	const path = "/log/checkpoint"
	original := f.resources[path]
	n, err := note.Open(original, note.VerifierList(reader.policy.LogVerifier))
	if err != nil {
		t.Fatal(err)
	}
	n.Sigs = nil
	f.resources[path], err = note.Sign(n, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = reader.RebuildHistory(t.Context(), discoveryDomain)
	requirePermanentCode(t, err, dnsid.VerificationCodeInvalidEvidence)
	requireOrigins(t, store, 0)
	if profiles, all := f.requestCount(); profiles != 0 || all != 1 {
		t.Fatal("unexpected discovery or fallback")
	}
	f.mu.Lock()
	f.resources[path] = original
	f.mu.Unlock()
	if _, err := reader.RebuildHistory(t.Context(), discoveryDomain); err != nil {
		t.Fatal(err)
	}
	f.requireProfiles(t, 0)
}

func TestTrustCatalog_RejectsAmbiguousOrInvalidProfiles(t *testing.T) {
	first := testTrustProfile(t, "public", "https://first.example/log")
	publicNone := first
	publicNone.PolicyDocument = strings.Split(first.PolicyDocument, "witness")[0] + "quorum none\n"
	collision := first
	collision.Scope, collision.LogPrefix = "testnet", "http://first.example/log"
	for name, profiles := range map[string][]TrustProfile{
		"empty": {}, "duplicate": {first, first}, "origin collision": {first, collision},
		"invalid": {{Version: 2}}, "public none": {publicNone},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{TrustProfiles: profiles})
			var argumentErr *dnsid.ArgumentError
			if !errors.As(err, &argumentErr) {
				t.Fatalf("error = %v, want ArgumentError", err)
			}
		})
	}
	if _, err := NewVerificationRegistry(context.Background(), VerificationRegistryConfig{TrustProfiles: []TrustProfile{first}, RequireStreamBundle: true}); err == nil {
		t.Fatal("required bundles accepted a profile without bundle keys")
	}
}

func TestManagedTrustCatalog_AdditionalProfilesCannotReplaceManagedTrust(t *testing.T) {
	additional := testTrustProfile(t, "public", "https://other.example/log")
	registry, err := NewDnsidManagedVerificationRegistry(context.Background(), DnsidManagedVerificationConfig{AdditionalProfiles: []TrustProfile{additional}})
	if err != nil {
		t.Fatal(err)
	}
	managed := verificationClient(t, registry, Method+":public:https://log.dnsid.ai#one")
	caller := verificationClient(t, registry, Method+":public:https://other.example/log#two")
	if managed.policy.LogVerifier.Name() != "log.dnsid.ai" || caller.policy.LogVerifier.Name() != "other.example/log" || caller.policy.MaxCheckpointAge != managedVerificationFreshness || caller.checkpointStore != managed.checkpointStore {
		t.Fatal("additional profile changed managed trust or defaults")
	}
	for _, profile := range []TrustProfile{
		testTrustProfile(t, "public", "https://log.dnsid.ai"),
		testTrustProfile(t, "testnet", "http://log.dnsid.ai"),
	} {
		_, err := NewDnsidManagedVerificationRegistry(context.Background(), DnsidManagedVerificationConfig{AdditionalProfiles: []TrustProfile{profile}})
		var argumentErr *dnsid.ArgumentError
		if !errors.As(err, &argumentErr) {
			t.Fatalf("managed collision = %v, want ArgumentError", err)
		}
	}
}

func oversizedPolicy(base, kind string) string {
	var b strings.Builder
	b.WriteString(strings.Split(base, "quorum")[0])
	switch kind {
	case "directives":
		for i := range maxPolicyDirectives {
			fmt.Fprintf(&b, "group g%d any primary\n", i)
		}
	case "references":
		b.WriteString("group g any primary\n")
		for i := range maxPolicyGroupReferences / 2 {
			fmt.Fprintf(&b, "group g%d any primary g\n", i)
		}
	case "depth":
		name := "primary"
		for i := 0; i <= maxPolicyGroupDepth; i++ {
			fmt.Fprintf(&b, "group g%d any %s\n", i, name)
			name = fmt.Sprintf("g%d", i)
		}
	case "expansion":
		b.WriteString("group g0 any primary\n")
		for i := 1; i <= 15; i++ {
			fmt.Fprintf(&b, "group a%d any g%d\ngroup g%d all a%d g%d\n", i, i-1, i, i, i-1)
		}
	}
	return b.String() + "quorum primary\n"
}

func TestTrustCatalog_PolicyWorkLimits(t *testing.T) {
	base := testTrustProfile(t, "public", "https://first.example/log")
	for _, kind := range []string{"directives", "references", "depth", "expansion"} {
		profile := base
		profile.PolicyDocument = oversizedPolicy(base.PolicyDocument, kind)
		_, err := NewVerificationRegistry(t.Context(), VerificationRegistryConfig{TrustProfiles: []TrustProfile{profile}})
		var arg *dnsid.ArgumentError
		if !errors.As(err, &arg) || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

func TestPolicy_RequiresOriginLogAndCosignatureWitnessKeys(t *testing.T) {
	firstSecret, firstKey, err := note.GenerateKey(rand.Reader, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	secondSecret, secondKey, err := note.GenerateKey(rand.Reader, "second.example")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParsePolicy([]byte(fmt.Sprintf("log %s https://never-fetch.example\nlog %s\nquorum none\n", firstKey, secondKey)))
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := ParseReference(Method + ":testnet:https://first.example#one")
	checkpoint := formatlog.Checkpoint{Origin: "first.example", Size: 0, Hash: merkleRoot(nil)}
	for _, secret := range []string{firstSecret, secondSecret} {
		signer, err := note.NewSigner(secret)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := note.Sign(&note.Note{Text: string(checkpoint.Marshal())}, signer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = policy.VerifyCheckpoint(ref, raw)
		if (err == nil) != (secret == firstSecret) {
			t.Fatalf("checkpoint signature from %s: %v", signer.Name(), err)
		}
	}
	for _, document := range []string{
		"quorum none\n",
		fmt.Sprintf("log %s\nwitness wrong %s\nquorum wrong\n", firstKey, secondKey),
	} {
		if _, err := ParsePolicy([]byte(document)); err == nil {
			t.Fatal("accepted an invalid policy")
		}
	}
	public := TrustProfile{Version: 1, Scope: "public", LogPrefix: "https://first.example", PolicyDocument: fmt.Sprintf("log %s\nquorum none\n", firstKey)}
	if _, err := public.validate(); err == nil {
		t.Fatal("accepted public quorum none")
	}
	public.Scope = "testnet"
	if _, err := public.validate(); err != nil {
		t.Fatalf("explicit testnet quorum none: %v", err)
	}
}
