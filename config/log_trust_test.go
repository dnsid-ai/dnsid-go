package config

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func TestLogTrust_DiscoveryAndProfileCatalogDeployment(t *testing.T) {
	profile := c2sptlog.TrustProfile{Version: 1, Scope: "testnet", LogPrefix: "https://tlog.example/log", PolicyDocument: string(policyDocument(t)), BundleVerifierKeys: []string{}}
	for name, trust := range map[string]map[string]any{
		"discovery":             {"discovery": true},
		"profiles":              {"profiles": []c2sptlog.TrustProfile{profile}},
		"managed plus profiles": {"managed": true, "profiles": []c2sptlog.TrustProfile{profile}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "deployment.json")
			writeJSON(t, path, map[string]any{"logTrust": trust})
			loaded, err := LoadDeploymentFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Construct(context.Background(), loaded, Dependencies{}); err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, trust := range map[string]map[string]any{
		"empty object":             {},
		"false discovery":          {"discovery": false},
		"false managed":            {"managed": false},
		"discovery with managed":   {"discovery": true, "managed": true},
		"discovery with profiles":  {"discovery": true, "profiles": []c2sptlog.TrustProfile{profile}},
		"discovery with URL":       {"discovery": true, "policyUrl": "https://policy.example"},
		"discovery with empty URL": {"discovery": true, "policyUrl": ""},
		"managed with blank URL":   {"managed": true, "policyUrl": " "},
		"empty profiles":           {"profiles": []c2sptlog.TrustProfile{}},
		"empty managed additions":  {"managed": true, "profiles": []c2sptlog.TrustProfile{}},
		"duplicate profiles":       {"profiles": []c2sptlog.TrustProfile{profile, profile}},
		"old profile member":       {"profile": profile},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "deployment.json")
			writeJSON(t, path, map[string]any{"logTrust": trust})
			loaded, err := LoadDeploymentFile(path)
			if err == nil {
				_, err = Construct(context.Background(), loaded, Dependencies{})
			}
			var argumentErr *dnsid.ArgumentError
			if !errors.As(err, &argumentErr) {
				t.Fatalf("error = %v, want ArgumentError", err)
			}
		})
	}
}

func TestLogTrust_EnvironmentProfileAtomicallyReplacesDiscoveryAndManagedCatalog(t *testing.T) {
	profile := c2sptlog.TrustProfile{Version: 1, Scope: "testnet", LogPrefix: "https://tlog.example/log", PolicyDocument: string(policyDocument(t)), BundleVerifierKeys: []string{}}
	path := filepath.Join(t.TempDir(), "profile.json")
	writeJSON(t, path, profile)
	env := mustLoadEnv(t, map[string]string{"DNSID_LOG_TRUST_PROFILE_FILE": path})
	for _, base := range []LogTrust{{Discovery: true}, {Managed: true, Profiles: []c2sptlog.TrustProfile{profile}}} {
		loaded := Merge(Loaded{LogTrust: base}, env)
		if loaded.LogTrust.Discovery || loaded.LogTrust.Managed || len(loaded.LogTrust.Profiles) != 1 {
			data, _ := json.Marshal(loaded.LogTrust)
			t.Fatalf("trust section was not replaced: %s", data)
		}
	}
}

func TestLogTrust_RejectsEmptyExplicitPolicyDocumentAndProfiles(t *testing.T) {
	for name, trust := range map[string]LogTrust{
		"empty policyDocument":     {PolicyDocument: []byte{}},
		"blank policyDocument":     {PolicyDocument: []byte("  \t\n")},
		"empty profiles":           {Profiles: []c2sptlog.TrustProfile{}},
		"managed empty profiles":   {Managed: true, Profiles: []c2sptlog.TrustProfile{}},
		"discovery with managed":   {Discovery: true, Managed: true},
		"managed with blank url":   {Managed: true, PolicyURL: "   "},
		"blank policyUrl":          {PolicyURL: "   "},
		"non-https policyUrl":      {PolicyURL: "http://policy.example"},
		"discovery with policyUrl": {Discovery: true, PolicyURL: "https://policy.example"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Construct(context.Background(), Loaded{LogTrust: trust}, Dependencies{})
			wantArgumentError(t, err)
		})
	}
}

func TestLogTrust_LoaderAndConstructDoNotDefaultToManaged(t *testing.T) {
	loaded := mustLoadEnv(t, map[string]string{})
	if !loaded.LogTrust.isZero() {
		t.Fatalf("LoadEnvironment with omitted log trust = %+v, want zero", loaded.LogTrust)
	}
	pubCfg := dnsid.Config{
		Identity: &dnsid.IdentityConfig{
			Domain:       "agent.example.com",
			GovernanceID: "example.com",
			StatusURL:    "https://agent.example.com/status",
			KeyURL:       "https://agent.example.com/ku",
			EntityKeyURL: "https://example.com/ek",
			LogRef:       "c2sp-tlog:public:https://log.dnsid.ai#issuance_AAAAAAAAAAAAAAAAAAAAAA",
		},
	}
	author, err := dnsid.NewIdentityManager(pubCfg, dnsid.GenerateEd25519KeyProvider(), dnsid.WithEntityKeyProvider(dnsid.GenerateES256KeyProvider()), dnsid.WithMasterKeyProvider(dnsid.GenerateES256KeyProvider()))
	if err != nil {
		t.Fatal(err)
	}
	deps, _ := configPublication(t, author)
	deps.LogRegistry = nil

	verifier, err := Construct(context.Background(), loaded, deps)
	if err != nil {
		t.Fatalf("Construct with omitted LogTrust failed: %v", err)
	}
	_, err = verifier.VerifyDomain(context.Background(), "agent.example.com")
	var verErr *dnsid.VerificationError
	if !errors.As(err, &verErr) || verErr.Code() != dnsid.VerificationCodeLogError || !strings.Contains(err.Error(), `no LogReader registered for method "c2sp-tlog"`) {
		t.Fatalf("VerifyDomain error = %T %[1]v, want unregistered c2sp-tlog VerificationError", err)
	}
}
