package config

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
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
		"false discovery":          {"discovery": false},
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
