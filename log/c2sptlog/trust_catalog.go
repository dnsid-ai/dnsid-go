package c2sptlog

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type trustSelector struct {
	scope     string
	logPrefix string
}

func selectorFor(ref Reference) trustSelector {
	return trustSelector{scope: ref.Scope, logPrefix: ref.LogPrefix}
}

func newProfileCatalog(ctx context.Context, config VerificationRegistryConfig, maximum int64) (*dnsidlog.LogRegistry, error) {
	registry := dnsidlog.NewLogRegistry()
	config.migrationVerifier = migrationVerifierForRegistry(registry)
	registries := make(map[trustSelector]*dnsidlog.LogRegistry, len(config.TrustProfiles))
	origins := make(map[string]bool, len(config.TrustProfiles))
	for _, profile := range config.TrustProfiles {
		entry, err := profileVerificationConfig(config, profile)
		if err != nil {
			return nil, dnsid.NewArgumentError("dnsid: invalid c2sp-tlog trust profile", err)
		}
		ref, err := ParseReference(Method + ":" + profile.Scope + ":" + profile.LogPrefix + "#catalog")
		if err != nil {
			return nil, err
		}
		origin, err := ref.Origin()
		if err != nil {
			return nil, err
		}
		selector := selectorFor(ref)
		if registries[selector] != nil || origins[origin] {
			return nil, dnsid.NewArgumentError("dnsid: duplicate c2sp-tlog trust selector or checkpoint origin", nil)
		}
		registry, err := newPolicyVerificationRegistry(ctx, entry, maximum, withTrustProfile(profile.Scope, profile.LogPrefix))
		if err != nil {
			return nil, dnsid.NewArgumentError("dnsid: invalid c2sp-tlog trust profile", err)
		}
		registries[selector] = registry
		origins[origin] = true
	}
	if err := registry.Register(Method, func(lr string) dnsidlog.LogReader {
		ref, err := ParseReference(lr)
		if err != nil {
			return errorReader{err: err}
		}
		selected := registries[selectorFor(ref)]
		if selected == nil {
			return errorReader{err: fmt.Errorf("dnsid: unknown c2sp-tlog trust selector")}
		}
		reader, err := selected.NewReader(lr)
		if err != nil {
			return errorReader{err: err}
		}
		return reader
	}); err != nil {
		return nil, err
	}
	return registry, nil
}

func profileVerificationConfig(config VerificationRegistryConfig, profile TrustProfile) (VerificationRegistryConfig, error) {
	verifiers, err := profile.validate()
	if err != nil {
		return config, err
	}
	if config.RequireStreamBundle && len(verifiers) == 0 {
		return config, fmt.Errorf("dnsid: required c2sp stream bundles need an accepted verifier in every profile")
	}
	if len(verifiers) > 0 && config.MaxBundleLifetime <= 0 {
		return config, fmt.Errorf("dnsid: c2sp stream bundle maximum lifetime must be positive")
	}
	ref := Reference{Scope: profile.Scope, LogPrefix: profile.LogPrefix}
	origin, err := ref.Origin()
	if err != nil {
		return config, err
	}
	if config.ExpectedOrigin != "" && config.ExpectedOrigin != origin {
		return config, fmt.Errorf("dnsid: c2sp-tlog profile does not match expected origin")
	}
	config.ExpectedOrigin = origin
	config.Discovery = false
	config.TrustProfiles = nil
	config.PolicyDocument = []byte(profile.PolicyDocument)
	config.BundleVerifiers = verifiers
	return config, nil
}
