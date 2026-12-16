// Package identity loads the CLI identity and verification settings for the examples.
package identity

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
)

func Load() (config.Loaded, error) {
	env, err := config.LoadEnvironment(nil)
	if err != nil {
		return config.Loaded{}, fmt.Errorf("reading DNSID_* environment: %w", err)
	}
	cli, err := config.LoadCliDirectory(env.KeySource.CliDirectory)
	if err != nil {
		return config.Loaded{}, fmt.Errorf("reading DNSid identity directory: %w", err)
	}
	// An explicit policy (including DNSid Local's) replaces the managed catalog.
	cli.LogTrust = config.LogTrust{Managed: true}
	loaded := config.Merge(cli, env)
	if loaded.Dnsid.Identity == nil {
		return config.Loaded{}, fmt.Errorf("a local identity is required")
	}
	return loaded, nil
}

func SigningManager(ctx context.Context) (*dnsid.IdentityManager, error) {
	loaded, err := Load()
	if err != nil {
		return nil, err
	}
	return config.Construct(ctx, loaded, config.Dependencies{})
}
