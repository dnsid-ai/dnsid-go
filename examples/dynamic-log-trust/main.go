package main

import (
	"context"
	"fmt"
	"os"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func main() {
	if len(os.Args) != 3 {
		panic("usage: dynamic-log-trust <domain> <accepted-governance-id>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	registry, err := c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
		// Explicitly delegate log, witness, and bundle roots to the HTTPS log
		// selected by the authenticated record. This does not approve its entity.
		Discovery:         true,
		CheckpointMaxAge:  10 * time.Minute,
		MaxBundleLifetime: 10 * time.Minute,
		// Supply TrustedCheckpointStore for rollback protection across restarts.
		// Do not share that store with pinned or managed trust for these origins.
	})
	if err != nil {
		panic(err)
	}
	verifier, err := dnsid.NewIdentityManager(dnsid.Config{
		Verification: dnsid.VerificationConfig{
			TrustedEntities: []dnsid.TrustedEntity{{GovernanceID: os.Args[2]}},
		},
	}, nil, dnsid.WithLogRegistry(registry))
	if err != nil {
		panic(err)
	}
	verified, err := verifier.VerifyDomain(ctx, os.Args[1])
	if err != nil {
		panic(err)
	}
	fmt.Println(verified.Domain(), verified.Status().State)
}
