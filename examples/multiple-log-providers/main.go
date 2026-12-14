package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func main() {
	if len(os.Args) < 4 {
		panic("usage: multiple-log-providers <profile-a.json> <profile-b.json> <domain> [domain...]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	settings := config.Loaded{}
	for _, path := range os.Args[1:3] {
		data, err := os.ReadFile(path) // #nosec G703 -- The operator selects these local trust files.
		if err != nil {
			panic(err)
		}
		profile, err := c2sptlog.ParseTrustProfile(data)
		if err != nil {
			panic(err)
		}
		settings.LogTrust.Profiles = append(settings.LogTrust.Profiles, profile)
	}
	verifier, err := config.Construct(ctx, settings, config.Dependencies{})
	if err != nil {
		panic(err)
	}
	for _, domain := range os.Args[3:] {
		verified, err := verifier.VerifyDomain(ctx, domain)
		if err != nil {
			panic(err)
		}
		fmt.Println(verified.Domain(), verified.Status().State)
	}
}
