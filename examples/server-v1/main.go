package main

import (
	"context"
	"fmt"
	"os"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/examples/internal/registrydemo"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	opts := registrydemo.ParseFlags("http://127.0.0.1:7755", "example.dev.dnsid.test")
	client, err := dnsid.NewRegistryClientWithOptions(opts.RegistryURL,
		dnsid.WithRegistryAPI(dnsid.RegistryAPIV1), // Also the SDK default.
		dnsid.WithAuthToken(os.Getenv("DNSID_API_KEY")),
	)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return registrydemo.Run(ctx, client, opts)
}
