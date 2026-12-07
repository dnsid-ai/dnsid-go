//go:build legacy

package interop_test

import (
	"context"
	"net/http"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func resumeRotation(ctx context.Context, _ *c2sptlog.Client, opts c2sptlog.ResumeManagedKeyRotationOptions) (*c2sptlog.ManagedKeyRotationState, error) {
	return c2sptlog.ResumeManagedOperationalKeyRotation(ctx, opts)
}

const legacy = true

func selections() []string { return []string{"default"} }
func newAPI(t *testing.T, client *http.Client, _ string) *dnsid.HTTPRegistryClient {
	t.Helper()
	api, err := dnsid.NewRegistryClientWithOptions(registryURL, dnsid.WithRegistryHTTPClient(client), dnsid.WithAuthToken("local-test"))
	must(t, err)
	return api
}
