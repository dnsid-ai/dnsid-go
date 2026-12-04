package interop_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func TestServerProcessSDKLifecycle(t *testing.T) {
	binary := os.Getenv("DNSID_SERVER_BINARY")
	if binary == "" {
		t.Fatal("run scripts/test-server.sh to build the server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	address := listener.Addr().String()
	must(t, listener.Close())
	upstream, err := url.Parse("http://" + address)
	must(t, err)
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(upstream))
	defer proxy.Close()
	dir := t.TempDir()
	configuration := fmt.Sprintf("listen: %q\ndata: %q\nzone: agents.example.test\nentity: example.test\nexternal_url: %q\nresume_interval: 10ms\nauth:\n  name: anonymous\ntlog:\n  name: tessera\n  config:\n    scope: testnet\n", address, dir, proxy.URL)
	path := filepath.Join(dir, "server.yaml")
	must(t, os.WriteFile(path, []byte(configuration), 0600))
	output, err := os.Create(filepath.Join(dir, "server.log"))
	must(t, err)
	defer output.Close()
	command := exec.CommandContext(ctx, binary, "serve", "--config", path)
	command.Stdout, command.Stderr = output, output
	must(t, command.Start())
	t.Cleanup(func() {
		_ = command.Process.Signal(syscall.SIGTERM)
		_ = command.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(output.Name())
			t.Log(string(data))
		}
	})
	httpClient := proxy.Client()
	for {
		response, err := httpClient.Get(proxy.URL + "/health")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	response, err := httpClient.Get(proxy.URL + "/openapi.json")
	must(t, err)
	var contract struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	must(t, json.NewDecoder(response.Body).Decode(&contract))
	response.Body.Close()
	if contract.Info.Version != "0.3.0" {
		t.Fatalf("contract=%s", contract.Info.Version)
	}
	api, err := dnsid.NewRegistryClientWithOptions(proxy.URL, dnsid.WithRegistryAPI(dnsid.RegistryAPIV2), dnsid.WithRegistryHTTPClient(httpClient))
	must(t, err)
	response, err = httpClient.Get(proxy.URL + "/tlog/dnsid-policy")
	must(t, err)
	policyBytes, err := io.ReadAll(response.Body)
	response.Body.Close()
	must(t, err)
	// This local fixture explicitly trusts the log started by this test.
	policy, err := c2sptlog.ParsePolicy(policyBytes)
	must(t, err)
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: httpClient.Transport})
	must(t, err)
	issue := func(name string) (*dnsid.AgentRegistration, *c2sptlog.Client, dnsid.KeyProvider) {
		key := dnsid.GenerateEd25519KeyProvider()
		registration, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: name + ".agents.example.test", PublicKeyJWK: key.JWK()}, "")
		must(t, err)
		binding, err := c2sptlog.New(registration.PublicationConfig.LogRef, c2sptlog.WithPolicy(policy), c2sptlog.WithSource(source), c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
		must(t, err)
		raw, err := api.PrepareIssuance(ctx, registration.Domain, "")
		must(t, err)
		prepared, err := binding.ParsePreparedEvent(raw.EntryBytes)
		must(t, err)
		prepared, err = binding.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, key)
		must(t, err)
		entry, err := binding.PreparedEntryBytes(ctx, prepared)
		must(t, err)
		_, err = api.SubmitPreparedEvent(ctx, registration.Domain, entry, "", nil)
		must(t, err)
		_, err = api.WaitForStatus(ctx, registration.Domain, []string{"ACTIVE"}, &dnsid.WaitForStatusOptions{PollInterval: 10 * time.Millisecond, Timeout: 10 * time.Second})
		must(t, err)
		return registration, binding, key
	}
	registration, binding, key := issue("rotate")
	previous, _ := key.JWK().KeyID()
	next, err := key.GenerateKey(dnsid.JoseAlgEdDSA)
	must(t, err)
	raw, err := api.PrepareKeyRotation(ctx, registration.Domain, &dnsid.KeyRotationPreparationRequest{PreviousKeyID: previous, PublicKey: key.JWK(next)}, "")
	must(t, err)
	prepared, err := binding.ParsePreparedEvent(raw.EntryBytes)
	must(t, err)
	prepared, err = binding.SignPreparedEvent(ctx, prepared, c2sptlog.SignerPreviousOperational, key)
	must(t, err)
	prepared, err = binding.SignPreparedEventWithKey(ctx, prepared, c2sptlog.SignerNewOperational, key, next)
	must(t, err)
	entry, err := binding.PreparedEntryBytes(ctx, prepared)
	must(t, err)
	result, err := api.SubmitPreparedEvent(ctx, registration.Domain, entry, "", nil)
	must(t, err)
	for result.State != dnsid.SubmissionStateAccepted {
		// Each call reads the registration first and never sends taken bytes again.
		result, err = api.SubmitPreparedEvent(ctx, registration.Domain, entry, "", nil)
		must(t, err)
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Verify the exact rotation in the process's log, not just its management answer.
	_, err = binding.ReadEvent(ctx, dnsidlog.LogRef(result.LogRef))
	must(t, err)
	_, err = api.RevokeAgent(ctx, registration.Domain, &dnsid.RevokeAgentRequest{AgentID: registration.ID, Reason: dnsid.RegistryRevocationReasonSuperseded})
	must(t, err)
	retiring, _, _ := issue("retire")
	_, err = api.RetireAgent(ctx, retiring.Domain, &dnsid.RetireAgentRequest{AgentID: retiring.ID})
	must(t, err)
	cancelled, err := api.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Domain: "cancel.agents.example.test", PublicKeyJWK: dnsid.GenerateEd25519KeyProvider().JWK()}, "")
	must(t, err)
	_, err = api.CancelAgent(ctx, cancelled.Domain, cancelled.ID)
	must(t, err)
	// A cancel deletes the registration, and a retry is done.
	_, err = api.CancelAgent(ctx, cancelled.Domain, cancelled.ID)
	must(t, err)
	if _, err = api.GetAgentStatus(ctx, cancelled.Domain); err == nil {
		t.Fatal("cancelled registration is still readable")
	}
	for _, item := range []struct{ domain, state string }{{registration.Domain, "REVOKED"}, {retiring.Domain, "RETIRED"}} {
		_, err = api.WaitForStatus(ctx, item.domain, []string{item.state}, &dnsid.WaitForStatusOptions{PollInterval: 10 * time.Millisecond, Timeout: 10 * time.Second})
		must(t, err)
	}
}
