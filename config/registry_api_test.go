package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func TestRegistryAPI_Configuration(t *testing.T) {
	loaded, err := LoadEnvironment(mapEnv(map[string]string{"DNSID_REGISTRY_API": "v2"}))
	if err != nil || loaded.Registry.API != dnsid.RegistryAPIV2 {
		t.Fatalf("loaded=%+v err=%v", loaded.Registry, err)
	}
	if _, err := LoadEnvironment(mapEnv(map[string]string{"DNSID_REGISTRY_API": "unknown"})); err == nil {
		t.Fatal("accepted unknown contract")
	}
	if got := Merge(loaded, Loaded{Registry: Registry{API: dnsid.RegistryAPIV1}}).Registry.API; got != dnsid.RegistryAPIV1 {
		t.Fatalf("merge API=%s", got)
	}
	file := filepath.Join(t.TempDir(), "deployment.json")
	if err := os.WriteFile(file, []byte(`{"registry":{"registryUrl":"https://registry.example","api":"v2"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadDeploymentFile(file)
	if err != nil || loaded.Registry.API != dnsid.RegistryAPIV2 {
		t.Fatalf("file=%+v err=%v", loaded.Registry, err)
	}
}

func TestRegistryAPI_EnvironmentReachesClient(t *testing.T) {
	for _, test := range []struct {
		name string
		opts []dnsid.RegistryClientOption
		path string
	}{
		{"environment", nil, "/v2/agent"},
		{"explicit override", []dnsid.RegistryClientOption{dnsid.WithRegistryAPI(dnsid.RegistryAPIV1)}, "/api/v1/agent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { path = r.URL.Path; w.Write([]byte(`{"agents":[]}`)) }))
			defer srv.Close()
			c, err := RegistryClientFromEnvironment(mapEnv(map[string]string{"DNSID_REGISTRY_URL": srv.URL, "DNSID_REGISTRY_API": "v2"}), test.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ListAgents(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			if path != test.path {
				t.Fatalf("path=%s, want %s", path, test.path)
			}
		})
	}
}
