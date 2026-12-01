package dnsid

import "fmt"

// RegistryAPI selects a management contract, not public document or log URLs.
// The zero value selects the original registry.
type RegistryAPI string

const (
	// RegistryAPIV1 selects the original /api/v1 management contract.
	RegistryAPIV1 RegistryAPI = "v1"
	// RegistryAPIV2 selects github.com/dnsid-ai/server's /v2 management contract.
	// It has no keyed creation replay or instance-safe lifecycle mutations.
	RegistryAPIV2 RegistryAPI = "v2"
)

// Validate rejects unknown management contracts.
func (api RegistryAPI) Validate() error {
	switch api {
	case "", RegistryAPIV1, RegistryAPIV2:
		return nil
	default:
		return NewArgumentError(fmt.Sprintf("dnsid: unknown registry API %q", api), nil)
	}
}

func (api RegistryAPI) prefix() string {
	if api == RegistryAPIV2 {
		return "/v2"
	}
	return "/api/v1"
}

// WithRegistryAPI explicitly selects a management contract. No probing or
// fallback occurs. Omission preserves the original /api/v1 contract.
func WithRegistryAPI(api RegistryAPI) RegistryClientOption {
	return func(c *HTTPRegistryClient) { c.api = api }
}

// API returns the selected management contract.
func (c *HTTPRegistryClient) API() RegistryAPI { return c.api }

// RegistryTarget returns the canonical URL and resolved management contract.
// Credentials are deliberately excluded.
func (c *HTTPRegistryClient) RegistryTarget() RegistryConfig {
	return RegistryConfig{RegistryURL: c.baseURL, API: c.api}
}

// Validate requires an explicit, canonical recovery target. Omitted APIs and
// URLs are configuration defaults, not durable operation bindings.
func (target RegistryConfig) Validate() error {
	if target.RegistryURL == "" || target.API == "" {
		return NewArgumentError("dnsid: resolved registry URL and API are required", nil)
	}
	client, err := NewRegistryClientWithOptions(target.RegistryURL, WithRegistryAPI(target.API))
	if err != nil {
		return err
	}
	if client.RegistryTarget() != target {
		return NewArgumentError("dnsid: registry target must use the canonical URL and resolved API", nil)
	}
	return nil
}

// RegistryUnsupportedError reports an operation the selected contract cannot
// perform safely. The client sends no request.
type RegistryUnsupportedError struct {
	API       RegistryAPI
	Operation string
}

func (e *RegistryUnsupportedError) Error() string {
	return fmt.Sprintf("dnsid: registry API %s does not support %s", e.API, e.Operation)
}

func (c *HTTPRegistryClient) unsupported(operation string) error {
	return &RegistryUnsupportedError{API: c.api, Operation: operation}
}

// RegistryChainHead locates the most recently finished lifecycle entry.
// It is an untrusted hint until the log binding verifies the exact entry.
type RegistryChainHead struct {
	Type    string `json:"type"`
	EventID string `json:"event_id"`
	Index   uint64 `json:"index"`
	LogRef  string `json:"lr"`
}
