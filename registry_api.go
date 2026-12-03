package dnsid

import "fmt"

// RegistryAPI selects a management contract, not public document or log URLs.
// The zero value selects the original registry.
type RegistryAPI string

const (
	// RegistryAPIV1 selects the original /api/v1 management contract.
	RegistryAPIV1 RegistryAPI = "v1"
	// RegistryAPIV2 selects github.com/dnsid-ai/server's /v2 management contract.
	// It implements contract 0.3.0 and has no keyed creation replay.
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
	api := c.api
	if api == "" {
		api = RegistryAPIV1
	}
	return RegistryConfig{RegistryURL: c.baseURL, API: api}
}

// Validate requires a canonical registry URL. A missing saved API means v1.
// Plaintext authorization remains the responsibility of the actual client.
func (target RegistryConfig) Validate() error {
	if target.RegistryURL == "" {
		return NewArgumentError("dnsid: saved registry URL is required", nil)
	}
	if target.API == "" {
		target.API = RegistryAPIV1
	}
	client, err := NewRegistryClientWithOptions(target.RegistryURL, WithRegistryAPI(target.API), WithInsecureHTTP())
	if err != nil {
		return err
	}
	if client.RegistryTarget() != target {
		return NewArgumentError("dnsid: registry target must use the canonical URL and resolved API", nil)
	}
	return nil
}

// UnsupportedRegistry reports an operation the selected contract cannot
// perform safely. The client sends no request.
type UnsupportedRegistry struct {
	API       RegistryAPI
	Operation string
	Detail    error
}

func (e *UnsupportedRegistry) Error() string {
	if e.Detail != nil {
		return "dnsid: unsupported registry: " + e.Detail.Error()
	}
	return fmt.Sprintf("dnsid: registry API %s does not support %s", e.API, e.Operation)
}

// Unwrap preserves workflow and transport details.
func (e *UnsupportedRegistry) Unwrap() error { return e.Detail }

// Transient reports false because retrying cannot add the missing capability.
func (e *UnsupportedRegistry) Transient() bool { return false }

func (c *HTTPRegistryClient) unsupported(operation string) error {
	return &UnsupportedRegistry{API: c.api, Operation: operation}
}

// RegistryPendingEntry identifies bytes held by the server for append.
type RegistryPendingEntry struct {
	Sequence  uint64 `json:"seq"`
	EntryHash string `json:"entry_hash"`
}

// RegistryChainHead locates the most recently finished lifecycle entry.
// Its exact-byte hash can reconcile a management operation; protocol
// verification still requires the log binding.
type RegistryChainHead struct {
	Type      string `json:"type"`
	EventID   string `json:"event_id"`
	Sequence  uint64 `json:"seq"`
	EntryHash string `json:"entry_hash,omitempty"`
	Index     uint64 `json:"index"`
	LogRef    string `json:"event_ref"`
}
