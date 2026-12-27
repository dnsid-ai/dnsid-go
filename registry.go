package dnsid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/dnsid-ai/dnsid-go/internal/netguard"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// RegistryConfig contains DNSid registry control-plane settings.
type RegistryConfig struct {
	RegistryURL string      `json:"registry_url"`
	API         RegistryAPI `json:"registry_api"`
}

// Registry workflow statuses reported by the registry API, alongside the
// AgentState* lifecycle states. READY ends a registration workflow
// successfully; the others are terminal failures.
const (
	RegistryStatusReady     = "READY"
	RegistryStatusCancelled = "CANCELLED"
	RegistryStatusRejected  = "REJECTED"
	RegistryStatusError     = "ERROR"
	RegistryStatusFailed    = "FAILED"
)

// CanonicalRecordContentResponse is registry-prepared unsigned canonical TXT content.
type CanonicalRecordContentResponse struct {
	Canonical  string          `json:"canonical"`
	SigningKid string          `json:"signingKid"`
	Raw        json.RawMessage `json:"raw,omitempty"`
}

// KeyRotationPreparationRequest requests a prepared operational-key rotation.
type KeyRotationPreparationRequest struct {
	PreviousKeyID string `json:"previous_key_id"`
	PublicKey     any    `json:"public_key"`
}

// PreparedRegistryEvent contains only the untrusted exact response bytes from
// a registry preparation endpoint. Before signing, parse and validate EntryBytes
// with the selected log binding against the signed lr for issuance or the
// identity's verified log reference for later events.
type PreparedRegistryEvent struct {
	EntryBytes []byte
}

// SubmissionState is durable registry transparency-log submission state.
type SubmissionState string

// SubmissionState values. SubmissionStateAccepted and SubmissionStateRejected
// are terminal; SubmissionStateIndeterminate means the outcome is unknown.
// Reconcile before retrying only the same bytes under the selected contract.
const (
	SubmissionStatePending       SubmissionState = "pending"
	SubmissionStatePrepared      SubmissionState = "prepared"
	SubmissionStateSubmitting    SubmissionState = "submitting"
	SubmissionStateAccepted      SubmissionState = "accepted"
	SubmissionStateRejected      SubmissionState = "rejected"
	SubmissionStateIndeterminate SubmissionState = "indeterminate"
)

// SubmissionResult reports registry transparency-log submission state.
type SubmissionResult struct {
	State     SubmissionState `json:"state"`
	EntryHash string          `json:"entry_hash"`
	Index     *uint64         `json:"index,omitempty"`
	KeyID     string          `json:"key_id,omitempty"`
	LogRef    string          `json:"lr,omitempty"`
	ErrorCode string          `json:"error_code,omitempty"`
}

// SubmissionSearch finds exact submitted bytes in the saved stream's verified
// lifecycle history. It returns an accepted result with the exact-byte hash,
// index, and final reference, or nil when verified history has no match.
// A read or verification error leaves the submission indeterminate and is
// preserved as the cause. V1 ignores search; managed v2 workflows always pass it.
type SubmissionSearch func(ctx context.Context, entry []byte) (*SubmissionResult, error)

// AgentRegistrationInput is input for registering a local identity with a registry.
type AgentRegistrationInput struct {
	GovernanceDomain string         `json:"governance_domain,omitempty"`
	RootDomain       string         `json:"root_domain,omitempty"`
	Name             string         `json:"name,omitempty"`
	ZoneID           string         `json:"zone_id,omitempty"`
	Tier             string         `json:"tier,omitempty"`
	CapabilitiesURL  string         `json:"capabilities_url,omitempty"`
	Domain           string         `json:"domain,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
	PublicKeyJWK     any            `json:"public_key,omitempty"`
	Environment      string         `json:"environment,omitempty"`
	Managed          bool           `json:"managed,omitempty"`
}

// PublicationAuthority identifies who controls the accountable-entity key and
// signs the DNSid record.
type PublicationAuthority string

// PublicationAuthority values: the client holds the entity key and signs the
// record itself, or the registry does so on the client's behalf.
const (
	PublicationAuthorityClient   PublicationAuthority = "client"
	PublicationAuthorityRegistry PublicationAuthority = "registry"
)

// AgentRegistration is normalized registry workflow state for a local identity.
type AgentRegistration struct {
	ID                   string               `json:"id"`
	PublicationConfig    PublicationConfig    `json:"publication_config"`
	Domain               string               `json:"domain"`
	PublicationAuthority PublicationAuthority `json:"publicationAuthority"`
	RegistryStatus       string               `json:"registryStatus"`
	DNSPublished         bool                 `json:"dnsPublished,omitempty"`
	ProtocolStatus       *AgentStatus         `json:"protocolStatus,omitempty"`
	// OIDCIssuerURL is the exact issuer returned by the registry at creation.
	OIDCIssuerURL          string          `json:"oidcIssuerUrl,omitempty"`
	IssuanceEntry          []byte          `json:"issuanceEntry,omitempty"`
	IssuanceIdempotencyKey string          `json:"issuanceIdempotencyKey,omitempty"`
	RegistryURL            string          `json:"registryUrl"`
	RegistryAPI            RegistryAPI     `json:"registryApi"`
	Raw                    json.RawMessage `json:"raw,omitempty"`
}

// PublishedRecord is the result of a registry TXT publication workflow.
type PublishedRecord struct {
	Domain            string          `json:"domain"`
	OwnerName         string          `json:"ownerName"`
	TXTRecord         string          `json:"txtRecord"`
	TTL               int             `json:"ttl"`
	PublicationStatus string          `json:"publicationStatus"`
	ProtocolStatus    *AgentStatus    `json:"protocolStatus,omitempty"`
	Raw               json.RawMessage `json:"raw,omitempty"`
}

// --- API types matching OpenAPI schemas ---

// CreateAgentRequest matches the OpenAPI CreateAgentRequest schema.
type CreateAgentRequest struct {
	Domain           string         `json:"domain,omitempty"`
	GovernanceDomain string         `json:"governance_domain,omitempty"`
	RootDomain       string         `json:"root_domain,omitempty"`
	Tier             string         `json:"tier,omitempty"`
	Name             string         `json:"name,omitempty"`
	PublicKey        any            `json:"public_key,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
	// Optional fields
	Environment     string `json:"environment,omitempty"`
	Managed         bool   `json:"managed,omitempty"`
	ZoneID          string `json:"zone_id,omitempty"`
	CapabilitiesURL string `json:"capabilities_url,omitempty"`
}

// CreateAgentResponse matches the OpenAPI CreateAgentResponse schema.
type CreateAgentResponse struct {
	// IssuanceEntry is the untrusted prepared envelope, not evidence of acceptance.
	IssuanceEntry          []byte            `json:"issuance_entry,omitempty"`
	IssuanceIdempotencyKey string            `json:"issuance_idempotency_key,omitempty"`
	ID                     string            `json:"id"`
	Domain                 string            `json:"domain"`
	DomainDisplay          string            `json:"domain_display"`
	Name                   string            `json:"name,omitempty"`
	Status                 string            `json:"status"`
	StatusURL              string            `json:"status_url"`
	PublicationConfig      PublicationConfig `json:"publication_config"`
	OIDCIssuerURL          string            `json:"oidc_issuer_url,omitempty"`
}

// LiveAgentRegistrationInput is the caller-controlled input for managed Live
// registration. The client supplies the fixed tier, managed, and environment
// fields on the wire.
type LiveAgentRegistrationInput struct {
	Name string `json:"name,omitempty"`
	// PublicKey must be one public OKP/Ed25519 signing JWK with alg=EdDSA.
	PublicKey       any    `json:"public_key"`
	Environment     string `json:"environment,omitempty"`
	CapabilitiesURL string `json:"capabilities_url,omitempty"`
}

// LiveProvisioningResponse identifies a new or existing managed Live identity.
// Domain can be absent before assignment. RequestID is empty on named
// convergence without a key echo.
type LiveProvisioningResponse struct {
	// IssuanceEntry is the untrusted prepared envelope, not evidence of acceptance.
	IssuanceEntry          []byte             `json:"issuance_entry,omitempty"`
	IssuanceIdempotencyKey string             `json:"issuance_idempotency_key,omitempty"`
	PublicationConfig      *PublicationConfig `json:"publication_config,omitempty"`
	OIDCIssuerURL          string             `json:"oidc_issuer_url,omitempty"`
	RequestID              string             `json:"request_id,omitempty"`
	AgentID                string             `json:"agent_id"`
	Status                 string             `json:"status"`
	Domain                 string             `json:"domain,omitempty"`
}

// PublicationConfig is the authoritative set of profile-known values the
// registry uses to construct an agent's unsigned identity record.
type PublicationConfig struct {
	PublishProfile  string `json:"publish_profile"`
	GovernanceID    string `json:"governance_id"`
	KeyURL          string `json:"ku_url"` // Operational-key JWKS URL.
	EntityKeyURL    string `json:"ek_url"` // Accountable-entity JWKS URL.
	LogRef          string `json:"log_ref"`
	StatusURL       string `json:"status_url"`
	CapabilitiesURL string `json:"capabilities_url,omitempty"`
	MaxKeyAge       string `json:"max_key_age,omitempty"`
}

// AgentListItem matches the OpenAPI Agent schema.
type AgentListItem struct {
	ID            string    `json:"id"`
	Domain        string    `json:"domain"`
	DomainDisplay string    `json:"domain_display"`
	Environment   string    `json:"environment"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AgentListResponse matches the OpenAPI AgentListResponse schema.
type AgentListResponse struct {
	Agents     []AgentListItem `json:"agents"`
	NextCursor string          `json:"next_cursor,omitempty"`
}

// AgentError matches the OpenAPI AgentError schema.
type AgentError struct {
	Code        string `json:"code"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// AgentDetail matches the OpenAPI AgentDetail schema.
type AgentDetail struct {
	ID                      string                 `json:"id"`
	Domain                  string                 `json:"domain"`
	DomainDisplay           string                 `json:"domain_display"`
	Name                    string                 `json:"name,omitempty"`
	Environment             string                 `json:"environment"`
	Status                  string                 `json:"status"`
	StatusURL               string                 `json:"status_url"`
	Managed                 string                 `json:"managed"`
	ProtocolStatus          *AgentStatus           `json:"protocolStatus,omitempty"`
	ServerStatus            string                 `json:"serverStatus,omitempty"`
	DNSPublished            bool                   `json:"dns_published"`
	DNSPublishedAt          *time.Time             `json:"dns_published_at,omitempty"`
	ChainRecordStatus       string                 `json:"chain_record_status,omitempty"`
	ChainHead               *RegistryChainHead     `json:"chain_head,omitempty"`
	PendingEntries          []RegistryPendingEntry `json:"pending_entries,omitempty"`
	Raw                     json.RawMessage        `json:"-"`
	TransactionID           string                 `json:"transaction_id,omitempty"`
	RevocationReason        string                 `json:"revocation_reason,omitempty"`
	RevokedAt               *time.Time             `json:"revoked_at,omitempty"`
	IdentityRecordExpiresAt *time.Time             `json:"identity_record_expires_at,omitempty"`
	IdentityRecordExpiring  *bool                  `json:"identity_record_expiring,omitempty"`
	Error                   *AgentError            `json:"error,omitempty"`
	PublicationConfig       PublicationConfig      `json:"publication_config"`
	OIDCIssuerURL           string                 `json:"oidc_issuer_url,omitempty"`
	CreatedAt               time.Time              `json:"created_at"`
	UpdatedAt               time.Time              `json:"updated_at"`
}

// IdentityRecordRequest matches the OpenAPI IdentityRecordRequest schema.
type IdentityRecordRequest struct {
	SigningKid string `json:"signingKid"`
}

// IdentityRecordResponse matches the OpenAPI IdentityRecordResponse schema.
type IdentityRecordResponse struct {
	FQDN             string            `json:"fqdn"`
	CanonicalContent string            `json:"canonicalContent"`
	SigningKid       string            `json:"signingKid"`
	ExpiresAt        string            `json:"expiresAt"`
	Tags             map[string]string `json:"tags"`
}

// SignatureRequest matches the OpenAPI SignatureRequest schema.
type SignatureRequest struct {
	Signature string `json:"signature"`
}

// DNSRecord matches the OpenAPI DNSRecord schema.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

// SignatureResponse is the legacy response for POST /agent/{fqdn}/signature.
// Its Status is publication workflow state, not protocol AgentStatus.
type SignatureResponse struct {
	FQDN     string      `json:"fqdn"`
	Status   string      `json:"status"`
	Message  string      `json:"message,omitempty"`
	Records  []DNSRecord `json:"records"`
	ZoneFile string      `json:"zoneFile,omitempty"`
}

// RegistryRevocationReason is an owner-authorized registry revocation reason.
// It is distinct from the protocol REVOCATION reason vocabulary.
type RegistryRevocationReason string

// Owner-authorized registry revocation reasons. The registry publishes them
// as the protocol reasons cessationOfOperation, keyCompromise and
// policyViolation. policy_violation permanently blocks re-registration of the
// domain and needs an org admin in the original registry. The v2 adapter
// sends the specification codes for these reasons.
const (
	RegistryRevocationReasonOwnerRequest    RegistryRevocationReason = "owner_request"
	RegistryRevocationReasonKeyCompromise   RegistryRevocationReason = "key_compromise"
	RegistryRevocationReasonPolicyViolation RegistryRevocationReason = "policy_violation"
	// RegistryRevocationReasonSuperseded is supported by v2 only.
	RegistryRevocationReasonSuperseded RegistryRevocationReason = "superseded"
)

func validRegistryRevocationReason(reason RegistryRevocationReason) bool {
	switch reason {
	case RegistryRevocationReasonOwnerRequest, RegistryRevocationReasonKeyCompromise,
		RegistryRevocationReasonPolicyViolation, RegistryRevocationReasonSuperseded:
		return true
	default:
		return false
	}
}

// RevokeAgentRequest matches the OpenAPI RevokeRequest schema.
type RevokeAgentRequest struct {
	AgentID string                   `json:"agent_id"`
	Reason  RegistryRevocationReason `json:"reason"`
}

// RetireAgentRequest matches the OpenAPI RetireRequest schema.
type RetireAgentRequest struct {
	AgentID string `json:"agent_id"`
}

// LifecycleResponse matches the OpenAPI LifecycleResponse schema.
type LifecycleResponse struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	StatusNote string `json:"status_note,omitempty"`
}

// AgentEvent matches the OpenAPI AgentEvent schema.
type AgentEvent struct {
	ID        string         `json:"id"`
	AgentID   string         `json:"agent_id"`
	EventType string         `json:"event_type"`
	CreatedAt time.Time      `json:"created_at"`
	ActorID   *string        `json:"actor_id,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// EventListResponse matches the OpenAPI EventListResponse schema.
type EventListResponse struct {
	Events     []AgentEvent `json:"events"`
	NextCursor *string      `json:"next_cursor,omitempty"`
}

// OperationsAgent matches the OpenAPI OperationsAgent schema.
type OperationsAgent struct {
	ID                      string      `json:"id"`
	Domain                  string      `json:"domain"`
	DomainDisplay           string      `json:"domain_display"`
	Environment             string      `json:"environment"`
	Status                  string      `json:"status"`
	DaysRemaining           *int        `json:"days_remaining,omitempty"`
	IdentityRecordExpiresAt *string     `json:"identity_record_expires_at,omitempty"`
	Error                   *AgentError `json:"error,omitempty"`
	CreatedAt               time.Time   `json:"created_at"`
	UpdatedAt               time.Time   `json:"updated_at"`
}

// OperationsAgentListResponse matches the OpenAPI OperationsAgentListResponse schema.
type OperationsAgentListResponse struct {
	Agents []OperationsAgent `json:"agents"`
}

// VerifyDomainRequest matches the OpenAPI VerifyDomainRequest schema.
type VerifyDomainRequest struct {
	Domain string `json:"domain"`
}

// VerifyDomainResponse matches the OpenAPI VerifyDomainResponse schema.
type VerifyDomainResponse struct {
	Domain      string  `json:"domain"`
	Registered  bool    `json:"registered"`
	AgentStatus *string `json:"agent_status,omitempty"`
	Reachable   *bool   `json:"reachable,omitempty"`
	KeyMatch    *bool   `json:"key_match,omitempty"`
	VerifiedAt  *string `json:"verified_at,omitempty"`
	ErrorTitle  string  `json:"error_title,omitempty"`
	ErrorDetail string  `json:"error_detail,omitempty"`
	Remediation string  `json:"remediation,omitempty"`
}

// ListAgentsOptions contains optional parameters for ListAgents.
type ListAgentsOptions struct {
	Limit  int
	Cursor string
}

// EventListOptions contains optional parameters for GetAgentEvents.
type EventListOptions struct {
	Limit  int
	Cursor string
}

// RegistryRegistrationReader reads normalized registry workflow state.
type RegistryRegistrationReader interface {
	GetRegistration(ctx context.Context, domain string) (*AgentRegistration, error)
}

// RegistryPublisher is the canonical-record and signature-publication
// capability shared by registry clients.
type RegistryPublisher interface {
	CanonicalRecordContent(ctx context.Context, domain, signingKid string) (*CanonicalRecordContentResponse, error)
	PublishSignature(ctx context.Context, domain, sig string) (*PublishedRecord, error)
}

// RegistryClientControlledPublisher adds the registration state needed to
// enforce client publication authority before signing.
type RegistryClientControlledPublisher interface {
	RegistryPublisher
	RegistryRegistrationReader
}

// RegistryPreparedEventClient is the capability required for prepared C2SP
// transparency-log preparation and submission transport. Implementations and
// wrappers must retain the resolved, non-secret management target.
// Prepared-event idempotency keys are required on v1. On v2, an empty string
// represents omission; supplied keys are ignored without validation or transmission.
// Managed coordinators retain their existing IdempotencyKey on both APIs.
type RegistryPreparedEventClient interface {
	// RegistryTarget identifies the resolved target, including through wrappers.
	RegistryTarget() RegistryConfig
	PrepareIssuance(ctx context.Context, fqdn, idempotencyKey string) (*PreparedRegistryEvent, error)
	PrepareKeyRotation(ctx context.Context, fqdn string, req *KeyRotationPreparationRequest, idempotencyKey string) (*PreparedRegistryEvent, error)
	// SubmitPreparedEvent sends exact signed bytes. For v2 it applies the status
	// rules first; search, which may be nil, resolves bytes a later entry passed.
	SubmitPreparedEvent(ctx context.Context, fqdn string, entryBytes []byte, idempotencyKey string, search SubmissionSearch) (*SubmissionResult, error)
}

// RegistryClient is the full control-plane client for the DNSid registry API.
type RegistryClient interface {
	RegistryPreparedEventClient
	RegistryPublisher

	// Agent CRUD
	CreateAgent(ctx context.Context, req *CreateAgentRequest) (*CreateAgentResponse, error)
	CreateLiveAgent(ctx context.Context, req *LiveAgentRegistrationInput, idempotencyKey string) (*LiveProvisioningResponse, error)
	UnregisterAgent(ctx context.Context, fqdn string) error
	ListAgents(ctx context.Context, opts *ListAgentsOptions) (*AgentListResponse, error)
	GetAgentStatus(ctx context.Context, fqdn string) (*AgentDetail, error)
	GetAgentEvents(ctx context.Context, fqdn string, opts *EventListOptions) (*EventListResponse, error)

	// Agent lifecycle
	RevokeAgent(ctx context.Context, fqdn string, req *RevokeAgentRequest) (*LifecycleResponse, error)
	RetireAgent(ctx context.Context, fqdn string, req *RetireAgentRequest) (*LifecycleResponse, error)
	CancelAgent(ctx context.Context, fqdn string, agentID ...string) (*LifecycleResponse, error)
	RejectAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error)
	VerifyAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error)
	ConfirmReady(ctx context.Context, fqdn string) (*LifecycleResponse, error)

	// Identity record (new API paths)
	GetIdentityRecord(ctx context.Context, fqdn string, req *IdentityRecordRequest) (*IdentityRecordResponse, error)
	SubmitSignature(ctx context.Context, fqdn string, req *SignatureRequest) (*SignatureResponse, error)

	// Operations
	ListExpiringAgents(ctx context.Context) (*OperationsAgentListResponse, error)
	ListFlaggedAgents(ctx context.Context) (*OperationsAgentListResponse, error)
	ListPendingAgents(ctx context.Context) (*OperationsAgentListResponse, error)

	// Verification
	VerifyDomainRemote(ctx context.Context, req *VerifyDomainRequest) (*VerifyDomainResponse, error)
}

// DefaultRegistryURL is the local registry started by `dnsid local up`. It is
// used when no base URL is passed; hosted use requires an explicit URL (see
// config.RegistryClientFromEnvironment).
const DefaultRegistryURL = "http://127.0.0.1:7755"

// isLoopbackHost reports whether host is localhost or a loopback IP.
func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// plaintextAllowed reports whether a bearer token may travel over u: HTTPS
// always, HTTP only on loopback or with WithInsecureHTTP.
func (c *HTTPRegistryClient) plaintextAllowed(u *url.URL) bool {
	return u.Scheme == "https" || c.allowInsecure || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

// HTTPRegistryClient implements registry management transport. The default is
// the original /api/v1 contract; WithRegistryAPI selects the alternate /v2 contract.
type HTTPRegistryClient struct {
	baseURL string
	api     RegistryAPI

	client        *http.Client
	token         string
	allowInsecure bool // allow HTTP transport (for testing only)
}

var (
	_ RegistryClient                    = (*HTTPRegistryClient)(nil)
	_ RegistryClientControlledPublisher = (*HTTPRegistryClient)(nil)
	_ RegistryPreparedEventClient       = (*HTTPRegistryClient)(nil)
)

// RegistryStatusReader is the subset needed by WaitForRegistryStatus.
type RegistryStatusReader interface {
	GetAgentStatus(ctx context.Context, fqdn string) (*AgentDetail, error)
}

// WaitForStatusOptions configures registry status polling.
type WaitForStatusOptions struct {
	PollInterval time.Duration
	Timeout      time.Duration
}

// RegistryClientOption configures an HTTPRegistryClient.
type RegistryClientOption func(*HTTPRegistryClient)

// WithAuthToken sets a Bearer token for authenticated API calls.
func WithAuthToken(token string) RegistryClientOption {
	return func(c *HTTPRegistryClient) { c.token = token }
}

// WithRegistryHTTPClient sets a custom HTTP client for the registry client.
func WithRegistryHTTPClient(client *http.Client) RegistryClientOption {
	return func(c *HTTPRegistryClient) { c.client = client }
}

// WithInsecureHTTP allows the client to use plaintext HTTP transport.
// This is intended only for local development and testing; production callers
// should always use HTTPS.
func WithInsecureHTTP() RegistryClientOption {
	return func(c *HTTPRegistryClient) { c.allowInsecure = true }
}

// SetAuthToken updates the Bearer token on an existing client (e.g. after refresh).
// It returns an error if the client is configured for plaintext HTTP on a
// non-loopback host without WithInsecureHTTP.
func (c *HTTPRegistryClient) SetAuthToken(token string) error {
	if token != "" {
		u, err := url.Parse(c.baseURL)
		if err == nil && !c.plaintextAllowed(u) {
			return NewArgumentError("dnsid: refusing to send bearer token over plaintext HTTP (use WithInsecureHTTP for local testing)", nil)
		}
	}
	c.token = token
	return nil
}

// NewRegistryClient creates an HTTP registry client for baseURL. An empty
// baseURL means DefaultRegistryURL (the local registry). HTTPS is required
// except on loopback hosts.
func NewRegistryClient(baseURL string, transportConfig ...TransportConfig) (*HTTPRegistryClient, error) {
	if len(transportConfig) == 0 {
		return NewRegistryClientWithOptions(baseURL)
	}
	client, err := CreateDnsidHTTPClient(transportConfig[0])
	if err != nil {
		return nil, err
	}
	return NewRegistryClientWithOptions(baseURL, WithRegistryHTTPClient(client))
}

// NewRegistryClientWithOptions creates an HTTP registry client with functional
// options. URL rules follow NewRegistryClient.
func NewRegistryClientWithOptions(baseURL string, opts ...RegistryClientOption) (*HTTPRegistryClient, error) {
	c := &HTTPRegistryClient{}
	for _, opt := range opts {
		opt(c)
	}
	if err := c.api.Validate(); err != nil {
		return nil, err
	}
	if c.api == "" {
		c.api = RegistryAPIV1
	}
	if baseURL == "" {
		if c.api == RegistryAPIV2 {
			return nil, NewArgumentError("dnsid: v2 requires an explicit registry URL", nil)
		}
		baseURL = DefaultRegistryURL
	}

	resolved := strings.TrimRight(baseURL, "/")
	u, err := url.Parse(resolved)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, NewArgumentError(fmt.Sprintf("dnsid: registryUrl must be an HTTPS URL, or HTTP on loopback (got %q)", resolved), nil)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(resolved, "#") {
		return nil, NewArgumentError("dnsid: registryUrl must not include userinfo, query, or fragment", nil)
	}
	if c.api == RegistryAPIV2 && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, NewArgumentError("dnsid: v2 requires HTTPS outside loopback", nil)
	}
	c.baseURL = u.String()
	if c.client == nil {
		if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
			// The SSRF-safe default transport refuses loopback; the operator
			// chose this URL, so dial loopback and nothing else.
			c.client = &http.Client{
				Transport: netguard.LoopbackOnlyTransport(),
				Timeout:   defaultHTTPClientTimeout,
			}
		} else if c.client, err = CreateDnsidHTTPClient(TransportConfig{}); err != nil {
			return nil, err
		}
	}
	if !c.plaintextAllowed(u) {
		if c.token != "" {
			return nil, NewArgumentError("dnsid: refusing to send bearer token over plaintext HTTP (use WithInsecureHTTP for local testing)", nil)
		}
		return nil, NewArgumentError(fmt.Sprintf("dnsid: registryUrl must be an HTTPS URL, or HTTP on loopback (got %q)", resolved), nil)
	}
	return c, nil
}

// CreateDnsidHTTPClient creates an SDK-managed HTTP client using DNSid transport settings.
func CreateDnsidHTTPClient(transportConfig TransportConfig) (*http.Client, error) {
	return httpClientWithTransportConfig(transportConfig)
}

// --- Existing methods (backward-compatible) ---

// CanonicalRecordContent fetches the registry-prepared unsigned canonical TXT
// content for domain, targeted at the given record-signing kid.
func (c *HTTPRegistryClient) CanonicalRecordContent(ctx context.Context, domain, signingKid string) (*CanonicalRecordContentResponse, error) {
	resp, err := c.GetIdentityRecord(ctx, domain, &IdentityRecordRequest{SigningKid: signingKid})
	if err != nil {
		return nil, err
	}
	return &CanonicalRecordContentResponse{
		Canonical:  resp.CanonicalContent,
		SigningKid: resp.SigningKid,
	}, nil
}

// PublishSignature submits an encoded record signature for domain and
// returns the resulting publication state as a PublishedRecord.
func (c *HTTPRegistryClient) PublishSignature(ctx context.Context, domain, sig string) (*PublishedRecord, error) {
	resp, err := c.SubmitSignature(ctx, domain, &SignatureRequest{Signature: sig})
	if err != nil {
		return nil, err
	}
	// Map SignatureResponse to the normalized publication result.
	ownerName := "_dnsid." + resp.FQDN
	txtRecord := ""
	ttl := 0
	if len(resp.Records) > 0 {
		ownerName = resp.Records[0].Name
		txtRecord = resp.Records[0].Value
		ttl = resp.Records[0].TTL
	}
	return &PublishedRecord{
		Domain:            resp.FQDN,
		OwnerName:         ownerName,
		TXTRecord:         txtRecord,
		TTL:               ttl,
		PublicationStatus: resp.Status,
	}, nil
}

// --- New RegistryClient methods ---

// CreateAgent performs ordinary registration without automatic retries.
// The registry resolves hosting; no legacy defaults are injected.
// Use CreateLiveAgent for managed Live registration.
func (c *HTTPRegistryClient) CreateAgent(ctx context.Context, req *CreateAgentRequest) (*CreateAgentResponse, error) {
	return c.CreateAgentWithIdempotencyKey(ctx, req, "")
}

// CreateAgentWithIdempotencyKey creates an ordinary registration without automatic retries.
// V1 accepts HTTP 201; retry with the same request and non-empty key on the original registry.
// V2 requires an explicit domain and an empty key, and accepts HTTP 201 or a pre-issuance HTTP 200 replay.
func (c *HTTPRegistryClient) CreateAgentWithIdempotencyKey(ctx context.Context, req *CreateAgentRequest, idempotencyKey string) (*CreateAgentResponse, error) {
	return c.createAgent(ctx, req, idempotencyKey, nil)
}

func (c *HTTPRegistryClient) createAgent(ctx context.Context, req *CreateAgentRequest, idempotencyKey string, snapshot *json.RawMessage) (*CreateAgentResponse, error) {
	if req == nil {
		return nil, NewArgumentError("dnsid: create agent request is required", nil)
	}
	if _, err := c.adapter().creation(req, idempotencyKey); err != nil {
		return nil, err
	}
	normalized := *req
	if normalized.Environment != "" && normalized.Environment != "production" && normalized.Environment != "sandbox" {
		return nil, NewArgumentError("dnsid: environment must be \"production\" or \"sandbox\"", nil)
	}
	if normalized.Domain != "" && normalized.ZoneID != "" {
		return nil, NewArgumentError("dnsid: domain and zone_id cannot both be supplied", nil)
	}
	if normalized.Domain != "" && normalized.RootDomain != "" {
		return nil, NewArgumentError("dnsid: domain and root_domain cannot both be supplied", nil)
	}
	if normalized.Tier == "live" {
		return nil, NewArgumentError("dnsid: use CreateLiveAgent for managed Live", nil)
	}
	// Domain and RootDomain name the agent (or its parent), so they keep the
	// 246-octet agent-FQDN limit. GovernanceDomain is a gi and takes the
	// 253-octet DNS limit, matching TXTRecord.Validate.
	for _, selector := range []struct {
		value     *string
		normalize func(string) (string, error)
	}{
		{&normalized.Domain, NormalizeFQDN},
		{&normalized.RootDomain, NormalizeFQDN},
		{&normalized.GovernanceDomain, NormalizeDNSName},
	} {
		if *selector.value != "" {
			value, err := selector.normalize(*selector.value)
			if err != nil {
				return nil, NewArgumentError("dnsid: invalid registration selector", err)
			}
			*selector.value = value
		}
	}
	normalized.Name = strings.TrimSpace(normalized.Name)
	if utf8.RuneCountInString(normalized.Name) > 255 {
		return nil, NewArgumentError("dnsid: name exceeds 255 characters", nil)
	}
	if normalized.CapabilitiesURL != "" {
		if err := validateHTTPSURL(normalized.CapabilitiesURL, "capabilities_url"); err != nil {
			return nil, err
		}
	}
	if req.PublicKey == nil && (normalized.Domain == "" || normalized.Managed || normalized.ZoneID != "") {
		return nil, NewArgumentError("dnsid: assigned or managed identity requires a public key", nil)
	}
	if idempotencyKey != "" {
		if err := validateRegistryIdempotencyKey(idempotencyKey); err != nil {
			return nil, err
		}
	}
	if req.PublicKey != nil {
		if err := rejectPrivateJWK(req.PublicKey); err != nil {
			return nil, err
		}
	}
	wireRequest, err := c.adapter().creation(&normalized, idempotencyKey)
	if err != nil {
		return nil, err
	}
	request, err := json.Marshal(wireRequest)
	if err != nil {
		return nil, NewArgumentError("dnsid: encoding registration request", err)
	}
	if snapshot != nil {
		*snapshot = append(json.RawMessage(nil), request...)
	}
	response := &CreateAgentResponse{}
	headers := map[string]string{"Content-Type": "application/json"}
	if idempotencyKey != "" {
		headers["Idempotency-Key"] = idempotencyKey
	}
	data, header, status, err := c.doRequest(ctx, http.MethodPost, "/agent", bytes.NewReader(request), headers)
	if err == nil {
		response, err = c.adapter().created(data)
	}
	if err == nil && status != http.StatusCreated && (c.api != RegistryAPIV2 || status != http.StatusOK) {
		err = NewValidationError(fmt.Sprintf("dnsid: registry returned unexpected registration HTTP status %d", status), nil)
	}
	if err == nil {
		err = validateRegistrationEcho(header, idempotencyKey, false)
	}
	if err == nil {
		err = validateRegistrationCreation(&normalized, response)
	}
	if err != nil {
		return response, &RegistrationError{Request: request, IdempotencyKey: idempotencyKey, Creation: response, RegistryURL: c.baseURL, RegistryAPI: c.api, Cause: err}
	}
	return response, nil
}

// CreateLiveAgent creates a managed Live identity (201/202) or validates
// named convergence (200). Pass "" for a single attempt without a replay key.
// For retries reuse the original key and request. Never bind a rejected response.
func (c *HTTPRegistryClient) CreateLiveAgent(ctx context.Context, req *LiveAgentRegistrationInput, idempotencyKey string) (*LiveProvisioningResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("CreateLiveAgent")
	}
	if req == nil || req.PublicKey == nil {
		return nil, NewArgumentError("dnsid: Live create agent request and public key are required", nil)
	}
	if req.Environment != "" && req.Environment != "production" {
		return nil, NewArgumentError("dnsid: Live agents require environment \"production\"", nil)
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if idempotencyKey != "" {
		if err := validateRegistryIdempotencyKey(idempotencyKey); err != nil {
			return nil, err
		}
		headers["Idempotency-Key"] = idempotencyKey
	}
	thumb, err := validateLivePublicJWK(req.PublicKey)
	if err != nil {
		return nil, err
	}
	normalized := *req
	normalized.Environment = "production"
	body := struct {
		*LiveAgentRegistrationInput
		Tier    string `json:"tier"`
		Managed bool   `json:"managed"`
	}{LiveAgentRegistrationInput: &normalized, Tier: "live", Managed: true}
	request, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	data, header, status, err := c.doRequest(ctx, http.MethodPost, "/agent", bytes.NewReader(request), headers)
	if err != nil {
		return nil, err
	}
	var wire struct {
		LiveProvisioningResponse
		ID        string          `json:"id"`
		Name      string          `json:"name"`
		PublicKey json.RawMessage `json:"public_key"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, NewValidationError("dnsid: invalid Live response", err)
	}
	response := &wire.LiveProvisioningResponse
	if wire.ID != "" && response.AgentID != "" && wire.ID != response.AgentID {
		return response, NewValidationError("dnsid: conflicting Live identity IDs", nil)
	}
	switch status {
	case http.StatusOK, http.StatusCreated:
		response.AgentID = wire.ID
	case http.StatusAccepted:
		// The asynchronous response uses agent_id.
	default:
		return response, NewValidationError(fmt.Sprintf("dnsid: unexpected Live HTTP status %d", status), nil)
	}
	if strings.TrimSpace(response.AgentID) == "" || strings.TrimSpace(response.Status) == "" {
		return response, NewValidationError("dnsid: incomplete Live registry response", nil)
	}
	if err := validateRegistrationEcho(header, idempotencyKey, status != http.StatusOK); err != nil {
		return response, err
	}
	if idempotencyKey != "" {
		if response.RequestID != "" && response.RequestID != idempotencyKey {
			return response, NewValidationError("dnsid: Live response request ID does not match the request", nil)
		}
		response.RequestID = header.Get("Idempotency-Key")
	}
	if status == http.StatusOK {
		if req.Name == "" || wire.Name != req.Name || response.Domain == "" {
			return response, NewValidationError("dnsid: invalid named Live identity", nil)
		}
		if err := validateConvergedKey(wire.PublicKey, thumb); err != nil {
			return response, err
		}
	}
	if response.Domain != "" {
		domain, err := NormalizeFQDN(response.Domain)
		if err != nil {
			return response, NewValidationError("dnsid: Live response domain is invalid", err)
		}
		response.Domain = domain
	}
	return response, nil
}

// UnregisterAgent removes the agent at fqdn. It is best-effort for registry
// compatibility: an already-absent agent or a registry without DELETE support
// is treated as a successful no-op.
func (c *HTTPRegistryClient) UnregisterAgent(ctx context.Context, fqdn string) error {
	if c.api == RegistryAPIV2 {
		return c.unsupported("UnregisterAgent")
	}
	err := c.doJSON(ctx, http.MethodDelete, "/agent/"+url.PathEscape(fqdn), nil, nil)
	var apiErr *RegistryAPIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusMethodNotAllowed) {
		return nil
	}
	return err
}

// ListAgents lists registrations. A nil opts requests the first page
// with the server's default limit; use the response's NextCursor to page.
// V2 defaults to registrations that have not ended; IDs are stream IDs.
// A short v2 page may still have NextCursor; continue until it is empty.
// V2 leaves Environment and UpdatedAt unset because its contract has neither field.
func (c *HTTPRegistryClient) ListAgents(ctx context.Context, opts *ListAgentsOptions) (*AgentListResponse, error) {
	path := "/agent"
	if opts != nil {
		params := url.Values{}
		if opts.Limit > 0 {
			params.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
		if opts.Cursor != "" {
			cursorParam := "cursor"
			if c.api == RegistryAPIV2 {
				cursorParam = "next"
			}
			params.Set(cursorParam, opts.Cursor)
		}
		if encoded := params.Encode(); encoded != "" {
			path += "?" + encoded
		}
	}
	if c.api == RegistryAPIV2 {
		return c.listV2(ctx, path)
	}
	return registryJSON[AgentListResponse](c, ctx, http.MethodGet, path, nil)
}

// GetAgentStatus returns the registry's detailed view of the agent at fqdn,
// including workflow status, DNS publication state, and any workflow error.
func (c *HTTPRegistryClient) GetAgentStatus(ctx context.Context, fqdn string) (*AgentDetail, error) {
	data, _, _, err := c.doRequest(ctx, http.MethodGet, "/agent/"+url.PathEscape(fqdn)+"/status", nil, nil)
	if err != nil {
		return nil, err
	}
	detail, err := c.adapter().detail(data)
	if err != nil {
		return nil, NewParseError("dnsid: parsing registry detail", err)
	}
	return detail, nil
}

// OrganizationOnboardingResponse contains authenticated account bindings and
// live proof/delegation readiness, not an entity-key URL or trust root.
type OrganizationOnboardingResponse struct {
	// MissingRequiredFields reports an absent/null gi or gi.gate_authorized.
	// It does not validate org_id, ek.status, or other GI members.
	// An absent gi can mean governance onboarding has not started.
	MissingRequiredFields bool   `json:"-"`
	OrganizationID        string `json:"org_id"`
	Name                  string `json:"name,omitempty"`
	// LifecycleState is "onboarding", "active", or another server state.
	LifecycleState   string                                    `json:"lifecycle_state,omitempty"`
	GovernanceDomain string                                    `json:"governance_domain"`
	GI               *OrganizationGovernanceDomainVerification `json:"gi"`
	EK               struct {
		// CNAMEHost is dnsid.<governance domain>; it must be a CNAME to ExpectedTarget.
		CNAMEHost      string `json:"cname_host,omitempty"`
		ExpectedTarget string `json:"expected_target,omitempty"`
		Status         string `json:"status"`
	} `json:"ek"`
	// EKHost and EntityKey are the steps after both proofs; the server
	// completes them and then activates the organization.
	EKHost                   OrganizationOnboardingStep `json:"ek_host"`
	EntityKey                OrganizationOnboardingStep `json:"entity_key"`
	GovernanceDomainEditable bool                       `json:"governance_domain_editable"`
}

// OrganizationGovernanceDomainVerification is the identity provider's live
// verification state for the governance domain: the TXT record to publish and
// whether DNSid's DNS-proof gate passes. State "verified" alone is not enough;
// GateAuthorized is the server's verdict.
type OrganizationGovernanceDomainVerification struct {
	Domain               string `json:"domain"`
	State                string `json:"state"`
	VerificationToken    string `json:"verification_token,omitempty"`
	VerificationStrategy string `json:"verification_strategy,omitempty"`
	VerificationPrefix   string `json:"verification_prefix,omitempty"`
	GateAuthorized       bool   `json:"gate_authorized"`
	GateReason           string `json:"gate_reason,omitempty"`
}

// TXTRecord returns the owner name and value of the TXT record that proves
// control of the governance domain. ok is false until the server has issued a
// verification token.
func (v *OrganizationGovernanceDomainVerification) TXTRecord() (name, value string, ok bool) {
	if v == nil || v.Domain == "" || v.VerificationToken == "" {
		return "", "", false
	}
	name = v.Domain
	if v.VerificationPrefix != "" {
		name = v.VerificationPrefix + "." + name
	}
	return name, "verification_token=" + v.VerificationToken, true
}

// OrganizationOnboardingStep is the state of one server-completed onboarding
// step: "done", "pending", or "failed", with a reason when not done.
type OrganizationOnboardingStep struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// UnmarshalJSON retains required-field presence while ignoring server extensions.
func (r *OrganizationOnboardingResponse) UnmarshalJSON(data []byte) error {
	type response OrganizationOnboardingResponse
	var value response
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	var presence struct {
		GI *struct {
			GateAuthorized *bool `json:"gate_authorized"`
		} `json:"gi"`
	}
	if err := json.Unmarshal(data, &presence); err != nil {
		return err
	}
	*r = OrganizationOnboardingResponse(value)
	r.MissingRequiredFields = presence.GI == nil || presence.GI.GateAuthorized == nil
	return nil
}

// GetOrganizationOnboarding reads the authenticated organization's onboarding
// state using the client transport and caller deadline. It never falls back to
// anonymous access or creates an agent.
func (c *HTTPRegistryClient) GetOrganizationOnboarding(ctx context.Context) (*OrganizationOnboardingResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("GetOrganizationOnboarding")
	}
	var response OrganizationOnboardingResponse
	if err := c.doJSON(ctx, http.MethodGet, "/org/onboarding", nil, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// SetGovernanceDomain selects the authenticated organization's governance
// domain (org admin only) and returns the refreshed onboarding state, whose GI
// carries the TXT record to publish. Re-sending the current domain is a no-op
// while its association is valid. The server refuses a change once a Live-tier
// name is anchored to the current domain.
func (c *HTTPRegistryClient) SetGovernanceDomain(ctx context.Context, domain string) (*OrganizationOnboardingResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("SetGovernanceDomain")
	}
	if strings.TrimSpace(domain) == "" || domain != strings.TrimSpace(domain) {
		return nil, NewArgumentError("dnsid: governance domain is required and must not have surrounding whitespace", nil)
	}
	body := struct {
		Domain string `json:"domain"`
	}{Domain: domain}
	return registryJSON[OrganizationOnboardingResponse](c, ctx, http.MethodPut, "/org/governance-domain", body)
}

// GetGovernanceDomainVerification reads the governance domain's TXT
// verification state live from the identity provider without restarting
// verification. It is the repeatable TXT check and is safe to poll: the
// identity provider keeps checking DNS on its own after SetGovernanceDomain.
// The server answers 409 when no governance domain is selected.
func (c *HTTPRegistryClient) GetGovernanceDomainVerification(ctx context.Context) (*OrganizationGovernanceDomainVerification, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("GetGovernanceDomainVerification")
	}
	return registryJSON[OrganizationGovernanceDomainVerification](c, ctx, http.MethodGet, "/org/governance-domain/verification", nil)
}

// RestartGovernanceDomainVerification starts or restarts the identity
// provider's TXT verification (org admin only, rate limited) and returns the
// refreshed onboarding state. The TXT token may change, so publish the new
// GI.TXTRecord afterwards. It is an explicit admin action, for example after
// the state becomes "failed"; do not call it to re-check a pending proof:
// poll GetGovernanceDomainVerification instead.
func (c *HTTPRegistryClient) RestartGovernanceDomainVerification(ctx context.Context) (*OrganizationOnboardingResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("RestartGovernanceDomainVerification")
	}
	return registryJSON[OrganizationOnboardingResponse](c, ctx, http.MethodPost, "/org/governance-domain/verification", nil)
}

// CheckEKDelegation re-probes the dnsid.<governance domain> CNAME (org admin
// only) and returns the refreshed onboarding state. While the CNAME is not
// satisfied the server answers 409 with a reason such as cname_missing or
// cname_mismatch; IsEKDelegationPending reports that case.
func (c *HTTPRegistryClient) CheckEKDelegation(ctx context.Context) (*OrganizationOnboardingResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("CheckEKDelegation")
	}
	return registryJSON[OrganizationOnboardingResponse](c, ctx, http.MethodPost, "/org/ek-delegation/check", nil)
}

// IsEKDelegationPending reports whether err is CheckEKDelegation's 409: the
// CNAME has not been observed as required yet. Callers that wait for the
// CNAME keep polling on it; the error message carries the server's reason.
func IsEKDelegationPending(err error) bool {
	var api *RegistryAPIError
	return errors.As(err, &api) && api.StatusCode == http.StatusConflict
}

// GetRegistration returns normalized registry workflow state for fqdn,
// mapping the registry's managed mode ("self" or "dnsid") to a
// PublicationAuthority. It returns a *ValidationError for unknown managed
// modes.
func (c *HTTPRegistryClient) GetRegistration(ctx context.Context, fqdn string) (*AgentRegistration, error) {
	detail, err := c.GetAgentStatus(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	var authority PublicationAuthority
	switch detail.Managed {
	case "self":
		authority = PublicationAuthorityClient
	case "dnsid":
		authority = PublicationAuthorityRegistry
	default:
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry returned unknown managed mode %q", detail.Managed), nil)
	}
	status := detail.ServerStatus
	if status == "" {
		status = detail.Status
	}
	raw := detail.Raw
	if raw == nil {
		raw, _ = json.Marshal(detail)
	}
	return &AgentRegistration{
		ID:                   detail.ID,
		PublicationConfig:    detail.PublicationConfig,
		OIDCIssuerURL:        detail.OIDCIssuerURL,
		Domain:               detail.Domain,
		PublicationAuthority: authority,
		RegistryStatus:       status,
		DNSPublished:         detail.DNSPublished,
		ProtocolStatus:       detail.ProtocolStatus,
		RegistryURL:          c.baseURL,
		RegistryAPI:          c.api,
		Raw:                  raw,
	}, nil
}

// GetAgentEvents lists registry audit events for the agent at fqdn. A nil
// opts requests the first page with the server's default limit.
func (c *HTTPRegistryClient) GetAgentEvents(ctx context.Context, fqdn string, opts *EventListOptions) (*EventListResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("GetAgentEvents")
	}
	path := "/agent/" + url.PathEscape(fqdn) + "/events"
	if opts != nil {
		params := url.Values{}
		if opts.Limit > 0 {
			params.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
		if opts.Cursor != "" {
			params.Set("cursor", opts.Cursor)
		}
		if encoded := params.Encode(); encoded != "" {
			path += "?" + encoded
		}
	}
	return registryJSON[EventListResponse](c, ctx, http.MethodGet, path, nil)
}

// RevokeAgent revokes the immutable agent identity at fqdn with the supplied
// reason. Revocation is a terminal lifecycle transition whose persistence and
// transparency-log append are owned by the registry.
func (c *HTTPRegistryClient) RevokeAgent(ctx context.Context, fqdn string, req *RevokeAgentRequest) (*LifecycleResponse, error) {
	if req == nil || req.AgentID == "" {
		return nil, NewArgumentError("dnsid: agent ID and revocation reason are required", nil)
	}
	if !validRegistryRevocationReason(req.Reason) {
		return nil, NewArgumentError(fmt.Sprintf("dnsid: invalid registry revocation reason %q", req.Reason), nil)
	}
	return c.lifecycle(ctx, fqdn, "revoke", req.AgentID, req.Reason)
}

// RetireAgent retires the saved immutable agent identity.
func (c *HTTPRegistryClient) RetireAgent(ctx context.Context, fqdn string, req *RetireAgentRequest) (*LifecycleResponse, error) {
	if req == nil || req.AgentID == "" {
		return nil, NewArgumentError("dnsid: agent ID is required", nil)
	}
	return c.lifecycle(ctx, fqdn, "retire", req.AgentID, "")
}

// CancelAgent cancels a registration before issuance. V2 requires exactly one
// saved stream ID; v1 retains its existing call without an ID.
func (c *HTTPRegistryClient) CancelAgent(ctx context.Context, fqdn string, agentID ...string) (*LifecycleResponse, error) {
	if len(agentID) > 1 {
		return nil, NewArgumentError("dnsid: supply one saved agent ID", nil)
	}
	id := ""
	if len(agentID) == 1 {
		id = agentID[0]
	}
	return c.lifecycle(ctx, fqdn, "cancel", id, "")
}

func (c *HTTPRegistryClient) lifecycle(ctx context.Context, fqdn, action, id string, reason RegistryRevocationReason) (*LifecycleResponse, error) {
	query, body, err := c.adapter().lifecycle(action, id, reason)
	if err != nil {
		return nil, err
	}
	data, err := registryJSON[json.RawMessage](c, ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+"/"+action+query, body)
	if err != nil {
		var apiErr *RegistryAPIError
		// A cancel deletes the registration, so a retried cancel of the saved stream is 404.
		if c.api == RegistryAPIV2 && action == "cancel" && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == "not_found" {
			return &LifecycleResponse{ID: id}, nil
		}
		if c.api == RegistryAPIV2 && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == "stream_moved" {
			apiErr.RegistrationReplaced = true
		}
		return nil, err
	}
	return c.adapter().lifecycleResult(*data, id)
}

// RejectAgent marks the registration workflow for fqdn as rejected.
func (c *HTTPRegistryClient) RejectAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("RejectAgent")
	}
	return registryJSON[LifecycleResponse](c, ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+"/reject", nil)
}

// VerifyAgent asks the registry to run its verification step for fqdn and
// advance the registration workflow.
func (c *HTTPRegistryClient) VerifyAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("VerifyAgent")
	}
	return registryJSON[LifecycleResponse](c, ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+"/verify", nil)
}

// ConfirmReady confirms the agent at fqdn is ready to go live. It is an
// alias for VerifyAgent.
func (c *HTTPRegistryClient) ConfirmReady(ctx context.Context, fqdn string) (*LifecycleResponse, error) {
	return c.VerifyAgent(ctx, fqdn)
}

func rejectPrivateJWK(key any) error {
	data, err := json.Marshal(key)
	if err != nil {
		return NewArgumentError("dnsid: invalid public key JWK", err)
	}
	return rejectPrivateJWKJSON(data)
}

func rejectPrivateJWKJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return NewArgumentError("dnsid: invalid public key JWK", err)
	}
	if fields == nil {
		return NewArgumentError("dnsid: public key JWK must be an object", nil)
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, ok := fields[name]; ok {
			return NewArgumentError(fmt.Sprintf("dnsid: public key JWK contains private member %q", name), nil)
		}
	}
	keysJSON, ok := fields["keys"]
	if !ok {
		return nil
	}
	var keys []json.RawMessage
	if err := json.Unmarshal(keysJSON, &keys); err != nil {
		return NewArgumentError("dnsid: invalid public key JWKS", err)
	}
	for _, key := range keys {
		if err := rejectPrivateJWKJSON(key); err != nil {
			return err
		}
	}
	return nil
}

func validateLivePublicJWK(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", NewArgumentError("dnsid: invalid Live public key JWK", err)
	}
	if err := rejectPrivateJWKJSON(data); err != nil {
		return "", err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return "", NewArgumentError("dnsid: invalid Live public key JWK", err)
	}
	if _, ok := fields["keys"]; ok {
		return "", NewArgumentError("dnsid: Live public key must be a bare JWK", nil)
	}
	key, err := jwk.ParseKey(data)
	if err != nil {
		return "", NewArgumentError("dnsid: invalid Live public key JWK", err)
	}
	alg, hasAlg := jwkAlg(key)
	if inferred, ok := algForJWK(key); !ok || inferred != JoseAlgEdDSA || !hasAlg || alg != JoseAlgEdDSA || !signingKeyEligible(key) {
		return "", NewArgumentError("dnsid: Live public key must be an Ed25519 signing JWK with alg=EdDSA", nil)
	}
	var publicKey ed25519.PublicKey
	if err := jwk.Export(key, &publicKey); err != nil || !ValidEd25519PublicKey(publicKey) {
		return "", NewArgumentError("dnsid: invalid Live Ed25519 public key", err)
	}
	thumbprint, err := (&JWK{key: key}).Thumbprint()
	if err != nil {
		return "", NewArgumentError("dnsid: computing Live public key thumbprint", err)
	}
	if kid, ok := key.KeyID(); ok && kid != "" && kid != thumbprint {
		return "", NewArgumentError("dnsid: Live public key kid does not match its RFC 7638 thumbprint", nil)
	}
	return thumbprint, nil
}

func validateRegistrationEcho(header http.Header, key string, required bool) error {
	echo := header.Values("Idempotency-Key")
	if key == "" || (!required && len(echo) == 0) {
		return nil
	}
	if len(echo) != 1 || echo[0] != key {
		return NewValidationError("dnsid: missing or mismatched registration Idempotency-Key", nil)
	}
	return nil
}

func validateConvergedKey(raw json.RawMessage, expected string) error {
	var set struct {
		Keys json.RawMessage `json:"keys"`
		Kty  string          `json:"kty"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return NewValidationError("dnsid: missing or invalid Live public key", err)
	}
	if set.Keys != nil {
		var keys []json.RawMessage
		if err := json.Unmarshal(set.Keys, &keys); err != nil || len(keys) != 1 || set.Kty != "" {
			return NewValidationError("dnsid: expected one Live operational key", err)
		}
		raw = keys[0]
	}
	thumb, err := validateLivePublicJWK(raw)
	if err != nil || thumb != expected {
		return NewValidationError("dnsid: named Live operational key mismatch", err)
	}
	return nil
}

func validateRegistryIdempotencyKey(key string) error {
	if key == "" || len(key) > 200 || strings.TrimSpace(key) != key {
		return NewArgumentError("dnsid: idempotency key must be 1 to 200 bytes without surrounding whitespace", nil)
	}
	return nil
}

// PrepareIssuance asks the registry to prepare a transparency-log ISSUANCE
// event for fqdn. The returned entry bytes are untrusted: parse and validate
// them against a strict parse of the entry's signed lr before signing. On v1,
// the idempotency key must be 1 to 200 bytes without surrounding whitespace and
// retries reuse it. V2 accepts an empty key as omission and ignores any supplied
// key without validating or sending it. Managed coordinators retain their
// existing IdempotencyKey and exact signed bytes on both APIs.
func (c *HTTPRegistryClient) PrepareIssuance(ctx context.Context, fqdn, idempotencyKey string) (*PreparedRegistryEvent, error) {
	headers, err := c.adapter().headers(idempotencyKey)
	if err != nil {
		return nil, err
	}
	response, _, _, err := c.doRequest(ctx, http.MethodGet, "/agent/"+url.PathEscape(fqdn)+c.adapter().preparation("issuance"), nil, headers)
	if err != nil {
		return nil, err
	}
	return &PreparedRegistryEvent{EntryBytes: response}, nil
}

// PrepareKeyRotation prepares untrusted rotation bytes with the selected API.
// Parse and validate them against the saved stream before signing. V1 reserves
// the predecessor with a valid idempotency key; v2 reserves nothing and ignores
// the key without validation or transmission. Pass an empty key to omit it on v2.
// Managed rotation retains its existing IdempotencyKey and saved bytes.
func (c *HTTPRegistryClient) PrepareKeyRotation(ctx context.Context, fqdn string, req *KeyRotationPreparationRequest, idempotencyKey string) (*PreparedRegistryEvent, error) {
	if req == nil || req.PreviousKeyID == "" || req.PublicKey == nil {
		return nil, NewArgumentError("dnsid: previous key ID and public key are required", nil)
	}
	headers, err := c.adapter().headers(idempotencyKey)
	if err != nil {
		return nil, err
	}
	if err := rejectPrivateJWK(req.PublicKey); err != nil {
		return nil, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, NewArgumentError("dnsid: encoding key rotation request", err)
	}
	response, _, _, err := c.doRequest(ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+c.adapter().preparation("key-rotation"), bytes.NewReader(body), headers)
	if err != nil {
		return nil, err
	}
	return &PreparedRegistryEvent{EntryBytes: response}, nil
}

// SubmitPreparedEvent submits exact signed bytes. For v2 it reads the
// registration first and sends only bytes the server has not taken; search,
// which may be nil, resolves bytes that a later entry or registration passed.
// V1 requires a valid idempotency key; v2 accepts an empty key as omission and
// ignores supplied keys without validating or sending them. Managed workflows
// retain their existing IdempotencyKey and exact bytes on both APIs.
func (c *HTTPRegistryClient) SubmitPreparedEvent(ctx context.Context, fqdn string, entryBytes []byte, idempotencyKey string, search SubmissionSearch) (*SubmissionResult, error) {
	if len(entryBytes) == 0 || len(entryBytes) > 65535 {
		return nil, NewArgumentError("dnsid: prepared event must be between 1 and 65535 bytes", nil)
	}
	headers, err := c.adapter().headers(idempotencyKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(entryBytes)
	hash := hex.EncodeToString(sum[:])
	if c.api == RegistryAPIV2 {
		return c.submitV2(ctx, fqdn, entryBytes, hash, search)
	}
	response, _, status, err := c.doRequest(ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+c.adapter().events(), bytes.NewReader(entryBytes), headers)
	if err != nil {
		return c.adapter().submissionError(err, hash)
	}
	return c.adapter().submission(response, status, hash)
}

// GetIdentityRecord fetches the registry-prepared canonical identity record
// content for fqdn, targeted at the signing kid named in req.
func (c *HTTPRegistryClient) GetIdentityRecord(ctx context.Context, fqdn string, req *IdentityRecordRequest) (*IdentityRecordResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("GetIdentityRecord")
	}
	return registryJSON[IdentityRecordResponse](c, ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+"/record", req)
}

// SubmitSignature posts a signature through the legacy self-managed identity-record endpoint.
func (c *HTTPRegistryClient) SubmitSignature(ctx context.Context, fqdn string, req *SignatureRequest) (*SignatureResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("SubmitSignature")
	}
	return registryJSON[SignatureResponse](c, ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+"/signature", req)
}

// ListExpiringAgents lists agents whose identity records are approaching
// expiry.
func (c *HTTPRegistryClient) ListExpiringAgents(ctx context.Context) (*OperationsAgentListResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("ListExpiringAgents")
	}
	return registryJSON[OperationsAgentListResponse](c, ctx, http.MethodGet, "/agent/expiring", nil)
}

// ListFlaggedAgents lists agents the registry has flagged for operator
// attention.
func (c *HTTPRegistryClient) ListFlaggedAgents(ctx context.Context) (*OperationsAgentListResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("ListFlaggedAgents")
	}
	return registryJSON[OperationsAgentListResponse](c, ctx, http.MethodGet, "/agent/flagged", nil)
}

// ListPendingAgents lists agents whose registration workflows have not yet
// completed.
func (c *HTTPRegistryClient) ListPendingAgents(ctx context.Context) (*OperationsAgentListResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("ListPendingAgents")
	}
	return registryJSON[OperationsAgentListResponse](c, ctx, http.MethodGet, "/agent/pending", nil)
}

// VerifyDomainRemote asks the registry to check a domain's DNSid state from
// its vantage point. It complements, but does not replace, local
// IdentityManager.VerifyDomain verification.
func (c *HTTPRegistryClient) VerifyDomainRemote(ctx context.Context, req *VerifyDomainRequest) (*VerifyDomainResponse, error) {
	if c.api == RegistryAPIV2 {
		return nil, c.unsupported("VerifyDomainRemote")
	}
	return registryJSON[VerifyDomainResponse](c, ctx, http.MethodPost, "/verify/domain", req)
}

// WaitForStatus polls the registry until the agent at fqdn reaches one of
// targetStatuses. It is shorthand for WaitForRegistryStatus with this client.
func (c *HTTPRegistryClient) WaitForStatus(ctx context.Context, fqdn string, targetStatuses []string, opts *WaitForStatusOptions) (*AgentDetail, error) {
	return WaitForRegistryStatus(ctx, c, fqdn, targetStatuses, opts)
}

// WaitForRegistryStatus polls client until the agent at fqdn reaches one of
// targetStatuses (compared case-insensitively) and returns that AgentDetail.
// It returns an error when a terminal registry status is reached first, when
// polling fails, or when ctx (bounded by opts.Timeout, if set) is done. A nil
// opts polls every second with no timeout beyond ctx's own.
func WaitForRegistryStatus(ctx context.Context, client RegistryStatusReader, fqdn string, targetStatuses []string, opts *WaitForStatusOptions) (*AgentDetail, error) {
	if client == nil {
		return nil, NewArgumentError("dnsid: nil RegistryClient", nil)
	}
	if len(targetStatuses) == 0 {
		return nil, NewArgumentError("dnsid: at least one target status is required", nil)
	}
	interval := time.Second
	if opts != nil && opts.PollInterval > 0 {
		interval = opts.PollInterval
	}
	if opts != nil && opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	targets := make(map[string]struct{}, len(targetStatuses))
	for _, status := range targetStatuses {
		if strings.TrimSpace(status) == "" {
			return nil, NewArgumentError("dnsid: target statuses must not be empty", nil)
		}
		targets[strings.ToUpper(status)] = struct{}{}
	}
	for {
		detail, err := client.GetAgentStatus(ctx, fqdn)
		if err != nil {
			return nil, registryWorkflowCallError(ctx, err, nil)
		}
		if detail == nil {
			return nil, NewValidationError("dnsid: registry returned nil agent status", nil)
		}
		if _, ok := targets[strings.ToUpper(detail.Status)]; ok {
			return detail, nil
		}
		if isTerminalRegistryStatus(detail.Status) {
			return nil, &RegistryWorkflowError{Status: detail.Status}
		}
		select {
		case <-ctx.Done():
			return nil, &RegistryWorkflowError{Cause: ctx.Err()}
		case <-time.After(interval):
		}
	}
}

func registryWorkflowCallError(ctx context.Context, err error, registration *AgentRegistration) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return &RegistryWorkflowError{Registration: registration, Cause: ctxErr}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &RegistryWorkflowError{Registration: registration, Cause: err}
	}
	return err
}

// isTerminalRegistryStatus reports whether the registry status polling loop
// should stop — i.e. the registration workflow has settled and will not
// progress toward a target status. "Terminal" here means "done polling the
// registry", NOT end-of-lifecycle: ACTIVE is included because it ends the
// registration workflow, even though the agent can still rotate keys while
// active. Only RETIRED/REVOKED are true lifecycle-terminal states.
func isTerminalRegistryStatus(status string) bool {
	switch strings.ToUpper(status) {
	case RegistryStatusReady, string(AgentStateActive), string(AgentStateRetired), string(AgentStateRevoked), RegistryStatusCancelled, RegistryStatusRejected, RegistryStatusError, RegistryStatusFailed:
		return true
	default:
		return false
	}
}

// --- HTTP helpers ---

// RegistryAPIError represents a registry transport failure, non-2xx API
// response, or submission-recovery failure. The registry error schema uses
// fields "error" and "message".
type RegistryAPIError struct {
	API        RegistryAPI `json:"-"`
	StatusCode int
	Code       string `json:"error,omitempty"`
	Message    string `json:"message,omitempty"`
	Cause      error  `json:"-"`
	// Registration optionally holds the current registration. Lifecycle calls
	// do not fetch it; use GetRegistration when the current registration is needed.
	Registration *AgentRegistration `json:"-"`
	// RegistrationReplaced reports a v2 lifecycle refusal with 409 stream_moved:
	// the saved stream is not current. It does not prove re-registration occurred.
	RegistrationReplaced bool `json:"-"`
}

// Error implements error, formatting the HTTP status with the registry's
// error code and message when present.
func (e *RegistryAPIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.StatusCode == 0 && e.Cause != nil {
		return "dnsid: registry request failed: " + e.Cause.Error()
	}
	if e.Cause != nil {
		return fmt.Sprintf("dnsid: reading registry HTTP %d response: %v", e.StatusCode, e.Cause)
	}
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("dnsid: registry returned HTTP %d [%s]: %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("dnsid: registry returned HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("dnsid: registry returned HTTP %d", e.StatusCode)
}

// Unwrap returns the underlying transport failure, if any.
func (e *RegistryAPIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// RetrySameEntry reports whether v1 requires retrying the exact submitted
// bytes with the same idempotency key. Unclassified HTTP 5xx errors are
// indeterminate; known terminal protocol errors override that fallback.
// V2 returns false: SubmitPreparedEvent reconciles status before any resend.
func (e *RegistryAPIError) RetrySameEntry() bool {
	if e == nil {
		return false
	}
	if e.API == RegistryAPIV2 {
		return false
	}
	if e.Cause != nil {
		return true
	}
	switch e.Code {
	case "TLOG_SUBMISSION_BUSY", "submission_busy", "TLOG_SUBMISSION_INDETERMINATE":
		return true
	case "IDEMPOTENCY_MISMATCH", "TLOG_IDEMPOTENCY_MISMATCH", "TLOG_PREPARATION_MISMATCH", "TLOG_INVALID_ENTRY":
		return false
	}
	return e.StatusCode == http.StatusRequestTimeout || e.StatusCode == http.StatusTooEarly || e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500 && e.StatusCode < 600
}

// SubmissionState maps a prepared-event submission failure to the durable
// lifecycle state shared by managed coordinators.
func (e *RegistryAPIError) SubmissionState() SubmissionState {
	if e == nil {
		return SubmissionStateRejected
	}
	if e.Cause != nil {
		return SubmissionStateIndeterminate
	}
	if e.API == RegistryAPIV2 {
		return SubmissionStateIndeterminate
	}
	switch e.Code {
	case "TLOG_SUBMISSION_INDETERMINATE":
		return SubmissionStateIndeterminate
	case "TLOG_SUBMISSION_BUSY", "submission_busy":
		return SubmissionStatePending
	case "IDEMPOTENCY_MISMATCH", "TLOG_IDEMPOTENCY_MISMATCH", "TLOG_PREPARATION_MISMATCH", "TLOG_INVALID_ENTRY":
		return SubmissionStateRejected
	}
	if e.RetrySameEntry() {
		return SubmissionStateIndeterminate
	}
	return SubmissionStateRejected
}

// Transient reports whether retrying the registry operation may succeed.
// Prepared-event callers must additionally honor RetrySameEntry so a retry
// never regenerates signed bytes.
func (e *RegistryAPIError) Transient() bool {
	if e != nil && e.API == RegistryAPIV2 {
		return e.Cause != nil || e.StatusCode >= 500 && e.StatusCode < 600 || e.StatusCode == http.StatusRequestTimeout || e.StatusCode == http.StatusTooManyRequests
	}
	return e != nil && (e.RetrySameEntry() || e.SubmissionState() == SubmissionStateSubmitting)
}

func registryJSON[T any](c *HTTPRegistryClient, ctx context.Context, method, path string, in any, headers ...map[string]string) (*T, error) {
	var out T
	if err := c.doJSON(ctx, method, path, in, &out, headers...); err != nil {
		return nil, err
	}
	return &out, nil
}

// doJSON is the unified HTTP helper supporting GET, POST, PUT, DELETE.
func (c *HTTPRegistryClient) doJSON(ctx context.Context, method, path string, in, out any, extraHeaders ...map[string]string) error {
	var body io.Reader
	headers := map[string]string{}
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return NewArgumentError("dnsid: encoding registry request", err)
		}
		body = bytes.NewReader(data)
		headers["Content-Type"] = "application/json"
	}
	for _, extra := range extraHeaders {
		for name, value := range extra {
			headers[name] = value
		}
	}
	response, _, _, err := c.doRequest(ctx, method, path, body, headers)
	if err != nil {
		return err
	}
	if out != nil && len(response) > 0 {
		if err := json.Unmarshal(response, out); err != nil {
			return NewParseError("dnsid: parsing registry response", err)
		}
	}
	return nil
}

func (c *HTTPRegistryClient) doRequest(ctx context.Context, method, path string, body io.Reader, headers map[string]string) ([]byte, http.Header, int, error) {
	if c == nil || c.client == nil || c.baseURL == "" {
		return nil, nil, 0, NewArgumentError("dnsid: nil RegistryClient", nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+c.api.prefix()+path, body)
	if err != nil {
		return nil, nil, 0, NewArgumentError("dnsid: constructing registry request", err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	if c.api == RegistryAPIV2 && c.token == "" && !isLoopbackHost(req.URL.Hostname()) {
		return nil, nil, 0, NewArgumentError("dnsid: v2 requires a bearer token outside explicitly configured loopback", nil)
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		if !c.plaintextAllowed(req.URL) {
			return nil, nil, 0, NewArgumentError("dnsid: refusing to send bearer token over plaintext HTTP (use WithInsecureHTTP for local testing)", nil)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	client := *c.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) && isLoopbackHost(req.URL.Hostname()) {
			err = fmt.Errorf("no registry at %s; run `dnsid local up` or set DNSID_REGISTRY_URL: %w", req.URL.Host, err)
		}
		return nil, nil, 0, &RegistryAPIError{API: c.api, Cause: err}
	}
	defer resp.Body.Close()
	response, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, resp.StatusCode, &RegistryAPIError{API: c.api, StatusCode: resp.StatusCode, Cause: err}
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return response, resp.Header, resp.StatusCode, nil
	}
	apiErr := &RegistryAPIError{API: c.api, StatusCode: resp.StatusCode}
	var errorResponse struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(response, &errorResponse) == nil {
		apiErr.Code = errorResponse.Error
		apiErr.Message = errorResponse.Message
	}
	return nil, resp.Header, resp.StatusCode, apiErr
}

// PublishClientControlledRecord signs registry-prepared canonical TXT content
// when the client controls the accountable-entity key.
func (m *IdentityManager) PublishClientControlledRecord(ctx context.Context, client RegistryClientControlledPublisher) (*PublishedRecord, error) {
	if target, ok := client.(interface{ RegistryTarget() RegistryConfig }); ok && target.RegistryTarget().API == RegistryAPIV2 {
		return nil, &UnsupportedRegistry{API: RegistryAPIV2, Operation: "PublishClientControlledRecord"}
	}
	if client == nil {
		return nil, NewArgumentError("dnsid: nil RegistryClient", nil)
	}
	if err := m.requireLocalIdentity(); err != nil {
		return nil, err
	}
	registration, err := client.GetRegistration(ctx, m.identity.Domain)
	if err != nil {
		return nil, err
	}
	if registration == nil {
		return nil, NewValidationError("dnsid: registry returned nil registration", nil)
	}
	if registration.Domain != m.identity.Domain {
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry returned registration for %q, want %q", registration.Domain, m.identity.Domain), nil)
	}
	if registration.PublicationAuthority != PublicationAuthorityClient {
		return nil, NewValidationError("dnsid: registry does not grant client publication authority", nil)
	}
	return m.publishClientControlledRecord(ctx, client)
}

func (m *IdentityManager) publishClientControlledRecord(ctx context.Context, client RegistryPublisher) (*PublishedRecord, error) {
	expected, err := m.BuildUnsignedTXTRecord()
	if err != nil {
		return nil, err
	}
	signingKeys := m.entityKeys
	signingKid, err := activeSigningKid(signingKeys)
	if err != nil {
		return nil, err
	}

	canonicalResponse, err := client.CanonicalRecordContent(ctx, m.identity.Domain, signingKid)
	if err != nil {
		return nil, err
	}
	if canonicalResponse == nil {
		return nil, NewValidationError("dnsid: registry returned nil canonical content", nil)
	}
	if canonicalResponse.SigningKid != signingKid {
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry canonical content targets signing kid %q, want %q", canonicalResponse.SigningKid, signingKid), nil)
	}
	registryRecord, err := ParseUnsignedCanonical(canonicalResponse.Canonical)
	if err != nil {
		return nil, err
	}
	if err := registryRecord.validateUnsigned(m.identity.Domain); err != nil {
		return nil, err
	}
	if registryRecord.Version != expected.Version {
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry canonical content uses unexpected DNSid version %q", registryRecord.Version), nil)
	}
	if string(registryRecord.KnownTagsCanonical()) != string(expected.KnownTagsCanonical()) {
		return nil, NewValidationError("dnsid: registry canonical content does not match local unsigned DNSid record", nil)
	}

	sig, err := signingKeys.Sign([]byte(canonicalResponse.Canonical))
	if err != nil {
		return nil, fmt.Errorf("dnsid: registry record signing failed: %w", err)
	}
	if sig == nil {
		return nil, NewArgumentError("dnsid: entity KeyProvider returned no signature", nil)
	}
	if sig.Kid != signingKid {
		return nil, NewValidationError(fmt.Sprintf("dnsid: key provider signed with kid %q, want %q", sig.Kid, signingKid), nil)
	}
	if !sig.Alg.Valid() {
		return nil, NewValidationError(fmt.Sprintf("dnsid: unsupported JOSE alg %q", sig.Alg), nil)
	}
	keyAlg, ok := jwkAlg(signingKeys.JWK(signingKid))
	if !ok || keyAlg != sig.Alg {
		return nil, NewValidationError(fmt.Sprintf("dnsid: draft 01 signature alg %q does not match record-signing key alg %q", sig.Alg, keyAlg), nil)
	}
	encoded, err := encodeRecordSignatureForProfile(expected.Version, sig.Alg, sig.Signature)
	if err != nil {
		return nil, err
	}
	return client.PublishSignature(ctx, m.identity.Domain, encoded)
}

// RegistryWorkflowError reports a terminal or interrupted registry workflow.
type RegistryWorkflowError struct {
	Registration *AgentRegistration
	Status       string
	Cause        error
}

// Error implements error, naming the terminal workflow status when the
// registration is available.
func (e *RegistryWorkflowError) Error() string {
	if e == nil {
		return "dnsid: registry workflow failed"
	}
	if e.Cause != nil {
		return "dnsid: registry workflow interrupted: " + e.Cause.Error()
	}
	status := e.Status
	if status == "" {
		status = registryWorkflowStatus(e.Registration)
	}
	if status != "" {
		return fmt.Sprintf("dnsid: registry workflow reached terminal status %q", status)
	}
	return "dnsid: registry workflow failed"
}

// Unwrap returns the cancellation or timeout that interrupted the workflow.
func (e *RegistryWorkflowError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (m *IdentityManager) verifyPublicationKey(ctx context.Context, verified *VerifiedDomain) error {
	expected, err := (&JWK{key: m.keys.JWK()}).Thumbprint()
	if err != nil {
		return err
	}
	key, err := verified.KeySet().CurrentOperationalSigningKey(verified.Record().Version)
	if err != nil {
		return err
	}
	current, err := key.Thumbprint()
	if err != nil || current == expected {
		return err
	}
	reader := verified.LogReader()
	if reader == nil {
		return NewValidationError("dnsid: publication has no verified key successor", nil)
	}
	events, err := reader.RebuildHistory(ctx, verified.Domain())
	if err != nil {
		return err
	}
	snapshot, err := dnsidlog.NewDomainLog(verified.Domain(), events).SnapshotAt(time.Now())
	if err != nil || snapshot.HistoricalState != dnsidlog.AgentStateActive || snapshot.ActiveKeyThumbprint != current {
		return NewValidationError("dnsid: publication key does not match verified lifecycle history", err)
	}
	for _, event := range snapshot.Events {
		if event.Type == dnsidlog.LogEventIssuance && event.InitialOperationalThumbprint == expected || event.Type == dnsidlog.LogEventKeyRotation && event.NewOperationalThumbprint == expected {
			return nil
		}
	}
	return NewValidationError("dnsid: published key is not the expected key or its verified successor", nil)
}

func registryWorkflowStatus(registration *AgentRegistration) string {
	if registration == nil {
		return ""
	}
	return registration.RegistryStatus
}

// AwaitRegistryManagedPublication waits for registry-managed DNS publication,
// then verifies the record observed through DNS. Required log authorization,
// such as C2SP ISSUANCE consent, must be completed before or concurrently with
// this wait through the bound log package.
func (m *IdentityManager) AwaitRegistryManagedPublication(ctx context.Context, client RegistryRegistrationReader, opts *WaitForStatusOptions) (*PublishedRecord, error) {
	if client == nil {
		return nil, NewArgumentError("dnsid: nil RegistryClient", nil)
	}
	if err := m.requireLocalIdentity(); err != nil {
		return nil, err
	}
	interval := time.Second
	if opts != nil && opts.PollInterval > 0 {
		interval = opts.PollInterval
	}
	if opts != nil && opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	profile := m.identity.PublishProfile
	if profile == "" {
		profile = DefaultPublishProfile
	}
	expected := PublicationConfig{PublishProfile: profile, GovernanceID: m.identity.GovernanceID, EntityKeyURL: m.identity.EntityKeyURL, KeyURL: m.identity.KeyURL, LogRef: m.identity.LogRef, StatusURL: m.identity.StatusURL, CapabilitiesURL: m.identity.CapabilitiesURL, MaxKeyAge: string(m.identity.MaxKeyAge)}
	var original *AgentRegistration
	var registration *AgentRegistration
	for {
		var err error
		registration, err = client.GetRegistration(ctx, m.identity.Domain)
		if err != nil {
			return nil, registryWorkflowCallError(ctx, err, registration)
		}
		if registration == nil {
			return nil, NewValidationError("dnsid: registry returned nil registration", nil)
		}
		if registration.Domain != m.identity.Domain {
			return nil, NewValidationError(fmt.Sprintf("dnsid: registry returned registration for %q, want %q", registration.Domain, m.identity.Domain), nil)
		}
		if registration.PublicationAuthority != PublicationAuthorityRegistry {
			return nil, NewValidationError("dnsid: registry does not have publication authority", nil)
		}
		status := registryWorkflowStatus(registration)
		switch strings.ToUpper(status) {
		case RegistryStatusRejected, RegistryStatusCancelled, RegistryStatusError, RegistryStatusFailed, string(AgentStateRetired), string(AgentStateRevoked):
			return nil, &RegistryWorkflowError{Registration: registration}
		}
		if registration.RegistryAPI == "" {
			copy := *registration
			copy.RegistryAPI = RegistryAPIV1
			registration = &copy
		}
		target := RegistryConfig{RegistryURL: registration.RegistryURL, API: registration.RegistryAPI}
		if err := target.Validate(); err != nil {
			return nil, err
		}
		if registration.ID == "" || registration.PublicationConfig != expected {
			return nil, NewValidationError("dnsid: publication detail does not match the original identity configuration", nil)
		}
		if original == nil {
			snapshot := *registration
			original = &snapshot
		} else if registration.ID != original.ID || registration.RegistryURL != original.RegistryURL || registration.RegistryAPI != original.RegistryAPI {
			return nil, NewValidationError("dnsid: registration instance or management target changed during publication", nil)
		}
		if (strings.EqualFold(status, RegistryStatusReady) || status == string(AgentStateActive)) && registration.DNSPublished {
			goto published
		}
		select {
		case <-ctx.Done():
			return nil, &RegistryWorkflowError{Registration: registration, Cause: ctx.Err()}
		case <-time.After(interval):
		}
	}

published:
	m.EvictDomain(m.identity.Domain)
	// Publication confirmation is control-plane: full protocol verification
	// without counterparty acceptance. Public VerifyDomain(localDomain) still
	// enforces the configured policy.
	verified, err := m.verifyDomain(ctx, m.identity.Domain, VerifyDomainOpts{}, false, false)
	if err != nil {
		return nil, err
	}
	record := verified.Record()
	if record == nil {
		return nil, NewValidationError("dnsid: verified publication has no TXT record", nil)
	}
	expectedProfile := m.identity.PublishProfile
	if expectedProfile == "" {
		expectedProfile = DefaultPublishProfile
	}
	if record.Version != expectedProfile {
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry published unexpected DNSid version %q, want %q", record.Version, expectedProfile), nil)
	}
	if record.GovernanceID != expected.GovernanceID || record.EntityKeyURI != expected.EntityKeyURL || record.KeyURI != expected.KeyURL || record.LogRef != expected.LogRef || record.StatusURI != expected.StatusURL || record.Capabilities != expected.CapabilitiesURL || record.KeyAge != expected.MaxKeyAge {
		return nil, NewValidationError("dnsid: published DNSid record does not match the saved publication configuration", nil)
	}
	if err := m.verifyPublicationKey(ctx, verified); err != nil {
		return nil, err
	}
	return &PublishedRecord{
		Domain:            verified.Domain(),
		OwnerName:         "_dnsid." + verified.Domain(),
		TXTRecord:         record.Serialize(),
		TTL:               int(verified.DNSTTL() / time.Second),
		PublicationStatus: registryWorkflowStatus(registration),
		ProtocolStatus:    verified.Status(),
		Raw:               registration.Raw,
	}, nil
}
