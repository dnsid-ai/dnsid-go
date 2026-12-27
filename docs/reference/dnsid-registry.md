---
title: "Go: dnsid — registry client"
description: "HTTPRegistryClient, publication workflows, and registry request/response types."
---

> Generated from the Go source by scripts/gen-docs.sh — do not edit; run it to regenerate.
> Canonical deep reference: [pkg.go.dev/github.com/dnsid-ai/dnsid-go](https://pkg.go.dev/github.com/dnsid-ai/dnsid-go).
> Guides and account setup: [https://docs.dnsid.ai](https://docs.dnsid.ai).

Part of the root package `github.com/dnsid-ai/dnsid-go` — see [Core: IdentityManager](https://docs.dnsid.ai/reference/go/dnsid) for the package overview.

<a name="IsEKDelegationPending"></a>
## func [IsEKDelegationPending](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1097>)

```go
func IsEKDelegationPending(err error) bool
```

IsEKDelegationPending reports whether err is CheckEKDelegation's 409: the CNAME has not been observed as required yet. Callers that wait for the CNAME keep polling on it; the error message carries the server's reason.

<a name="AgentDetail"></a>
## type [AgentDetail](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L249-L276>)

AgentDetail matches the OpenAPI AgentDetail schema.

```go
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
```

<a name="WaitForRegistryStatus"></a>
### func [WaitForRegistryStatus](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1493>)

```go
func WaitForRegistryStatus(ctx context.Context, client RegistryStatusReader, fqdn string, targetStatuses []string, opts *WaitForStatusOptions) (*AgentDetail, error)
```

WaitForRegistryStatus polls client until the agent at fqdn reaches one of targetStatuses \(compared case\-insensitively\) and returns that AgentDetail. It returns an error when a terminal registry status is reached first, when polling fails, or when ctx \(bounded by opts.Timeout, if set\) is done. A nil opts polls every second with no timeout beyond ctx's own.

<a name="AgentEvent"></a>
## type [AgentEvent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L361-L368>)

AgentEvent matches the OpenAPI AgentEvent schema.

```go
type AgentEvent struct {
    ID        string         `json:"id"`
    AgentID   string         `json:"agent_id"`
    EventType string         `json:"event_type"`
    CreatedAt time.Time      `json:"created_at"`
    ActorID   *string        `json:"actor_id,omitempty"`
    Details   map[string]any `json:"details,omitempty"`
}
```

<a name="AgentListItem"></a>
## type [AgentListItem](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L224-L232>)

AgentListItem matches the OpenAPI Agent schema.

```go
type AgentListItem struct {
    ID            string    `json:"id"`
    Domain        string    `json:"domain"`
    DomainDisplay string    `json:"domain_display"`
    Environment   string    `json:"environment"`
    Status        string    `json:"status"`
    CreatedAt     time.Time `json:"created_at"`
    UpdatedAt     time.Time `json:"updated_at"`
}
```

<a name="AgentListResponse"></a>
## type [AgentListResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L235-L238>)

AgentListResponse matches the OpenAPI AgentListResponse schema.

```go
type AgentListResponse struct {
    Agents     []AgentListItem `json:"agents"`
    NextCursor string          `json:"next_cursor,omitempty"`
}
```

<a name="AgentRegistration"></a>
## type [AgentRegistration](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L123-L138>)

AgentRegistration is normalized registry workflow state for a local identity.

```go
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
```

<a name="AgentRegistrationInput"></a>
## type [AgentRegistrationInput](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L97-L109>)

AgentRegistrationInput is input for registering a local identity with a registry.

```go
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
```

<a name="CanonicalRecordContentResponse"></a>
## type [CanonicalRecordContentResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L44-L48>)

CanonicalRecordContentResponse is registry\-prepared unsigned canonical TXT content.

```go
type CanonicalRecordContentResponse struct {
    Canonical  string          `json:"canonical"`
    SigningKid string          `json:"signingKid"`
    Raw        json.RawMessage `json:"raw,omitempty"`
}
```

<a name="CreateAgentRequest"></a>
## type [CreateAgentRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L154-L167>)

CreateAgentRequest matches the OpenAPI CreateAgentRequest schema.

```go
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
```

<a name="CreateAgentResponse"></a>
## type [CreateAgentResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L170-L182>)

CreateAgentResponse matches the OpenAPI CreateAgentResponse schema.

```go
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
```

<a name="EventListOptions"></a>
## type [EventListOptions](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L420-L423>)

EventListOptions contains optional parameters for GetAgentEvents.

```go
type EventListOptions struct {
    Limit  int
    Cursor string
}
```

<a name="EventListResponse"></a>
## type [EventListResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L371-L374>)

EventListResponse matches the OpenAPI EventListResponse schema.

```go
type EventListResponse struct {
    Events     []AgentEvent `json:"events"`
    NextCursor *string      `json:"next_cursor,omitempty"`
}
```

<a name="HTTPRegistryClient"></a>
## type [HTTPRegistryClient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L513-L520>)

HTTPRegistryClient implements registry management transport. The default is the original /api/v1 contract; WithRegistryAPI selects the alternate /v2 contract.

```go
type HTTPRegistryClient struct {
    // contains filtered or unexported fields
}
```

<a name="NewRegistryClient"></a>
### func [NewRegistryClient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L576>)

```go
func NewRegistryClient(baseURL string, transportConfig ...TransportConfig) (*HTTPRegistryClient, error)
```

NewRegistryClient creates an HTTP registry client for baseURL. An empty baseURL means DefaultRegistryURL \(the local registry\). HTTPS is required except on loopback hosts.

<a name="NewRegistryClientWithOptions"></a>
### func [NewRegistryClientWithOptions](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L589>)

```go
func NewRegistryClientWithOptions(baseURL string, opts ...RegistryClientOption) (*HTTPRegistryClient, error)
```

NewRegistryClientWithOptions creates an HTTP registry client with functional options. URL rules follow NewRegistryClient.

<a name="HTTPRegistryClient.API"></a>
### func \(\*HTTPRegistryClient\) [API](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L41>)

```go
func (c *HTTPRegistryClient) API() RegistryAPI
```

API returns the selected management contract.

<a name="HTTPRegistryClient.CancelAgent"></a>
### func \(\*HTTPRegistryClient\) [CancelAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1188>)

```go
func (c *HTTPRegistryClient) CancelAgent(ctx context.Context, fqdn string, agentID ...string) (*LifecycleResponse, error)
```

CancelAgent cancels a registration before issuance. V2 requires exactly one saved stream ID; v1 retains its existing call without an ID.

<a name="HTTPRegistryClient.CanonicalRecordContent"></a>
### func \(\*HTTPRegistryClient\) [CanonicalRecordContent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L649>)

```go
func (c *HTTPRegistryClient) CanonicalRecordContent(ctx context.Context, domain, signingKid string) (*CanonicalRecordContentResponse, error)
```

CanonicalRecordContent fetches the registry\-prepared unsigned canonical TXT content for domain, targeted at the given record\-signing kid.

<a name="HTTPRegistryClient.CheckEKDelegation"></a>
### func \(\*HTTPRegistryClient\) [CheckEKDelegation](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1087>)

```go
func (c *HTTPRegistryClient) CheckEKDelegation(ctx context.Context) (*OrganizationOnboardingResponse, error)
```

CheckEKDelegation re\-probes the dnsid.\<governance domain\> CNAME \(org admin only\) and returns the refreshed onboarding state. While the CNAME is not satisfied the server answers 409 with a reason such as cname\_missing or cname\_mismatch; IsEKDelegationPending reports that case.

<a name="HTTPRegistryClient.ConfirmReady"></a>
### func \(\*HTTPRegistryClient\) [ConfirmReady](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1238>)

```go
func (c *HTTPRegistryClient) ConfirmReady(ctx context.Context, fqdn string) (*LifecycleResponse, error)
```

ConfirmReady confirms the agent at fqdn is ready to go live. It is an alias for VerifyAgent.

<a name="HTTPRegistryClient.CreateAgent"></a>
### func \(\*HTTPRegistryClient\) [CreateAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L690>)

```go
func (c *HTTPRegistryClient) CreateAgent(ctx context.Context, req *CreateAgentRequest) (*CreateAgentResponse, error)
```

CreateAgent performs ordinary registration without automatic retries. The registry resolves hosting; no legacy defaults are injected. Use CreateLiveAgent for managed Live registration.

<a name="HTTPRegistryClient.CreateAgentWithIdempotencyKey"></a>
### func \(\*HTTPRegistryClient\) [CreateAgentWithIdempotencyKey](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L697>)

```go
func (c *HTTPRegistryClient) CreateAgentWithIdempotencyKey(ctx context.Context, req *CreateAgentRequest, idempotencyKey string) (*CreateAgentResponse, error)
```

CreateAgentWithIdempotencyKey creates an ordinary registration without automatic retries. V1 accepts HTTP 201; retry with the same request and non\-empty key on the original registry. V2 requires an explicit domain and an empty key, and accepts HTTP 201 or a pre\-issuance HTTP 200 replay.

<a name="HTTPRegistryClient.CreateLiveAgent"></a>
### func \(\*HTTPRegistryClient\) [CreateLiveAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L800>)

```go
func (c *HTTPRegistryClient) CreateLiveAgent(ctx context.Context, req *LiveAgentRegistrationInput, idempotencyKey string) (*LiveProvisioningResponse, error)
```

CreateLiveAgent creates a managed Live identity \(201/202\) or validates named convergence \(200\). Pass "" for a single attempt without a replay key. For retries reuse the original key and request. Never bind a rejected response.

<a name="HTTPRegistryClient.GetAgentEvents"></a>
### func \(\*HTTPRegistryClient\) [GetAgentEvents](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1145>)

```go
func (c *HTTPRegistryClient) GetAgentEvents(ctx context.Context, fqdn string, opts *EventListOptions) (*EventListResponse, error)
```

GetAgentEvents lists registry audit events for the agent at fqdn. A nil opts requests the first page with the server's default limit.

<a name="HTTPRegistryClient.GetAgentStatus"></a>
### func \(\*HTTPRegistryClient\) [GetAgentStatus](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L933>)

```go
func (c *HTTPRegistryClient) GetAgentStatus(ctx context.Context, fqdn string) (*AgentDetail, error)
```

GetAgentStatus returns the registry's detailed view of the agent at fqdn, including workflow status, DNS publication state, and any workflow error.

<a name="HTTPRegistryClient.GetGovernanceDomainVerification"></a>
### func \(\*HTTPRegistryClient\) [GetGovernanceDomainVerification](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1063>)

```go
func (c *HTTPRegistryClient) GetGovernanceDomainVerification(ctx context.Context) (*OrganizationGovernanceDomainVerification, error)
```

GetGovernanceDomainVerification reads the governance domain's TXT verification state live from the identity provider without restarting verification. It is the repeatable TXT check and is safe to poll: the identity provider keeps checking DNS on its own after SetGovernanceDomain. The server answers 409 when no governance domain is selected.

<a name="HTTPRegistryClient.GetIdentityRecord"></a>
### func \(\*HTTPRegistryClient\) [GetIdentityRecord](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1430>)

```go
func (c *HTTPRegistryClient) GetIdentityRecord(ctx context.Context, fqdn string, req *IdentityRecordRequest) (*IdentityRecordResponse, error)
```

GetIdentityRecord fetches the registry\-prepared canonical identity record content for fqdn, targeted at the signing kid named in req.

<a name="HTTPRegistryClient.GetOrganizationOnboarding"></a>
### func \(\*HTTPRegistryClient\) [GetOrganizationOnboarding](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1029>)

```go
func (c *HTTPRegistryClient) GetOrganizationOnboarding(ctx context.Context) (*OrganizationOnboardingResponse, error)
```

GetOrganizationOnboarding reads the authenticated organization's onboarding state using the client transport and caller deadline. It never falls back to anonymous access or creates an agent.

<a name="HTTPRegistryClient.GetRegistration"></a>
### func \(\*HTTPRegistryClient\) [GetRegistration](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1106>)

```go
func (c *HTTPRegistryClient) GetRegistration(ctx context.Context, fqdn string) (*AgentRegistration, error)
```

GetRegistration returns normalized registry workflow state for fqdn, mapping the registry's managed mode \("self" or "dnsid"\) to a PublicationAuthority. It returns a \*ValidationError for unknown managed modes.

<a name="HTTPRegistryClient.ListAgents"></a>
### func \(\*HTTPRegistryClient\) [ListAgents](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L907>)

```go
func (c *HTTPRegistryClient) ListAgents(ctx context.Context, opts *ListAgentsOptions) (*AgentListResponse, error)
```

ListAgents lists registrations. A nil opts requests the first page with the server's default limit; use the response's NextCursor to page. V2 defaults to registrations that have not ended; IDs are stream IDs. A short v2 page may still have NextCursor; continue until it is empty. V2 leaves Environment and UpdatedAt unset because its contract has neither field.

<a name="HTTPRegistryClient.ListExpiringAgents"></a>
### func \(\*HTTPRegistryClient\) [ListExpiringAgents](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1447>)

```go
func (c *HTTPRegistryClient) ListExpiringAgents(ctx context.Context) (*OperationsAgentListResponse, error)
```

ListExpiringAgents lists agents whose identity records are approaching expiry.

<a name="HTTPRegistryClient.ListFlaggedAgents"></a>
### func \(\*HTTPRegistryClient\) [ListFlaggedAgents](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1456>)

```go
func (c *HTTPRegistryClient) ListFlaggedAgents(ctx context.Context) (*OperationsAgentListResponse, error)
```

ListFlaggedAgents lists agents the registry has flagged for operator attention.

<a name="HTTPRegistryClient.ListPendingAgents"></a>
### func \(\*HTTPRegistryClient\) [ListPendingAgents](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1465>)

```go
func (c *HTTPRegistryClient) ListPendingAgents(ctx context.Context) (*OperationsAgentListResponse, error)
```

ListPendingAgents lists agents whose registration workflows have not yet completed.

<a name="HTTPRegistryClient.PrepareIssuance"></a>
### func \(\*HTTPRegistryClient\) [PrepareIssuance](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1363>)

```go
func (c *HTTPRegistryClient) PrepareIssuance(ctx context.Context, fqdn, idempotencyKey string) (*PreparedRegistryEvent, error)
```

PrepareIssuance asks the registry to prepare a transparency\-log ISSUANCE event for fqdn. The returned entry bytes are untrusted: parse and validate them against a strict parse of the entry's signed lr before signing. On v1, the idempotency key must be 1 to 200 bytes without surrounding whitespace and retries reuse it. V2 accepts an empty key as omission and ignores any supplied key without validating or sending it. Managed coordinators retain their existing IdempotencyKey and exact signed bytes on both APIs.

<a name="HTTPRegistryClient.PrepareKeyRotation"></a>
### func \(\*HTTPRegistryClient\) [PrepareKeyRotation](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1380>)

```go
func (c *HTTPRegistryClient) PrepareKeyRotation(ctx context.Context, fqdn string, req *KeyRotationPreparationRequest, idempotencyKey string) (*PreparedRegistryEvent, error)
```

PrepareKeyRotation prepares untrusted rotation bytes with the selected API. Parse and validate them against the saved stream before signing. V1 reserves the predecessor with a valid idempotency key; v2 reserves nothing and ignores the key without validation or transmission. Pass an empty key to omit it on v2. Managed rotation retains its existing IdempotencyKey and saved bytes.

<a name="HTTPRegistryClient.PublishSignature"></a>
### func \(\*HTTPRegistryClient\) [PublishSignature](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L662>)

```go
func (c *HTTPRegistryClient) PublishSignature(ctx context.Context, domain, sig string) (*PublishedRecord, error)
```

PublishSignature submits an encoded record signature for domain and returns the resulting publication state as a PublishedRecord.

<a name="HTTPRegistryClient.RegisterAgent"></a>
### func \(\*HTTPRegistryClient\) [RegisterAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registration.go#L53>)

```go
func (c *HTTPRegistryClient) RegisterAgent(ctx context.Context, input *AgentRegistrationInput, idempotencyKey string) (*AgentRegistration, error)
```

RegisterAgent creates an identity and reads publication authority from management detail. The optional key is transport metadata for the original registry; RegistryAPIV2 requires it empty and permits anonymous loopback use. Creation facts survive a failed detail read in RegistrationError.

<a name="HTTPRegistryClient.RegistryTarget"></a>
### func \(\*HTTPRegistryClient\) [RegistryTarget](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L45>)

```go
func (c *HTTPRegistryClient) RegistryTarget() RegistryConfig
```

RegistryTarget returns the canonical URL and resolved management contract. Credentials are deliberately excluded.

<a name="HTTPRegistryClient.RejectAgent"></a>
### func \(\*HTTPRegistryClient\) [RejectAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1220>)

```go
func (c *HTTPRegistryClient) RejectAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error)
```

RejectAgent marks the registration workflow for fqdn as rejected.

<a name="HTTPRegistryClient.RestartGovernanceDomainVerification"></a>
### func \(\*HTTPRegistryClient\) [RestartGovernanceDomainVerification](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1076>)

```go
func (c *HTTPRegistryClient) RestartGovernanceDomainVerification(ctx context.Context) (*OrganizationOnboardingResponse, error)
```

RestartGovernanceDomainVerification starts or restarts the identity provider's TXT verification \(org admin only, rate limited\) and returns the refreshed onboarding state. The TXT token may change, so publish the new GI.TXTRecord afterwards. It is an explicit admin action, for example after the state becomes "failed"; do not call it to re\-check a pending proof: poll GetGovernanceDomainVerification instead.

<a name="HTTPRegistryClient.RetireAgent"></a>
### func \(\*HTTPRegistryClient\) [RetireAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1179>)

```go
func (c *HTTPRegistryClient) RetireAgent(ctx context.Context, fqdn string, req *RetireAgentRequest) (*LifecycleResponse, error)
```

RetireAgent retires the saved immutable agent identity.

<a name="HTTPRegistryClient.RevokeAgent"></a>
### func \(\*HTTPRegistryClient\) [RevokeAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1168>)

```go
func (c *HTTPRegistryClient) RevokeAgent(ctx context.Context, fqdn string, req *RevokeAgentRequest) (*LifecycleResponse, error)
```

RevokeAgent revokes the immutable agent identity at fqdn with the supplied reason. Revocation is a terminal lifecycle transition whose persistence and transparency\-log append are owned by the registry.

<a name="HTTPRegistryClient.SetAuthToken"></a>
### func \(\*HTTPRegistryClient\) [SetAuthToken](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L562>)

```go
func (c *HTTPRegistryClient) SetAuthToken(token string) error
```

SetAuthToken updates the Bearer token on an existing client \(e.g. after refresh\). It returns an error if the client is configured for plaintext HTTP on a non\-loopback host without WithInsecureHTTP.

<a name="HTTPRegistryClient.SetGovernanceDomain"></a>
### func \(\*HTTPRegistryClient\) [SetGovernanceDomain](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1045>)

```go
func (c *HTTPRegistryClient) SetGovernanceDomain(ctx context.Context, domain string) (*OrganizationOnboardingResponse, error)
```

SetGovernanceDomain selects the authenticated organization's governance domain \(org admin only\) and returns the refreshed onboarding state, whose GI carries the TXT record to publish. Re\-sending the current domain is a no\-op while its association is valid. The server refuses a change once a Live\-tier name is anchored to the current domain.

<a name="HTTPRegistryClient.SubmitPreparedEvent"></a>
### func \(\*HTTPRegistryClient\) [SubmitPreparedEvent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1408>)

```go
func (c *HTTPRegistryClient) SubmitPreparedEvent(ctx context.Context, fqdn string, entryBytes []byte, idempotencyKey string, search SubmissionSearch) (*SubmissionResult, error)
```

SubmitPreparedEvent submits exact signed bytes. For v2 it reads the registration first and sends only bytes the server has not taken; search, which may be nil, resolves bytes that a later entry or registration passed. V1 requires a valid idempotency key; v2 accepts an empty key as omission and ignores supplied keys without validating or sending them. Managed workflows retain their existing IdempotencyKey and exact bytes on both APIs.

<a name="HTTPRegistryClient.SubmitSignature"></a>
### func \(\*HTTPRegistryClient\) [SubmitSignature](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1438>)

```go
func (c *HTTPRegistryClient) SubmitSignature(ctx context.Context, fqdn string, req *SignatureRequest) (*SignatureResponse, error)
```

SubmitSignature posts a signature through the legacy self\-managed identity\-record endpoint.

<a name="HTTPRegistryClient.UnregisterAgent"></a>
### func \(\*HTTPRegistryClient\) [UnregisterAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L890>)

```go
func (c *HTTPRegistryClient) UnregisterAgent(ctx context.Context, fqdn string) error
```

UnregisterAgent removes the agent at fqdn. It is best\-effort for registry compatibility: an already\-absent agent or a registry without DELETE support is treated as a successful no\-op.

<a name="HTTPRegistryClient.VerifyAgent"></a>
### func \(\*HTTPRegistryClient\) [VerifyAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1229>)

```go
func (c *HTTPRegistryClient) VerifyAgent(ctx context.Context, fqdn string) (*LifecycleResponse, error)
```

VerifyAgent asks the registry to run its verification step for fqdn and advance the registration workflow.

<a name="HTTPRegistryClient.VerifyDomainRemote"></a>
### func \(\*HTTPRegistryClient\) [VerifyDomainRemote](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1475>)

```go
func (c *HTTPRegistryClient) VerifyDomainRemote(ctx context.Context, req *VerifyDomainRequest) (*VerifyDomainResponse, error)
```

VerifyDomainRemote asks the registry to check a domain's DNSid state from its vantage point. It complements, but does not replace, local IdentityManager.VerifyDomain verification.

<a name="HTTPRegistryClient.WaitForStatus"></a>
### func \(\*HTTPRegistryClient\) [WaitForStatus](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1484>)

```go
func (c *HTTPRegistryClient) WaitForStatus(ctx context.Context, fqdn string, targetStatuses []string, opts *WaitForStatusOptions) (*AgentDetail, error)
```

WaitForStatus polls the registry until the agent at fqdn reaches one of targetStatuses. It is shorthand for WaitForRegistryStatus with this client.

<a name="IdentityRecordRequest"></a>
## type [IdentityRecordRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L279-L281>)

IdentityRecordRequest matches the OpenAPI IdentityRecordRequest schema.

```go
type IdentityRecordRequest struct {
    SigningKid string `json:"signingKid"`
}
```

<a name="IdentityRecordResponse"></a>
## type [IdentityRecordResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L284-L290>)

IdentityRecordResponse matches the OpenAPI IdentityRecordResponse schema.

```go
type IdentityRecordResponse struct {
    FQDN             string            `json:"fqdn"`
    CanonicalContent string            `json:"canonicalContent"`
    SigningKid       string            `json:"signingKid"`
    ExpiresAt        string            `json:"expiresAt"`
    Tags             map[string]string `json:"tags"`
}
```

<a name="KeyRotationPreparationRequest"></a>
## type [KeyRotationPreparationRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L51-L54>)

KeyRotationPreparationRequest requests a prepared operational\-key rotation.

```go
type KeyRotationPreparationRequest struct {
    PreviousKeyID string `json:"previous_key_id"`
    PublicKey     any    `json:"public_key"`
}
```

<a name="LifecycleResponse"></a>
## type [LifecycleResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L354-L358>)

LifecycleResponse matches the OpenAPI LifecycleResponse schema.

```go
type LifecycleResponse struct {
    ID         string `json:"id"`
    Status     string `json:"status"`
    StatusNote string `json:"status_note,omitempty"`
}
```

<a name="ListAgentsOptions"></a>
## type [ListAgentsOptions](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L414-L417>)

ListAgentsOptions contains optional parameters for ListAgents.

```go
type ListAgentsOptions struct {
    Limit  int
    Cursor string
}
```

<a name="LiveAgentRegistrationInput"></a>
## type [LiveAgentRegistrationInput](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L187-L193>)

LiveAgentRegistrationInput is the caller\-controlled input for managed Live registration. The client supplies the fixed tier, managed, and environment fields on the wire.

```go
type LiveAgentRegistrationInput struct {
    Name string `json:"name,omitempty"`
    // PublicKey must be one public OKP/Ed25519 signing JWK with alg=EdDSA.
    PublicKey       any    `json:"public_key"`
    Environment     string `json:"environment,omitempty"`
    CapabilitiesURL string `json:"capabilities_url,omitempty"`
}
```

<a name="LiveProvisioningResponse"></a>
## type [LiveProvisioningResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L198-L208>)

LiveProvisioningResponse identifies a new or existing managed Live identity. Domain can be absent before assignment. RequestID is empty on named convergence without a key echo.

```go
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
```

<a name="OperationsAgent"></a>
## type [OperationsAgent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L377-L388>)

OperationsAgent matches the OpenAPI OperationsAgent schema.

```go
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
```

<a name="OperationsAgentListResponse"></a>
## type [OperationsAgentListResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L391-L393>)

OperationsAgentListResponse matches the OpenAPI OperationsAgentListResponse schema.

```go
type OperationsAgentListResponse struct {
    Agents []OperationsAgent `json:"agents"`
}
```

<a name="OrganizationGovernanceDomainVerification"></a>
## type [OrganizationGovernanceDomainVerification](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L975-L983>)

OrganizationGovernanceDomainVerification is the identity provider's live verification state for the governance domain: the TXT record to publish and whether DNSid's DNS\-proof gate passes. State "verified" alone is not enough; GateAuthorized is the server's verdict.

```go
type OrganizationGovernanceDomainVerification struct {
    Domain               string `json:"domain"`
    State                string `json:"state"`
    VerificationToken    string `json:"verification_token,omitempty"`
    VerificationStrategy string `json:"verification_strategy,omitempty"`
    VerificationPrefix   string `json:"verification_prefix,omitempty"`
    GateAuthorized       bool   `json:"gate_authorized"`
    GateReason           string `json:"gate_reason,omitempty"`
}
```

<a name="OrganizationGovernanceDomainVerification.TXTRecord"></a>
### func \(\*OrganizationGovernanceDomainVerification\) [TXTRecord](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L988>)

```go
func (v *OrganizationGovernanceDomainVerification) TXTRecord() (name, value string, ok bool)
```

TXTRecord returns the owner name and value of the TXT record that proves control of the governance domain. ok is false until the server has issued a verification token.

<a name="OrganizationOnboardingResponse"></a>
## type [OrganizationOnboardingResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L947-L969>)

OrganizationOnboardingResponse contains authenticated account bindings and live proof/delegation readiness, not an entity\-key URL or trust root.

```go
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
    }   `json:"ek"`
    // EKHost and EntityKey are the steps after both proofs; the server
    // completes them and then activates the organization.
    EKHost                   OrganizationOnboardingStep `json:"ek_host"`
    EntityKey                OrganizationOnboardingStep `json:"entity_key"`
    GovernanceDomainEditable bool                       `json:"governance_domain_editable"`
}
```

<a name="OrganizationOnboardingResponse.UnmarshalJSON"></a>
### func \(\*OrganizationOnboardingResponse\) [UnmarshalJSON](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1007>)

```go
func (r *OrganizationOnboardingResponse) UnmarshalJSON(data []byte) error
```

UnmarshalJSON retains required\-field presence while ignoring server extensions.

<a name="OrganizationOnboardingStep"></a>
## type [OrganizationOnboardingStep](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1001-L1004>)

OrganizationOnboardingStep is the state of one server\-completed onboarding step: "done", "pending", or "failed", with a reason when not done.

```go
type OrganizationOnboardingStep struct {
    State  string `json:"state"`
    Reason string `json:"reason,omitempty"`
}
```

<a name="PreparedRegistryEvent"></a>
## type [PreparedRegistryEvent](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L60-L62>)

PreparedRegistryEvent contains only the untrusted exact response bytes from a registry preparation endpoint. Before signing, parse and validate EntryBytes with the selected log binding against the signed lr for issuance or the identity's verified log reference for later events.

```go
type PreparedRegistryEvent struct {
    EntryBytes []byte
}
```

<a name="PublicationAuthority"></a>
## type [PublicationAuthority](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L113>)

PublicationAuthority identifies who controls the accountable\-entity key and signs the DNSid record.

```go
type PublicationAuthority string
```

<a name="PublicationAuthorityClient"></a>PublicationAuthority values: the client holds the entity key and signs the record itself, or the registry does so on the client's behalf.

```go
const (
    PublicationAuthorityClient   PublicationAuthority = "client"
    PublicationAuthorityRegistry PublicationAuthority = "registry"
)
```

<a name="PublicationConfig"></a>
## type [PublicationConfig](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L212-L221>)

PublicationConfig is the authoritative set of profile\-known values the registry uses to construct an agent's unsigned identity record.

```go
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
```

<a name="PublishedRecord"></a>
## type [PublishedRecord](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L141-L149>)

PublishedRecord is the result of a registry TXT publication workflow.

```go
type PublishedRecord struct {
    Domain            string          `json:"domain"`
    OwnerName         string          `json:"ownerName"`
    TXTRecord         string          `json:"txtRecord"`
    TTL               int             `json:"ttl"`
    PublicationStatus string          `json:"publicationStatus"`
    ProtocolStatus    *AgentStatus    `json:"protocolStatus,omitempty"`
    Raw               json.RawMessage `json:"raw,omitempty"`
}
```

<a name="RegistryAPI"></a>
## type [RegistryAPI](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L7>)

RegistryAPI selects a management contract, not public document or log URLs. The zero value selects the original registry.

```go
type RegistryAPI string
```

<a name="RegistryAPIV1"></a>

```go
const (
    // RegistryAPIV1 selects the original /api/v1 management contract.
    RegistryAPIV1 RegistryAPI = "v1"
    // RegistryAPIV2 selects github.com/dnsid-ai/server's /v2 management contract.
    // It implements contract 0.3.0 and has no keyed creation replay.
    RegistryAPIV2 RegistryAPI = "v2"
)
```

<a name="RegistryAPI.Validate"></a>
### func \(RegistryAPI\) [Validate](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L18>)

```go
func (api RegistryAPI) Validate() error
```

Validate rejects unknown management contracts.

<a name="RegistryChainHead"></a>
## type [RegistryChainHead](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L106-L113>)

RegistryChainHead locates the most recently finished lifecycle entry. Its exact\-byte hash can reconcile a management operation; protocol verification still requires the log binding.

```go
type RegistryChainHead struct {
    Type      string `json:"type"`
    EventID   string `json:"event_id"`
    Sequence  uint64 `json:"seq"`
    EntryHash string `json:"entry_hash"`
    Index     uint64 `json:"index"`
    LogRef    string `json:"event_ref"`
}
```

<a name="RegistryClient"></a>
## type [RegistryClient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L461-L492>)

RegistryClient is the full control\-plane client for the DNSid registry API.

```go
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
```

<a name="RegistryClientControlledPublisher"></a>
## type [RegistryClientControlledPublisher](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L439-L442>)

RegistryClientControlledPublisher adds the registration state needed to enforce client publication authority before signing.

```go
type RegistryClientControlledPublisher interface {
    RegistryPublisher
    RegistryRegistrationReader
}
```

<a name="RegistryClientOption"></a>
## type [RegistryClientOption](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L540>)

RegistryClientOption configures an HTTPRegistryClient.

```go
type RegistryClientOption func(*HTTPRegistryClient)
```

<a name="WithAuthToken"></a>
### func [WithAuthToken](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L543>)

```go
func WithAuthToken(token string) RegistryClientOption
```

WithAuthToken sets a Bearer token for authenticated API calls.

<a name="WithInsecureHTTP"></a>
### func [WithInsecureHTTP](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L555>)

```go
func WithInsecureHTTP() RegistryClientOption
```

WithInsecureHTTP allows the client to use plaintext HTTP transport. This is intended only for local development and testing; production callers should always use HTTPS.

<a name="WithRegistryAPI"></a>
### func [WithRegistryAPI](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L36>)

```go
func WithRegistryAPI(api RegistryAPI) RegistryClientOption
```

WithRegistryAPI explicitly selects a management contract. No probing or fallback occurs. Omission preserves the original /api/v1 contract.

<a name="WithRegistryHTTPClient"></a>
### func [WithRegistryHTTPClient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L548>)

```go
func WithRegistryHTTPClient(client *http.Client) RegistryClientOption
```

WithRegistryHTTPClient sets a custom HTTP client for the registry client.

<a name="RegistryPendingEntry"></a>
## type [RegistryPendingEntry](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L98-L101>)

RegistryPendingEntry identifies bytes held by the server for append.

```go
type RegistryPendingEntry struct {
    Sequence  uint64 `json:"seq"`
    EntryHash string `json:"entry_hash"`
}
```

<a name="RegistryPreparedEventClient"></a>
## type [RegistryPreparedEventClient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L450-L458>)

RegistryPreparedEventClient is the capability required for prepared C2SP transparency\-log preparation and submission transport. Implementations and wrappers must retain the resolved, non\-secret management target. Prepared\-event idempotency keys are required on v1. On v2, an empty string represents omission; supplied keys are ignored without validation or transmission. Managed coordinators retain their existing IdempotencyKey on both APIs.

```go
type RegistryPreparedEventClient interface {
    // RegistryTarget identifies the resolved target, including through wrappers.
    RegistryTarget() RegistryConfig
    PrepareIssuance(ctx context.Context, fqdn, idempotencyKey string) (*PreparedRegistryEvent, error)
    PrepareKeyRotation(ctx context.Context, fqdn string, req *KeyRotationPreparationRequest, idempotencyKey string) (*PreparedRegistryEvent, error)
    // SubmitPreparedEvent sends exact signed bytes. For v2 it applies the status
    // rules first; search, which may be nil, resolves bytes a later entry passed.
    SubmitPreparedEvent(ctx context.Context, fqdn string, entryBytes []byte, idempotencyKey string, search SubmissionSearch) (*SubmissionResult, error)
}
```

<a name="RegistryPublisher"></a>
## type [RegistryPublisher](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L432-L435>)

RegistryPublisher is the canonical\-record and signature\-publication capability shared by registry clients.

```go
type RegistryPublisher interface {
    CanonicalRecordContent(ctx context.Context, domain, signingKid string) (*CanonicalRecordContentResponse, error)
    PublishSignature(ctx context.Context, domain, sig string) (*PublishedRecord, error)
}
```

<a name="RegistryRegistrationReader"></a>
## type [RegistryRegistrationReader](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L426-L428>)

RegistryRegistrationReader reads normalized registry workflow state.

```go
type RegistryRegistrationReader interface {
    GetRegistration(ctx context.Context, domain string) (*AgentRegistration, error)
}
```

<a name="RegistryRevocationReason"></a>
## type [RegistryRevocationReason](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L317>)

RegistryRevocationReason is an owner\-authorized registry revocation reason. It is distinct from the protocol REVOCATION reason vocabulary.

```go
type RegistryRevocationReason string
```

<a name="RegistryRevocationReasonOwnerRequest"></a>Owner\-authorized registry revocation reasons. The registry publishes them as the protocol reasons cessationOfOperation, keyCompromise and policyViolation. policy\_violation permanently blocks re\-registration of the domain and needs an org admin in the original registry. The v2 adapter sends the specification codes for these reasons.

```go
const (
    RegistryRevocationReasonOwnerRequest    RegistryRevocationReason = "owner_request"
    RegistryRevocationReasonKeyCompromise   RegistryRevocationReason = "key_compromise"
    RegistryRevocationReasonPolicyViolation RegistryRevocationReason = "policy_violation"
    // RegistryRevocationReasonSuperseded is supported by v2 only.
    RegistryRevocationReasonSuperseded RegistryRevocationReason = "superseded"
)
```

<a name="RegistryRevoker"></a>
## type [RegistryRevoker](<https://github.com/dnsid-ai/dnsid-go/blob/main/log.go#L411-L413>)

RegistryRevoker is the registry capability required for managed revocation.

```go
type RegistryRevoker interface {
    RevokeAgent(ctx context.Context, fqdn string, req *RevokeAgentRequest) (*LifecycleResponse, error)
}
```

<a name="RegistryStatusReader"></a>
## type [RegistryStatusReader](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L529-L531>)

RegistryStatusReader is the subset needed by WaitForRegistryStatus.

```go
type RegistryStatusReader interface {
    GetAgentStatus(ctx context.Context, fqdn string) (*AgentDetail, error)
}
```

<a name="RetireAgentRequest"></a>
## type [RetireAgentRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L349-L351>)

RetireAgentRequest matches the OpenAPI RetireRequest schema.

```go
type RetireAgentRequest struct {
    AgentID string `json:"agent_id"`
}
```

<a name="RevokeAgentRequest"></a>
## type [RevokeAgentRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L343-L346>)

RevokeAgentRequest matches the OpenAPI RevokeRequest schema.

```go
type RevokeAgentRequest struct {
    AgentID string                   `json:"agent_id"`
    Reason  RegistryRevocationReason `json:"reason"`
}
```

<a name="SignatureRequest"></a>
## type [SignatureRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L293-L295>)

SignatureRequest matches the OpenAPI SignatureRequest schema.

```go
type SignatureRequest struct {
    Signature string `json:"signature"`
}
```

<a name="SignatureResponse"></a>
## type [SignatureResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L307-L313>)

SignatureResponse is the legacy response for POST /agent/\{fqdn\}/signature. Its Status is publication workflow state, not protocol AgentStatus.

```go
type SignatureResponse struct {
    FQDN     string      `json:"fqdn"`
    Status   string      `json:"status"`
    Message  string      `json:"message,omitempty"`
    Records  []DNSRecord `json:"records"`
    ZoneFile string      `json:"zoneFile,omitempty"`
}
```

<a name="SubmissionResult"></a>
## type [SubmissionResult](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L80-L87>)

SubmissionResult reports registry transparency\-log submission state.

```go
type SubmissionResult struct {
    State     SubmissionState `json:"state"`
    EntryHash string          `json:"entry_hash"`
    Index     *uint64         `json:"index,omitempty"`
    KeyID     string          `json:"key_id,omitempty"`
    LogRef    string          `json:"lr,omitempty"`
    ErrorCode string          `json:"error_code,omitempty"`
}
```

<a name="SubmissionSearch"></a>
## type [SubmissionSearch](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L94>)

SubmissionSearch finds exact submitted bytes in the saved stream's verified lifecycle history. It returns an accepted result with the exact\-byte hash, index, and final reference, or nil when verified history has no match. A read or verification error leaves the submission indeterminate and is preserved as the cause. V1 ignores search; managed v2 workflows always pass it.

```go
type SubmissionSearch func(ctx context.Context, entry []byte) (*SubmissionResult, error)
```

<a name="SubmissionState"></a>
## type [SubmissionState](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L65>)

SubmissionState is durable registry transparency\-log submission state.

```go
type SubmissionState string
```

<a name="SubmissionStatePending"></a>SubmissionState values. SubmissionStateAccepted and SubmissionStateRejected are terminal; SubmissionStateIndeterminate means the outcome is unknown. Reconcile before retrying only the same bytes under the selected contract.

```go
const (
    SubmissionStatePending       SubmissionState = "pending"
    SubmissionStatePrepared      SubmissionState = "prepared"
    SubmissionStateSubmitting    SubmissionState = "submitting"
    SubmissionStateAccepted      SubmissionState = "accepted"
    SubmissionStateRejected      SubmissionState = "rejected"
    SubmissionStateIndeterminate SubmissionState = "indeterminate"
)
```

<a name="VerifyDomainRequest"></a>
## type [VerifyDomainRequest](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L396-L398>)

VerifyDomainRequest matches the OpenAPI VerifyDomainRequest schema.

```go
type VerifyDomainRequest struct {
    Domain string `json:"domain"`
}
```

<a name="VerifyDomainResponse"></a>
## type [VerifyDomainResponse](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L401-L411>)

VerifyDomainResponse matches the OpenAPI VerifyDomainResponse schema.

```go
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
```

<a name="WaitForStatusOptions"></a>
## type [WaitForStatusOptions](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L534-L537>)

WaitForStatusOptions configures registry status polling.

```go
type WaitForStatusOptions struct {
    PollInterval time.Duration
    Timeout      time.Duration
}
```

Generated by [gomarkdoc](<https://github.com/princjef/gomarkdoc>)
