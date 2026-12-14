---
title: "Go: dnsid — errors"
description: "Typed errors and verification codes returned across the SDK."
---

> Generated from the Go source by scripts/gen-docs.sh — do not edit; run it to regenerate.
> Canonical deep reference: [pkg.go.dev/github.com/dnsid-ai/dnsid-go](https://pkg.go.dev/github.com/dnsid-ai/dnsid-go).
> Guides and account setup: [https://docs.dnsid.ai](https://docs.dnsid.ai).

Part of the root package `github.com/dnsid-ai/dnsid-go` — see [Core: IdentityManager](https://docs.dnsid.ai/reference/go/dnsid) for the package overview.

## func [MissingRequiredField](<https://github.com/dnsid-ai/dnsid-go/blob/main/identity_record.go#L141>)

```go
func MissingRequiredField(rec *TXTRecord) string
```

MissingRequiredField returns the first missing required non\-signature DNSid TXT tag name, or "" if the unsigned record has all required signing inputs.

<a name="NormalizeDNSName"></a>
## type [AgentError](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L231-L236>)

AgentError matches the OpenAPI AgentError schema.

```go
type AgentError struct {
    Code        string `json:"code"`
    Title       string `json:"title"`
    Detail      string `json:"detail"`
    Remediation string `json:"remediation"`
}
```

<a name="AgentEvent"></a>
## type [ArgumentError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L167>)

ArgumentError is the shared SDK ArgumentError category.

```go
type ArgumentError = sdkerrors.ArgumentError
```

<a name="NewArgumentError"></a>
### func [NewArgumentError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L170>)

```go
func NewArgumentError(msg string, cause error) *ArgumentError
```

NewArgumentError creates an argument error with an optional underlying cause.

<a name="CanonicalRecordContentResponse"></a>
## type [ParseError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L117>)

ParseError is the shared SDK ParseError category.

```go
type ParseError = sdkerrors.ParseError
```

<a name="NewParseError"></a>
### func [NewParseError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L120>)

```go
func NewParseError(msg string, cause error) *ParseError
```

NewParseError creates a parse error with an optional underlying cause.

<a name="PolicyFlag"></a>
## type [RegistrationError](<https://github.com/dnsid-ai/dnsid-go/blob/main/registration.go#L13-L20>)

RegistrationError retains recovery data after a creation attempt. Failure does not prove that no identity exists. Cause preserves registry errors. Persist RegistryURL and RegistryAPI with the request and known creation facts. An idempotency key provides replay only under the original registry contract.

```go
type RegistrationError struct {
    Request        json.RawMessage
    IdempotencyKey string
    RegistryURL    string
    RegistryAPI    RegistryAPI
    Creation       *CreateAgentResponse
    Cause          error
}
```

<a name="RegistrationError.Error"></a>
### func \(\*RegistrationError\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/registration.go#L22>)

```go
func (e *RegistrationError) Error() string
```



<a name="RegistrationError.Unwrap"></a>
### func \(\*RegistrationError\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/registration.go#L25>)

```go
func (e *RegistrationError) Unwrap() error
```



<a name="RegistryAPI"></a>
## type [RegistryAPIError](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1404-L1416>)

RegistryAPIError represents a registry transport failure, non\-2xx API response, or submission\-recovery failure. The registry error schema uses fields "error" and "message".

```go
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
```

<a name="RegistryAPIError.Error"></a>
### func \(\*RegistryAPIError\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1420>)

```go
func (e *RegistryAPIError) Error() string
```

Error implements error, formatting the HTTP status with the registry's error code and message when present.

<a name="RegistryAPIError.RetrySameEntry"></a>
### func \(\*RegistryAPIError\) [RetrySameEntry](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1451>)

```go
func (e *RegistryAPIError) RetrySameEntry() bool
```

RetrySameEntry reports whether v1 requires retrying the exact submitted bytes with the same idempotency key. Unclassified HTTP 5xx errors are indeterminate; known terminal protocol errors override that fallback. V2 returns false: SubmitPreparedEvent reconciles status before any resend.

<a name="RegistryAPIError.SubmissionState"></a>
### func \(\*RegistryAPIError\) [SubmissionState](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1472>)

```go
func (e *RegistryAPIError) SubmissionState() SubmissionState
```

SubmissionState maps a prepared\-event submission failure to the durable lifecycle state shared by managed coordinators.

<a name="RegistryAPIError.Transient"></a>
### func \(\*RegistryAPIError\) [Transient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1499>)

```go
func (e *RegistryAPIError) Transient() bool
```

Transient reports whether retrying the registry operation may succeed. Prepared\-event callers must additionally honor RetrySameEntry so a retry never regenerates signed bytes.

<a name="RegistryAPIError.Unwrap"></a>
### func \(\*RegistryAPIError\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1440>)

```go
func (e *RegistryAPIError) Unwrap() error
```

Unwrap returns the underlying transport failure, if any.

<a name="RegistryChainHead"></a>
## type [RegistryWorkflowError](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1714-L1718>)

RegistryWorkflowError reports a terminal or interrupted registry workflow.

```go
type RegistryWorkflowError struct {
    Registration *AgentRegistration
    Status       string
    Cause        error
}
```

<a name="RegistryWorkflowError.Error"></a>
### func \(\*RegistryWorkflowError\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1722>)

```go
func (e *RegistryWorkflowError) Error() string
```

Error implements error, naming the terminal workflow status when the registration is available.

<a name="RegistryWorkflowError.Unwrap"></a>
### func \(\*RegistryWorkflowError\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry.go#L1740>)

```go
func (e *RegistryWorkflowError) Unwrap() error
```

Unwrap returns the cancellation or timeout that interrupted the workflow.

<a name="RetireAgentRequest"></a>
## type [UnsupportedRegistry](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L74-L78>)

UnsupportedRegistry reports an operation the selected contract cannot perform safely. The client sends no request.

```go
type UnsupportedRegistry struct {
    API       RegistryAPI
    Operation string
    Detail    error
}
```

<a name="UnsupportedRegistry.Error"></a>
### func \(\*UnsupportedRegistry\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L80>)

```go
func (e *UnsupportedRegistry) Error() string
```



<a name="UnsupportedRegistry.Transient"></a>
### func \(\*UnsupportedRegistry\) [Transient](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L91>)

```go
func (e *UnsupportedRegistry) Transient() bool
```

Transient reports false because retrying cannot add the missing capability.

<a name="UnsupportedRegistry.Unwrap"></a>
### func \(\*UnsupportedRegistry\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/registry_api.go#L88>)

```go
func (e *UnsupportedRegistry) Unwrap() error
```

Unwrap preserves workflow and transport details.

<a name="ValidationError"></a>
## type [ValidationError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L126-L129>)

ValidationError is returned when input parses successfully but fails a semantic or structural rule: required tags missing, FQDN normalization violations, policy\-flag whitelist violations, host equality checks, etc. A ValidationError is always permanent.

```go
type ValidationError struct {
    Message string
    Cause   error
}
```

<a name="NewValidationError"></a>
### func [NewValidationError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L132>)

```go
func NewValidationError(msg string, cause error) *ValidationError
```

NewValidationError constructs a ValidationError wrapping cause with msg.

<a name="ValidationError.Error"></a>
### func \(\*ValidationError\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L137>)

```go
func (e *ValidationError) Error() string
```

Error implements error.

<a name="ValidationError.Is"></a>
### func \(\*ValidationError\) [Is](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L161>)

```go
func (e *ValidationError) Is(target error) bool
```

Is matches any other \*ValidationError. ValidationError is a category, not an identity: errors.Is\(anyValidationError, anyOther\) returns true. Use errors.As to read Message / Cause.

<a name="ValidationError.Unwrap"></a>
### func \(\*ValidationError\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L151>)

```go
func (e *ValidationError) Unwrap() error
```

Unwrap returns the wrapped cause, if any.

<a name="VerificationCode"></a>
## type [VerificationCode](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L11>)

VerificationCode is a machine\-readable classifier for \*VerificationError. Codes group failures by cause so callers can branch on type without pattern\-matching on error strings.

```go
type VerificationCode string
```

<a name="VerificationCodeDNSResolution"></a>Core verification codes defined by the language\-agnostic SDK contract.

```go
const (
    VerificationCodeDNSResolution VerificationCode = "dns_resolution"
    VerificationCodeDNSSECFailed  VerificationCode = "dnssec_failed"
    // VerificationCodeRecordNotFound reports NXDOMAIN or NODATA after DNSSEC
    // policy succeeds. Non-transient; later publication may permit verification.
    VerificationCodeRecordNotFound    VerificationCode = "record_not_found"
    VerificationCodeRecordInvalid     VerificationCode = "record_invalid"
    VerificationCodeSignatureInvalid  VerificationCode = "signature_invalid"
    VerificationCodeTLSError          VerificationCode = "tls_error"
    VerificationCodeFetchPolicyDenied VerificationCode = "fetch_policy_denied"
    VerificationCodeHTTPError         VerificationCode = "http_error"
    VerificationCodeJWKSUnavailable   VerificationCode = "jwks_unavailable"
    VerificationCodeKeyAgeExceeded    VerificationCode = "key_age_exceeded"
    VerificationCodeStatusUnavailable VerificationCode = "status_unavailable"
    VerificationCodeStatusNotActive   VerificationCode = "status_not_active"
    VerificationCodeLogError          VerificationCode = "log_error"
    // VerificationCodeCounterpartyNotAccepted reports that configured
    // VerificationConfig.TrustedEntities policy denied a counterparty whose
    // DNSid record verified. Always permanent.
    VerificationCodeCounterpartyNotAccepted VerificationCode = "counterparty_not_accepted"
)
```

<a name="VerificationCodeChainContinuity"></a>Lifecycle log verification codes emitted when strict lifecycle state\-machine enforcement rejects an agent's log evidence. Values are the uppercase identifiers defined by the cross\-SDK lifecycle contract.

```go
const (
    VerificationCodeChainContinuity   VerificationCode = "CHAIN_CONTINUITY"
    VerificationCodeDuplicateIssuance VerificationCode = "DUPLICATE_ISSUANCE"
    VerificationCodeInvalidEvidence   VerificationCode = "INVALID_EVIDENCE"
    VerificationCodeIncompleteStream  VerificationCode = "INCOMPLETE_STREAM"
    VerificationCodeKeyContinuity     VerificationCode = "KEY_CONTINUITY"
    VerificationCodeInvalidMigration  VerificationCode = "INVALID_MIGRATION"
    VerificationCodeTerminalState     VerificationCode = "TERMINAL_STATE"
    VerificationCodeLogRollback       VerificationCode = "LOG_ROLLBACK"
    VerificationCodeLogFork           VerificationCode = "LOG_FORK"
    VerificationCodeLogInconsistent   VerificationCode = "LOG_INCONSISTENT"
    VerificationCodeCheckpointStore   VerificationCode = "CHECKPOINT_STORE_ERROR"
    // VerificationCodeEntityKeyFork reports two recorded entity-key events
    // extending the same predecessor record-signing key.
    VerificationCodeEntityKeyFork VerificationCode = dnsidlog.VerificationCodeEntityKeyFork
    // VerificationCodeEntityKeyInconsistent reports recorded entity-key events
    // that do not replay to a single linear signing-key chain, or an ek
    // endpoint inconsistent with the recorded events.
    VerificationCodeEntityKeyInconsistent VerificationCode = dnsidlog.VerificationCodeEntityKeyInconsistent
)
```

<a name="VerificationCodeKeyNotFound"></a>Application\-profile codes retained for JOSE, HTTP\-signature, and OIDC callers. Core VerifyDomain does not emit these codes.

VerificationCodeAudienceMismatch, VerificationCodeIssuerMismatch, and VerificationCodeLifetimeTooLong are specific claim\-validation failures. They are children of VerificationCodeInvalidClaims for errors.Is purposes: an error with one of these codes also satisfies errors.Is\(err, ErrInvalidClaims\). See VerificationError.Is.

```go
const (
    VerificationCodeKeyNotFound        VerificationCode = "key_not_found"
    VerificationCodeAgentNotFound      VerificationCode = "agent_not_found"
    VerificationCodeTokenExpired       VerificationCode = "token_expired"
    VerificationCodeTokenNotYetValid   VerificationCode = "token_not_yet_valid" // #nosec G101 -- Public error code, not a credential.
    VerificationCodeMalformedToken     VerificationCode = "malformed_token"
    VerificationCodeInvalidClaims      VerificationCode = "invalid_claims"
    VerificationCodeAudienceMismatch   VerificationCode = "audience_mismatch"
    VerificationCodeIssuerMismatch     VerificationCode = "issuer_mismatch"
    VerificationCodeLifetimeTooLong    VerificationCode = "lifetime_too_long"
    VerificationCodePolicyNotSatisfied VerificationCode = "policy_not_satisfied"
)
```

<a name="VerificationConfig"></a>
## type [VerificationError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L184-L194>)

VerificationError is returned when runtime verification fails: signature mismatch, JWKS fetch failure, status check failure, key not found, revoked agent, expired/invalid token, etc. The Code classifies the failure; Transient indicates whether retrying might succeed.

Fields are unexported and accessed via Code\(\), Transient\(\), AgentState\(\), HTTPStatus\(\), and Message\(\). This prevents accidental mutation of the package\-level sentinel values \(ErrTokenExpired, ErrTXTRecordNotFound, etc.\) that callers may obtain via errors.As. The wrapped cause is exposed via Unwrap\(\).

```go
type VerificationError struct {
    // contains filtered or unexported fields
}
```

<a name="NewVerificationError"></a>
### func [NewVerificationError](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L222>)

```go
func NewVerificationError(code VerificationCode, transient bool, msg string, cause error, opts ...VerificationErrorOption) *VerificationError
```

NewVerificationError constructs a VerificationError.

<a name="VerificationError.AgentState"></a>
### func \(\*VerificationError\) [AgentState](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L253>)

```go
func (e *VerificationError) AgentState() AgentState
```

AgentState returns the validated non\-ACTIVE state for StatusNotActive, or an empty string if none is known. HTTP statuses do not establish a state.

<a name="VerificationError.Code"></a>
### func \(\*VerificationError\) [Code](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L236>)

```go
func (e *VerificationError) Code() VerificationCode
```

Code returns the failure classifier.

<a name="VerificationError.Error"></a>
### func \(\*VerificationError\) [Error](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L297>)

```go
func (e *VerificationError) Error() string
```

Error implements error.

<a name="VerificationError.HTTPStatus"></a>
### func \(\*VerificationError\) [HTTPStatus](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L262>)

```go
func (e *VerificationError) HTTPStatus() int
```

HTTPStatus returns the unexpected response status for VerificationCodeHTTPError, or zero when no HTTP status is recorded. HTTP statuses never establish AgentState.

<a name="VerificationError.Is"></a>
### func \(\*VerificationError\) [Is](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L339>)

```go
func (e *VerificationError) Is(target error) bool
```

Is matches another \*VerificationError with the same Code. It also matches a sentinel exemplar whose Code is a parent category of the receiver's Code \(see invalidClaimsChildren\). This lets callers compare against a sentinel — e.g. errors.Is\(err, ErrTXTRecordNotFound\) — without holding the original pointer, and lets specific claim errors satisfy the broader errors.Is\(err, ErrInvalidClaims\) check.

<a name="VerificationError.Message"></a>
### func \(\*VerificationError\) [Message](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L289>)

```go
func (e *VerificationError) Message() string
```

Message returns the human\-readable detail string.

<a name="VerificationError.Transient"></a>
### func \(\*VerificationError\) [Transient](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L244>)

```go
func (e *VerificationError) Transient() bool
```

Transient reports whether retrying might succeed.

<a name="VerificationError.Unwrap"></a>
### func \(\*VerificationError\) [Unwrap](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L315>)

```go
func (e *VerificationError) Unwrap() error
```

Unwrap returns the wrapped cause, if any.

<a name="VerificationError.VerifiedEntityKeyThumbprint"></a>
### func \(\*VerificationError\) [VerifiedEntityKeyThumbprint](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L281>)

```go
func (e *VerificationError) VerifiedEntityKeyThumbprint() string
```

VerifiedEntityKeyThumbprint returns the observed verified record\-signing key's RFC 7638 SHA\-256 thumbprint for a VerificationCodeCounterpartyNotAccepted error; empty for other codes.

<a name="VerificationError.VerifiedGovernanceID"></a>
### func \(\*VerificationError\) [VerifiedGovernanceID](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L271>)

```go
func (e *VerificationError) VerifiedGovernanceID() string
```

VerifiedGovernanceID returns the observed verified governance ID for a VerificationCodeCounterpartyNotAccepted error; empty for other codes.

<a name="VerificationErrorOption"></a>
## type [VerificationErrorOption](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L197>)

VerificationErrorOption configures optional fields on a VerificationError.

```go
type VerificationErrorOption func(*VerificationError)
```

<a name="WithAgentState"></a>
### func [WithAgentState](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L201>)

```go
func WithAgentState(state AgentState) VerificationErrorOption
```

WithAgentState records a validated non\-ACTIVE state for StatusNotActive. Never infer an agent state from an HTTP response status.

<a name="WithHTTPStatus"></a>
### func [WithHTTPStatus](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L207>)

```go
func WithHTTPStatus(status int) VerificationErrorOption
```

WithHTTPStatus records the unexpected response status for VerificationCodeHTTPError. A zero value means no HTTP response status is available.

<a name="WithVerifiedIdentity"></a>
### func [WithVerifiedIdentity](<https://github.com/dnsid-ai/dnsid-go/blob/main/errors.go#L214>)

```go
func WithVerifiedIdentity(governanceID, entityKeyThumbprint string) VerificationErrorOption
```

WithVerifiedIdentity records the observed verified governance ID and record\-signing key thumbprint on a counterparty acceptance denial. It never carries configured allowlist or pin values.

<a name="VerifiedDomain"></a>
