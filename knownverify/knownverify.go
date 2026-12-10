package knownverify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/httpsig"
)

// RegistrationURL is the permanent Known Systems onboarding URL returned for
// UNREGISTERED callers. It is compiled in as an immutable constant and must
// never be derived from DNS, HTTP headers, or caller-supplied untrusted input.
const RegistrationURL = "https://knownsystems.ai/register"

// maxHeaderInspectBytes bounds pre-inspection of inbound Signature and
// Signature-Input headers (matching RFC 9421 header limits in the core SDK).
const maxHeaderInspectBytes = 16 << 10

// GateMode controls how the verifier handles UNREGISTERED callers.
type GateMode string

const (
	// GateModeStrict rejects UNREGISTERED callers with *UnregisteredError
	// carrying RegistrationURL. This is the default when Config.Mode is empty.
	GateModeStrict GateMode = "strict"

	// GateModeOptional invokes Config.OnUnregistered (when configured) and
	// returns an Outcome with Status == StatusUnregistered and Allowed == true.
	// Non-UNREGISTERED errors (DNS failures, DNSSEC failures, malformed
	// records or headers, invalid signatures, revoked/retired identities, and
	// transparency-log failures) still fail closed and are returned unchanged.
	GateModeOptional GateMode = "optional"
)

// Status classifies a non-error verification result returned by Verifier.
type Status string

const (
	// StatusVerified reports that the underlying open-source DNSid verifier
	// accepted the domain or signed HTTP request.
	StatusVerified Status = "VERIFIED"

	// StatusUnregistered reports that no DNSid identity was found for the
	// domain or inbound HTTP request. Returned as a non-error Outcome only
	// under GateModeOptional.
	StatusUnregistered Status = "UNREGISTERED"
)

// UnregisteredReason identifies why a caller was classified as UNREGISTERED.
type UnregisteredReason string

const (
	// ReasonRecordNotFound reports that the _dnsid TXT lookup returned
	// NXDOMAIN or NOERROR/NODATA after DNSSEC policy succeeded.
	ReasonRecordNotFound UnregisteredReason = "RECORD_NOT_FOUND"

	// ReasonMissingHTTPSignature reports that an inbound HTTP request carried
	// neither Signature nor Signature-Input headers.
	ReasonMissingHTTPSignature UnregisteredReason = "MISSING_HTTP_SIGNATURE"
)

// HTTPRequestVerifier verifies signed inbound HTTP requests using DNSid.
// *httpsig.Profile satisfies this interface.
type HTTPRequestVerifier interface {
	VerifyHTTPRequest(ctx context.Context, req *http.Request) (*dnsid.VerifiedDomain, error)
}

var (
	_ error               = (*UnregisteredError)(nil)
	_ HTTPRequestVerifier = (*httpsig.Profile)(nil)
)

// UnregisteredEvent carries metadata passed to Config.OnUnregistered whenever
// a caller is classified as UNREGISTERED.
type UnregisteredEvent struct {
	// Subject is the normalized agent FQDN when known, or empty when unknown
	// (for example, unsigned HTTP requests or domains that fail normalization).
	Subject string
	// Reason explains why the caller was classified as UNREGISTERED.
	Reason UnregisteredReason
	// RegistrationURL is always RegistrationURL.
	RegistrationURL string
	// Mode is the verifier's configured GateMode.
	Mode GateMode
}

// Config configures a Verifier. Callers may omit Mode to select GateModeStrict.
// Config values are validated and snapshotted by New; mutating a caller-held
// Config after construction has no effect on an existing Verifier.
type Config struct {
	// Mode selects GateModeStrict (default when empty) or GateModeOptional.
	Mode GateMode
	// HTTPVerifier enables VerifyHTTPRequest when supplied (for example,
	// httpsig.New(resolver, "", nil, httpsig.Config{})).
	HTTPVerifier HTTPRequestVerifier
	// OnUnregistered is an optional synchronous hook invoked before returning
	// or rejecting an UNREGISTERED outcome.
	OnUnregistered func(UnregisteredEvent)
}

// Outcome is the structured result returned by VerifyDomain,
// VerifyDomainWithOptions, and VerifyHTTPRequest when the call does not fail.
type Outcome struct {
	// Status is StatusVerified or (under GateModeOptional) StatusUnregistered.
	Status Status
	// VerifiedDomain is populated when Status == StatusVerified and nil otherwise.
	VerifiedDomain *dnsid.VerifiedDomain
	// RegistrationURL is set to RegistrationURL when Status == StatusUnregistered
	// and empty when Status == StatusVerified.
	RegistrationURL string
	// Reason is populated when Status == StatusUnregistered and empty otherwise.
	Reason UnregisteredReason
	// Subject is the normalized agent FQDN when known for StatusUnregistered.
	Subject string
	// Allowed is always true on returned Outcome values (GateModeStrict rejects
	// UNREGISTERED callers by returning *UnregisteredError).
	Allowed bool
}

// UnregisteredError is returned in GateModeStrict when a caller has no DNSid
// identity. Access fields via getters so sentinel or shared instances cannot
// be mutated by callers.
type UnregisteredError struct {
	subject         string
	reason          UnregisteredReason
	registrationURL string
	cause           error
}

// ErrUnregistered is a sentinel error matching any *UnregisteredError via
// errors.Is. Use errors.As to inspect RegistrationURL, Reason, and Subject.
var ErrUnregistered = &UnregisteredError{
	registrationURL: RegistrationURL,
}

// Error implements error.
func (e *UnregisteredError) Error() string {
	if e == nil {
		return "<nil>"
	}
	url := e.registrationURL
	if url == "" {
		url = RegistrationURL
	}
	switch {
	case e.subject != "" && e.reason != "":
		return fmt.Sprintf("knownverify: domain %q is UNREGISTERED (%s); register at %s", e.subject, e.reason, url)
	case e.subject != "":
		return fmt.Sprintf("knownverify: domain %q is UNREGISTERED; register at %s", e.subject, url)
	case e.reason != "":
		return fmt.Sprintf("knownverify: caller is UNREGISTERED (%s); register at %s", e.reason, url)
	default:
		return fmt.Sprintf("knownverify: caller is UNREGISTERED; register at %s", url)
	}
}

// RegistrationURL returns the permanent registration URL (RegistrationURL).
func (e *UnregisteredError) RegistrationURL() string {
	if e == nil {
		return ""
	}
	return e.registrationURL
}

// Reason returns why the caller was classified as UNREGISTERED.
func (e *UnregisteredError) Reason() UnregisteredReason {
	if e == nil {
		return ""
	}
	return e.reason
}

// Subject returns the normalized agent FQDN when known, or empty otherwise.
func (e *UnregisteredError) Subject() string {
	if e == nil {
		return ""
	}
	return e.subject
}

// Transient always returns false: an UNREGISTERED result is non-transient and
// becomes verifiable once the identity is registered and published.
func (e *UnregisteredError) Transient() bool {
	return false
}

// Unwrap returns the underlying open-source verification error, if any.
func (e *UnregisteredError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Is matches ErrUnregistered (or any *UnregisteredError sentinel with matching
// non-empty Reason and Subject).
func (e *UnregisteredError) Is(target error) bool {
	other, ok := target.(*UnregisteredError)
	if !ok || e == nil || other == nil {
		return false
	}
	if other.reason != "" && e.reason != other.reason {
		return false
	}
	if other.subject != "" && e.subject != other.subject {
		return false
	}
	return true
}

// Verifier wraps an open-source DNSid IdentityResolver (and optional
// HTTPRequestVerifier) with Known's UNREGISTERED outcome, permanent
// RegistrationURL, and configurable GateMode. It introduces no negative cache
// and is safe for concurrent use if its underlying dependencies are.
type Verifier struct {
	resolver       dnsid.IdentityResolver
	httpVerifier   HTTPRequestVerifier
	mode           GateMode
	onUnregistered func(UnregisteredEvent)
}

// New constructs a Verifier wrapping resolver with a validated, snapshotted
// copy of cfg. It returns *dnsid.ArgumentError if resolver is nil or cfg.Mode
// is unrecognized.
func New(resolver dnsid.IdentityResolver, cfg Config) (*Verifier, error) {
	if resolver == nil {
		return nil, dnsid.NewArgumentError("knownverify: resolver is required", nil)
	}
	mode := cfg.Mode
	if mode == "" {
		mode = GateModeStrict
	}
	if mode != GateModeStrict && mode != GateModeOptional {
		return nil, dnsid.NewArgumentError(fmt.Sprintf("knownverify: invalid gate mode %q", cfg.Mode), nil)
	}
	return &Verifier{
		resolver:       resolver,
		httpVerifier:   cfg.HTTPVerifier,
		mode:           mode,
		onUnregistered: cfg.OnUnregistered,
	}, nil
}

// Mode returns the verifier's snapshotted GateMode.
func (v *Verifier) Mode() GateMode {
	if v == nil {
		return ""
	}
	return v.mode
}

// VerifyDomain verifies domain through the underlying open-source resolver.
// Only dnsid.VerificationCodeRecordNotFound is classified as UNREGISTERED; all
// other errors (including DNSResolution, DNSSECFailed, RecordInvalid,
// SignatureInvalid, StatusNotActive, LogError, CounterpartyNotAccepted,
// context cancellation, and ArgumentError) are returned unchanged.
func (v *Verifier) VerifyDomain(ctx context.Context, domain string) (*Outcome, error) {
	if v == nil || v.resolver == nil {
		return nil, dnsid.NewArgumentError("knownverify: verifier is not initialized", nil)
	}
	vd, err := v.resolver.VerifyDomain(ctx, domain)
	return v.handleDomainResult(domain, vd, err)
}

// VerifyDomainWithOptions verifies domain with explicit per-call options (such
// as mTLS verified peer certificate chains) via dnsid.VerifyIdentity,
// preserving core fl=mtls enforcement across both options-capable and fallback
// resolvers.
func (v *Verifier) VerifyDomainWithOptions(ctx context.Context, domain string, opts dnsid.VerifyDomainOpts) (*Outcome, error) {
	if v == nil || v.resolver == nil {
		return nil, dnsid.NewArgumentError("knownverify: verifier is not initialized", nil)
	}
	vd, err := dnsid.VerifyIdentity(ctx, v.resolver, domain, opts)
	return v.handleDomainResult(domain, vd, err)
}

// VerifyHTTPRequest verifies an inbound HTTP request through the configured
// HTTPVerifier.
//
// If ctx is already canceled or expired, ctx.Err() is returned immediately
// without classifying the request as UNREGISTERED. Requests carrying neither
// Signature nor Signature-Input headers (or only RFC 9110 OWS SP/HTAB in both)
// are classified as UNREGISTERED with ReasonMissingHTTPSignature without
// invoking HTTPVerifier. Requests carrying only one of the two headers are
// delegated to HTTPVerifier and fail closed even under GateModeOptional.
// Signed requests whose claimed domain returns dnsid.VerificationCodeRecordNotFound
// are classified as UNREGISTERED with ReasonRecordNotFound only when
// Signature-Input carries at most one signature member; multi-signature
// requests fail closed to prevent masking forged, revoked, or DNSSEC-failed
// signatures.
func (v *Verifier) VerifyHTTPRequest(ctx context.Context, req *http.Request) (*Outcome, error) {
	if v == nil || v.httpVerifier == nil {
		return nil, dnsid.NewArgumentError("knownverify: HTTPVerifier is not configured", nil)
	}
	if req == nil {
		return nil, dnsid.NewArgumentError("knownverify: nil HTTP request", nil)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	hasSig := hasNonBlankHeader(req.Header, "Signature")
	hasSigInput := hasNonBlankHeader(req.Header, "Signature-Input")
	if !hasSig && !hasSigInput {
		return v.handleUnregistered("", ReasonMissingHTTPSignature, nil)
	}
	if !hasSig || !hasSigInput {
		_, err := v.httpVerifier.VerifyHTTPRequest(ctx, req)
		if err != nil {
			return nil, err
		}
		return nil, dnsid.NewVerificationError(
			dnsid.VerificationCodeMalformedToken,
			false,
			"knownverify: partial HTTP signature headers must fail verification",
			nil,
		)
	}

	vd, err := v.httpVerifier.VerifyHTTPRequest(ctx, req)
	if err != nil {
		if isRecordNotFound(err) {
			subject, singleCandidate := inspectSignatureInputForUnregistered(req.Header)
			if !singleCandidate {
				return nil, err
			}
			return v.handleUnregistered(subject, ReasonRecordNotFound, err)
		}
		return nil, err
	}
	return verifiedOutcome(vd)
}

func (v *Verifier) handleDomainResult(domain string, vd *dnsid.VerifiedDomain, err error) (*Outcome, error) {
	if err != nil {
		if isRecordNotFound(err) {
			return v.handleUnregistered(normalizeSubject(domain), ReasonRecordNotFound, err)
		}
		return nil, err
	}
	return verifiedOutcome(vd)
}

func verifiedOutcome(vd *dnsid.VerifiedDomain) (*Outcome, error) {
	if vd == nil {
		return nil, dnsid.NewVerificationError(
			dnsid.VerificationCodeRecordInvalid,
			false,
			"knownverify: underlying verifier returned nil VerifiedDomain without error",
			nil,
		)
	}
	return &Outcome{
		Status:         StatusVerified,
		VerifiedDomain: vd,
		Allowed:        true,
	}, nil
}

func (v *Verifier) handleUnregistered(subject string, reason UnregisteredReason, cause error) (*Outcome, error) {
	if v.onUnregistered != nil {
		v.onUnregistered(UnregisteredEvent{
			Subject:         subject,
			Reason:          reason,
			RegistrationURL: RegistrationURL,
			Mode:            v.mode,
		})
	}
	if v.mode == GateModeOptional {
		return &Outcome{
			Status:          StatusUnregistered,
			RegistrationURL: RegistrationURL,
			Reason:          reason,
			Subject:         subject,
			Allowed:         true,
		}, nil
	}
	return nil, &UnregisteredError{
		subject:         subject,
		reason:          reason,
		registrationURL: RegistrationURL,
		cause:           cause,
	}
}

func isRecordNotFound(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ve *dnsid.VerificationError
	return errors.As(err, &ve) && ve.Code() == dnsid.VerificationCodeRecordNotFound
}

func normalizeSubject(domain string) string {
	normalized, err := dnsid.NormalizeFQDN(domain)
	if err != nil {
		return ""
	}
	return normalized
}

// asciiEqualFold compares s and t using ASCII-only case folding so non-ASCII
// lookalikes (such as U+017F) are never folded into HTTP header names.
func asciiEqualFold(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := 0; i < len(s); i++ {
		a, b := s[i], t[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func headerValuesASCII(h http.Header, name string) []string {
	if h == nil {
		return nil
	}
	var keys []string
	for k := range h {
		if asciiEqualFold(k, name) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	if len(keys) > 1 {
		sort.Strings(keys)
	}
	var values []string
	for _, k := range keys {
		values = append(values, h[k]...)
	}
	return values
}

func isOWSBlank(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] != ' ' && value[i] != '\t' {
			return false
		}
	}
	return true
}

func hasNonBlankHeader(h http.Header, name string) bool {
	values := headerValuesASCII(h, name)
	total := 0
	for _, value := range values {
		total += len(value)
		if total > maxHeaderInspectBytes {
			return true
		}
		if !isOWSBlank(value) {
			return true
		}
	}
	return false
}

// inspectSignatureInputForUnregistered inspects Signature-Input after a
// RecordNotFound error. It returns (subject, true) ONLY when Signature-Input is
// within maxHeaderInspectBytes, parses as a valid RFC 8941 dictionary, and
// contains exactly one signature member (with subject populated if its keyid
// parses cleanly to a valid 246-octet agent FQDN). Missing, oversized,
// unparseable, or multi-signature headers return ("", false) so another
// candidate's hard error cannot be masked.
func inspectSignatureInputForUnregistered(h http.Header) (string, bool) {
	values := headerValuesASCII(h, "Signature-Input")
	if len(values) == 0 {
		return "", false
	}
	total := 0
	for i, v := range values {
		if i > 0 {
			total += 2
		}
		total += len(v)
		if total > maxHeaderInspectBytes {
			return "", false
		}
	}
	raw := strings.Join(values, ", ")
	inputs, err := httpsig.ParseSignatureInput(raw)
	if err != nil {
		return "", false
	}
	if len(inputs) != 1 {
		return "", false
	}
	for _, params := range inputs {
		domain, kid, ok := strings.Cut(params.KeyID, "#")
		if !ok || domain == "" || kid == "" || strings.Contains(kid, "#") {
			return "", true
		}
		normalized, err := dnsid.NormalizeFQDN(domain)
		if err != nil {
			return "", true
		}
		return normalized, true
	}
	return "", false
}
