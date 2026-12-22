package dnsid

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dnsid-ai/dnsid-go/internal/httputil"
	"github.com/dnsid-ai/dnsid-go/internal/logadmission"
	"github.com/dnsid-ai/dnsid-go/internal/netguard"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// PolicyFlag is a DNSid TXT-record policy flag.
type PolicyFlag string

// DNSid TXT-record policy flags understood by the verifier.
const (
	PolicyFlagMTLS     PolicyFlag = "mtls"
	PolicyFlagLogCheck PolicyFlag = "logchk"
)

// KeyAge is a DNSid key-age policy value.
type KeyAge string

// DNSSECMode describes the caller's DNSSEC verification policy.
type DNSSECMode string

// DNSSECMode values. DNSSECModeAuto accepts VALID, UNSIGNED, and UNKNOWN
// resolver states; DNSSECModeValidated rejects UNKNOWN; DNSSECModeRequired
// accepts only VALID. Every mode rejects FAILED.
const (
	DNSSECModeAuto      DNSSECMode = "auto"
	DNSSECModeValidated DNSSECMode = "validated"
	DNSSECModeRequired  DNSSECMode = "required"
)

// DNSSECState reports the resolver's DNSSEC validation result.
type DNSSECState string

// DNSSECState values reported by a DNSResolver. VerifyDomain always rejects
// DNSSECStateFailed. DNSSECStateUnknown is accepted by DNSSECModeAuto and
// rejected by DNSSECModeValidated and DNSSECModeRequired; DNSSECStateUnsigned
// is accepted unless the manager's DNSSECMode is DNSSECModeRequired.
const (
	DNSSECStateUnknown  DNSSECState = "UNKNOWN"
	DNSSECStateValid    DNSSECState = "VALID"
	DNSSECStateUnsigned DNSSECState = "UNSIGNED"
	DNSSECStateFailed   DNSSECState = "FAILED"
)

// Config is the single core configuration entry point for an IdentityManager.
// Identity holds the local identity's publication settings and is nil for a
// verification-only manager. Verification and Transport apply identically in
// both modes. Runtime dependencies (key providers, resolvers, fetchers, caches,
// log registries) are supplied through IdentityManagerOption values, not here.
type Config struct {
	Identity     *IdentityConfig
	Verification VerificationConfig
	Transport    TransportConfig
}

// Validate checks every section of the configuration without constructing a
// manager: Identity (when set), Verification, and Transport. It performs no
// network or file I/O.
func (c Config) Validate() error {
	if c.Identity != nil {
		if err := c.Identity.Validate(); err != nil {
			return err
		}
	}
	if err := c.Verification.validate(); err != nil {
		return err
	}
	return c.Transport.validate()
}

// IdentityConfig contains the local identity's DNSid publication settings.
type IdentityConfig struct {
	Domain          string
	GovernanceID    string
	LogRef          string
	StatusURL       string
	PolicyFlags     []PolicyFlag
	MaxKeyAge       KeyAge
	KeyURL          string // Operational-key JWKS URL serialized as ku=.
	EntityKeyURL    string // Accountable-entity JWKS URL serialized as ek=.
	CapabilitiesURL string
	PublishProfile  string
}

// Validate checks required identity configuration.
func (c IdentityConfig) Validate() error {
	if c.Domain == "" {
		return NewArgumentError("dnsid: IdentityConfig.Domain is required", nil)
	}
	if _, err := NormalizeFQDN(c.Domain); err != nil {
		return NewArgumentError("dnsid: invalid IdentityConfig.Domain", err)
	}
	if c.GovernanceID == "" {
		return NewArgumentError("dnsid: IdentityConfig.GovernanceID is required", nil)
	}
	if c.LogRef == "" {
		return NewArgumentError("dnsid: IdentityConfig.LogRef is required", nil)
	}
	if _, _, err := ParseLogRef(c.LogRef); err != nil {
		return NewArgumentError("dnsid: invalid IdentityConfig.LogRef", err)
	}
	if c.StatusURL == "" {
		return NewArgumentError("dnsid: IdentityConfig.StatusURL is required", nil)
	}
	if c.KeyURL != "" {
		if err := validateHTTPSURL(c.KeyURL, "IdentityConfig.KeyURL"); err != nil {
			return NewArgumentError("dnsid: invalid IdentityConfig.KeyURL", err)
		}
	}
	if c.EntityKeyURL != "" {
		if err := validateHTTPSURL(c.EntityKeyURL, "IdentityConfig.EntityKeyURL"); err != nil {
			return NewArgumentError("dnsid: invalid IdentityConfig.EntityKeyURL", err)
		}
	}
	if err := validateHTTPSURL(c.StatusURL, "IdentityConfig.StatusURL"); err != nil {
		return NewArgumentError("dnsid: invalid IdentityConfig.StatusURL", err)
	}
	if c.CapabilitiesURL != "" {
		if err := validateHTTPSURL(c.CapabilitiesURL, "IdentityConfig.CapabilitiesURL"); err != nil {
			return NewArgumentError("dnsid: invalid IdentityConfig.CapabilitiesURL", err)
		}
	}
	if c.MaxKeyAge != "" && !ValidKeyAgeValues[string(c.MaxKeyAge)] {
		return NewArgumentError(fmt.Sprintf("dnsid: invalid IdentityConfig.MaxKeyAge %q", c.MaxKeyAge), nil)
	}
	if c.PublishProfile != "" && c.PublishProfile != DefaultPublishProfile {
		return NewArgumentError(fmt.Sprintf("dnsid: unsupported DNSid publish profile %q", c.PublishProfile), nil)
	}
	return nil
}

// VerificationConfig contains protocol verification policy and counterparty
// acceptance settings. The zero value is spec-strict: status is re-fetched on
// every invocation, DNSSECModeAuto applies, and no acceptance decision is made.
type VerificationConfig struct {
	// StatusCheckInterval is the maximum age of a cached status result before
	// VerifyDomain re-fetches su= on a cache hit. Zero re-fetches every time.
	StatusCheckInterval time.Duration
	DNSSECMode          DNSSECMode
	// TrustedEntities is an optional counterparty allowlist. nil makes no
	// acceptance decision; an empty non-nil slice denies every counterparty.
	TrustedEntities []TrustedEntity
}

// TrustedEntity is one counterparty allowlist entry. GovernanceID must match
// the verified record's gi= exactly after FQDN normalization. When
// EntityKeyThumbprints is non-empty, the verified current record-signing key's
// RFC 7638 SHA-256 thumbprint must also equal one of the pins.
type TrustedEntity struct {
	GovernanceID         string
	EntityKeyThumbprints []string
}

func (c VerificationConfig) validate() error {
	if c.StatusCheckInterval < 0 {
		return NewArgumentError("dnsid: VerificationConfig.StatusCheckInterval must be non-negative", nil)
	}
	switch c.DNSSECMode {
	case "", DNSSECModeAuto, DNSSECModeValidated, DNSSECModeRequired:
	default:
		return NewArgumentError(fmt.Sprintf("dnsid: invalid DNSSEC mode %q", c.DNSSECMode), nil)
	}
	seen := make(map[string]bool, len(c.TrustedEntities))
	for _, e := range c.TrustedEntities {
		gi, err := NormalizeDNSName(e.GovernanceID)
		if err != nil {
			return NewArgumentError(fmt.Sprintf("dnsid: invalid TrustedEntity.GovernanceID %q", e.GovernanceID), err)
		}
		if seen[gi] {
			return NewArgumentError(fmt.Sprintf("dnsid: duplicate TrustedEntity.GovernanceID %q", gi), nil)
		}
		seen[gi] = true
		if e.EntityKeyThumbprints != nil && len(e.EntityKeyThumbprints) == 0 {
			return NewArgumentError(fmt.Sprintf("dnsid: TrustedEntity %q EntityKeyThumbprints must be omitted or non-empty", gi), nil)
		}
		pins := make(map[string]bool, len(e.EntityKeyThumbprints))
		for _, pin := range e.EntityKeyThumbprints {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(pin)
			if err != nil || len(raw) != sha256.Size {
				return NewArgumentError(fmt.Sprintf("dnsid: TrustedEntity %q has an invalid entity key thumbprint", gi), err)
			}
			if pins[pin] {
				return NewArgumentError(fmt.Sprintf("dnsid: TrustedEntity %q has a duplicate entity key thumbprint", gi), nil)
			}
			pins[pin] = true
		}
	}
	return nil
}

// snapshot returns a normalized deep copy so later caller mutation of the
// supplied slices cannot affect the manager.
func (c VerificationConfig) snapshot() VerificationConfig {
	if c.DNSSECMode == "" {
		c.DNSSECMode = DNSSECModeAuto
	}
	if c.TrustedEntities == nil {
		return c
	}
	entities := make([]TrustedEntity, 0, len(c.TrustedEntities))
	for _, e := range c.TrustedEntities {
		gi, _ := NormalizeDNSName(e.GovernanceID) // validated already
		var pins []string
		if e.EntityKeyThumbprints != nil {
			pins = append([]string(nil), e.EntityKeyThumbprints...)
		}
		entities = append(entities, TrustedEntity{GovernanceID: gi, EntityKeyThumbprints: pins})
	}
	c.TrustedEntities = entities
	return c
}

// TransportConfig contains deployment controls for SDK-managed DNS and HTTPS:
// a custom DNS server for TXT lookups and HTTPS name resolution, and an
// additional CA bundle for HTTPS trust. Settings apply only to the default
// implementations; injected resolvers and fetchers are never inspected or
// modified. Setting a DNS server routes lookups through the stdlib resolver,
// which performs no DNSSEC validation.
//
// SDK-managed HTTPS refuses to dial loopback, private, link-local, multicast,
// reserved, and other non-routable addresses. PrivateAddressHosts is the only
// exemption: entries are hostnames ("agent.test", exact match) or
// leading-dot suffixes (".test", matching "test" and every name beneath it on
// a DNS-label boundary). A matching destination may resolve to loopback or
// private-use (RFC 1918, RFC 4193) addresses; link-local, multicast, reserved,
// and mixed public+private resolutions are still rejected, IP-literal URLs are
// never exempted, and every redirect hop is matched independently. The list
// is empty by default and there is no built-in exemption for .test or any
// other name; a local `dnsid` stack needs PrivateAddressHosts: []string{".test"}
// (or DNSID_PRIVATE_HOSTS=.test via config.LoadEnvironment). Entries with an IP
// literal, port, scheme, path, or credentials are rejected at construction.
// Allowances include counterparty-selected discovery paths and HTTPS ports on
// matching hosts before entity acceptance. Use narrow host allowances; record
// authentication does not authorize internal network access.
type TransportConfig struct {
	DNSServer           string
	CABundlePath        string
	PrivateAddressHosts []string
}

// IsZero reports whether no transport setting is configured.
func (c TransportConfig) IsZero() bool {
	return c.DNSServer == "" && c.CABundlePath == "" && len(c.PrivateAddressHosts) == 0
}

// validate checks that every PrivateAddressHosts entry is a bare hostname or a
// leading-dot suffix. Entries name endpoint hosts, not agent FQDNs, so they take
// the 253-octet DNS limit (NormalizeDNSName), matching the fetch host checks.
// IP literals are rejected.
func (c TransportConfig) validate() error {
	for _, entry := range c.PrivateAddressHosts {
		name := strings.TrimPrefix(entry, ".")
		if _, err := NormalizeDNSName(name); err != nil || net.ParseIP(strings.TrimSuffix(name, ".")) != nil {
			return NewArgumentError(fmt.Sprintf("dnsid: Config.Transport.PrivateAddressHosts entry %q must be a hostname or leading-dot suffix", entry), err)
		}
	}
	return nil
}

// snapshot returns a copy so later caller mutation of the slice cannot affect
// the manager.
func (c TransportConfig) snapshot() TransportConfig {
	c.PrivateAddressHosts = slices.Clone(c.PrivateAddressHosts)
	return c
}

// IdentityResolver verifies DNSid identity for peer domains.
type IdentityResolver interface {
	VerifyDomain(ctx context.Context, domain string) (*VerifiedDomain, error)
}

// RefreshingIdentityResolver acquires new identity evidence without a cached
// result or stale fallback. Each call enforces current-peer and acceptance policy.
type RefreshingIdentityResolver interface {
	IdentityResolver
	RefreshDomain(context.Context, string, VerifyDomainOpts) (*VerifiedDomain, error)
}

// VerifyDomainOpts contains optional inputs for core domain verification.
type VerifyDomainOpts struct {
	// PeerCertificate is the TLS client certificate leaf for records with fl=mtls.
	// Deprecated: set VerifiedPeerCertificateChains from an already-verified
	// TLS connection state instead. A leaf certificate alone is not accepted for
	// fl=mtls because hostname-only checks do not establish mTLS trust.
	PeerCertificate *x509.Certificate

	// VerifiedPeerCertificateChains are the peer certificate chains that the
	// caller's TLS stack has already authenticated for an mTLS connection, such
	// as tls.ConnectionState.VerifiedChains from a request with client cert auth.
	// At least one verified chain with a leaf certificate valid for the DNSid
	// domain is required when the peer record has fl=mtls.
	VerifiedPeerCertificateChains [][]*x509.Certificate
}

// TXTRecordRData is one concatenated TXT RDATA value plus resolver metadata.
type TXTRecordRData struct {
	Value string
	TTL   time.Duration
}

// DNSResolver fetches DNSid TXT records at an absolute name without a trailing dot.
// NXDOMAIN and NODATA return no records and no error, with the response DNSSEC
// state (UNKNOWN if unavailable). Wrapped *net.DNSError values with IsNotFound
// are also normalized by VerifyDomain. Transport failures return an error;
// known DNSSEC validation failures must report DNSSECStateFailed.
//
// DNSSECModeValidated and DNSSECModeRequired require a resolver that reports a
// definitive DNSSEC state. The default netDNSResolver reports
// DNSSECStateUnknown, which DNSSECModeAuto accepts.
type DNSResolver interface {
	FetchTXT(ctx context.Context, name string) ([]TXTRecordRData, DNSSECState, error)
}

// netDNSResolver is the built-in resolver backed by Go's DNS stub resolver.
// The Go standard library does not expose the AD/CD bits, so this
// resolver performs NO DNSSEC validation and ALWAYS reports DNSSECStateUnknown.
// A real in-transit DNSSEC failure is therefore invisible here. Integrators who
// select DNSSECModeValidated or DNSSECModeRequired MUST supply a DNSSEC-aware
// DNSResolver via WithDNSResolver.
// ponytail: stdlib net.Resolver can't surface AD/CD; a validating resolver
// (miekg/dns against a trusted server, or unbound) is a custom DNSResolver, not
// a change here.
type netDNSResolver struct{ r *net.Resolver }

type customDNSServerResolver struct{ server string }

func (r netDNSResolver) FetchTXT(ctx context.Context, name string) ([]TXTRecordRData, DNSSECState, error) {
	var baseDial func(context.Context, string, string) (net.Conn, error)
	if r.r != nil {
		baseDial = r.r.Dial
	}
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	capture := &txtTTLCapture{ttls: make(map[string]time.Duration)}
	resolver := &net.Resolver{PreferGo: true, Dial: capture.dial(baseDial)}
	// DNSResolver names omit the root dot, but the wire query must not use search domains.
	values, err := resolver.LookupTXT(ctx, strings.TrimSuffix(name, ".")+".")
	if isDNSNotFound(err) {
		return nil, DNSSECStateUnknown, nil
	}
	if err != nil {
		return nil, DNSSECStateUnknown, err
	}
	out := make([]TXTRecordRData, 0, len(values))
	capture.mu.Lock()
	defer capture.mu.Unlock()
	for _, v := range values {
		ttl, ok := capture.ttls[v]
		if !ok {
			return nil, DNSSECStateUnknown, fmt.Errorf("dnsid: DNS TXT TTL unavailable for %s", name)
		}
		out = append(out, TXTRecordRData{Value: v, TTL: ttl})
	}
	// Always DNSSECStateUnknown: net.Resolver does not expose validation state.
	// See the netDNSResolver type doc — supply a DNSSEC-aware resolver for prod.
	return out, DNSSECStateUnknown, nil
}

func (r customDNSServerResolver) FetchTXT(ctx context.Context, name string) ([]TXTRecordRData, DNSSECState, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialDNSServer(ctx, network, r.server)
		},
	}
	return netDNSResolver{r: resolver}.FetchTXT(ctx, name)
}

// dialDNSServer connects to server on the network the Go resolver asked for.
// The resolver starts over UDP and retries over TCP when an answer arrives
// truncated; a DNSid TXT record is large enough that an authoritative server
// adding its authority section can push the answer past the UDP size the
// resolver advertises. Forcing UDP here made that retry dial UDP again and
// return the same truncated answer, so the record read as absent.
func dialDNSServer(ctx context.Context, network, server string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext(ctx, network, server)
}

// RedirectPolicy controls HTTPS redirect handling for SDK-managed fetches.
type RedirectPolicy string

// RedirectPolicy values. RedirectPolicyNone (the zero-value default) does not
// follow redirects; RedirectPolicySameHost follows HTTPS redirects that stay
// on the allowed host; RedirectPolicyHTTPS follows any HTTPS redirect.
const (
	RedirectPolicyNone     RedirectPolicy = "none"
	RedirectPolicySameHost RedirectPolicy = "sameHost"
	RedirectPolicyHTTPS    RedirectPolicy = "https"
)

// FetchOptions constrains HTTPS JSON fetches.
type FetchOptions struct {
	AllowedHost      string
	DomainBoundary   bool
	MaxResponseBytes int64
	RedirectPolicy   RedirectPolicy
	// Revalidate requires injected caches to revalidate rather than reuse evidence.
	Revalidate bool
}

// HTTPSFetcher fetches JSON over safe HTTPS. Implementations must be safe for
// concurrent use and honor ctx and FetchOptions, including decoded response limits.
// For unexpected HTTP responses, return a VerificationError with
// VerificationCodeHTTPError and WithHTTPStatus; do not require a JSON error body.
// Report certificate, non-HTTPS, and redirect-host failures with VerificationCodeTLSError.
// Destination policy, URL credentials/fragments, and redirect-count rejections
// use VerificationCodeFetchPolicyDenied. Report malformed/oversized documents
// with ParseError, ValidationError, or
// VerificationCodeRecordInvalid, and transport failures with their original cause.
// The manager classifies transport failures by endpoint and HTTP retryability:
// only HTTP 408, 429, and 500–599 are transient. Invocation cancellation and
// deadlines remain context errors; per-request transport timeouts are transient.
type HTTPSFetcher interface {
	FetchJSON(ctx context.Context, rawURL string, opts FetchOptions) (json.RawMessage, *tls.Certificate, error)
}

type defaultHTTPSFetcher struct{ client *http.Client }

var (
	errTLSPolicy   = errors.New("dnsid: TLS policy violation")
	errFetchPolicy = errors.New("dnsid: fetch policy violation")
)

func clientWithRedirectPolicy(base *http.Client, originalURL string, opts FetchOptions) *http.Client {
	if base == nil {
		base = newSafeHTTPClientFrom(nil)
	}
	client := *base
	policy := opts.RedirectPolicy
	if policy == "" {
		policy = RedirectPolicyNone
	}
	orig, _ := url.Parse(originalURL)
	originalHost := ""
	if orig != nil {
		originalHost = orig.Hostname()
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if policy == RedirectPolicyNone {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return fmt.Errorf("%w: too many HTTPS redirects", errFetchPolicy)
		}
		if req.URL == nil || req.URL.Scheme != "https" {
			return fmt.Errorf("%w: redirect URL must use https", errTLSPolicy)
		}
		if req.URL.User != nil {
			return fmt.Errorf("%w: redirect URL must not include userinfo", errFetchPolicy)
		}
		if req.URL.Fragment != "" || req.URL.RawFragment != "" {
			return fmt.Errorf("%w: redirect URL must not include a fragment", errFetchPolicy)
		}
		switch policy {
		case RedirectPolicySameHost:
			allowed := opts.AllowedHost
			if allowed == "" {
				allowed = originalHost
			}
			if allowed != "" && !fetchHostAllowed(req.URL.Hostname(), allowed, opts.DomainBoundary) {
				return fmt.Errorf("%w: redirect host %q does not match allowed host %q", errTLSPolicy, req.URL.Hostname(), allowed)
			}
			return nil
		case RedirectPolicyHTTPS:
			return nil
		default:
			return fmt.Errorf("%w: unsupported redirect policy %q", errTLSPolicy, policy)
		}
	}
	return &client
}

func certificateFromResponse(resp *http.Response) *tls.Certificate {
	if resp == nil || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0] == nil {
		return nil
	}
	leaf := resp.TLS.PeerCertificates[0]
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw}, Leaf: leaf}
}

func certificateNotAfter(cert *tls.Certificate) time.Time {
	if cert == nil || cert.Leaf == nil {
		return time.Time{}
	}
	return cert.Leaf.NotAfter
}

func verifiedDomainExpiry(verifiedAt time.Time, dnsTTL time.Duration, keyAge string, keyBoundAt time.Time, runtimeCert, recordSigningCert *tls.Certificate) time.Time {
	var expiry time.Time
	if dnsTTL >= 0 && !verifiedAt.IsZero() {
		expiry = verifiedAt.Add(dnsTTL)
	}
	if keyAge != "" && !keyBoundAt.IsZero() {
		if d, err := parseKeyAgeDuration(keyAge); err == nil {
			keyExpiry := keyBoundAt.Add(d)
			if expiry.IsZero() || keyExpiry.Before(expiry) {
				expiry = keyExpiry
			}
		}
	}
	for _, cert := range []*tls.Certificate{runtimeCert, recordSigningCert} {
		certExpiry := certificateNotAfter(cert)
		if certExpiry.IsZero() {
			continue
		}
		if expiry.IsZero() || certExpiry.Before(expiry) {
			expiry = certExpiry
		}
	}
	return expiry
}

func (f defaultHTTPSFetcher) FetchJSON(ctx context.Context, rawURL string, opts FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	if err := validateManagerFetchURL(rawURL, opts.AllowedHost, opts.DomainBoundary); err != nil {
		return nil, nil, err
	}
	client := f.client
	if client == nil {
		client = newSafeHTTPClientFrom(nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if opts.Revalidate {
		req.Header.Set("Cache-Control", "no-cache")
	}
	client = clientWithRedirectPolicy(client, rawURL, opts)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, NewVerificationError(VerificationCodeHTTPError, httpStatusTransient(resp.StatusCode),
			fmt.Sprintf("dnsid: HTTPS fetch returned HTTP %d", resp.StatusCode), nil, WithHTTPStatus(resp.StatusCode))
	}
	limit := opts.MaxResponseBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	data, err := readLimited(resp.Body, int(limit))
	if err != nil {
		return nil, nil, err
	}
	return data, certificateFromResponse(resp), nil
}

// IdentityManager is the primary DNSid SDK facade.
type IdentityManager struct {
	identity     IdentityConfig // zero value for verification-only managers
	verification VerificationConfig
	transport    TransportConfig
	keys         KeyProvider
	entityKeys   KeyProvider
	masterKeys   KeyProvider
	dns          DNSResolver
	https        HTTPSFetcher
	cache        *IdentityCache
	logRegistry  *dnsidlog.LogRegistry
	inFlightMu   sync.Mutex
	verifying    map[verificationWorkKey]*inFlightVerification
	// inFlightHook is a test-only seam called after a caller joins shared work.
	inFlightHook func(string, bool)
	localLogMu   sync.Mutex
	localLog     dnsidlog.Log
	// entityChain is the publisher-side signing-key chain state, established
	// lazily from the master and entity key providers.
	entityChainMu sync.Mutex
	entityChain   *entityKeyChainState
	initErr       error
	// dnsInjected/httpsInjected record caller-owned transport so TransportConfig
	// applies only to the SDK-managed defaults.
	dnsInjected   bool
	httpsInjected bool
}

type verificationWork uint8

const (
	identityLookup verificationWork = iota
	statusRefresh
	identityRefresh
)

type verificationWorkKey struct {
	domain    string
	kind      verificationWork
	admission *admissionInvocation
}

type admissionInvocationKey struct{}

type admissionInvocation struct {
	scope    *logadmission.Scope
	isolated bool
	key      verificationWorkKey
	call     *inFlightVerification // Protected by inFlightMu.
}

type inFlightVerification struct {
	startedAt        time.Time
	acquisitionFloor time.Time
	superseded       bool
	invalidated      error
	done             chan struct{}
	cancel           context.CancelFunc
	waiters          int
	result           *VerifiedDomain
	err              error
}

// IdentityManagerOption configures IdentityManager.
type IdentityManagerOption func(*IdentityManager)

// WithEntityKeyProvider configures the accountable-entity record-signing key
// chain used to sign identity records and lifecycle events. Verification-only
// managers do not need an entity key provider.
func WithEntityKeyProvider(kp KeyProvider) IdentityManagerOption {
	return func(m *IdentityManager) { m.entityKeys = kp }
}

// WithMasterKeyProvider configures the accountable-entity master key: the
// offline key that certifies signing-key chain roots, signs ENTITY_KEY_RESET
// events, and may sign REVOCATION events. Draft 01 publishing requires it,
// together with the entity key provider. Verification-only managers do not
// need a master key provider.
func WithMasterKeyProvider(kp KeyProvider) IdentityManagerOption {
	return func(m *IdentityManager) { m.masterKeys = kp }
}

// WithDNSResolver overrides the built-in resolver. Resolvers used with
// DNSSECModeValidated or DNSSECModeRequired must report definitive DNSSEC
// states rather than DNSSECStateUnknown.
func WithDNSResolver(r DNSResolver) IdentityManagerOption {
	return func(m *IdentityManager) {
		if r == nil {
			m.initErr = NewArgumentError("dnsid: DNSResolver is required", nil)
			return
		}
		m.dns = r
		m.dnsInjected = true
	}
}

// WithHTTPSFetcher replaces the SDK-managed HTTPS JSON fetcher. The supplied
// fetcher becomes responsible for the transport-level protections the default
// provides (HTTPS-only URLs, host allow-listing, SSRF-safe dialing, and
// response size limits) and must be safe for concurrent use.
// Config.Transport does not apply to an injected fetcher.
func WithHTTPSFetcher(f HTTPSFetcher) IdentityManagerOption {
	return func(m *IdentityManager) {
		if f == nil {
			m.initErr = NewArgumentError("dnsid: HTTPSFetcher is required", nil)
			return
		}
		m.https = f
		m.httpsInjected = true
	}
}

// WithIdentityCache shares a bounded storage backend, not verification results.
// Each manager uses a private namespace even when the backend is injected.
// The supplied cache is retained by the manager and must not be nil.
func WithIdentityCache(cache *IdentityCache) IdentityManagerOption {
	return func(m *IdentityManager) {
		if cache == nil {
			m.initErr = NewArgumentError("dnsid: IdentityCache is required", nil)
			return
		}
		m.cache = cache
	}
}

// WithLogRegistry supplies the registry that maps lifecycle-log methods (the
// scheme of a record's lr= reference) to LogReader implementations. Without a
// registry, or for unregistered methods, lifecycle evidence checks fail with
// VerificationCodeLogError.
func WithLogRegistry(r *dnsidlog.LogRegistry) IdentityManagerOption {
	return func(m *IdentityManager) { m.logRegistry = r }
}

// WithHTTPClient bases SDK-managed HTTPS fetches on client, preserving its
// TLS and timeout configuration while wrapping its transport with the SDK's
// SSRF-safe, DNS-rebinding-resistant dialer. The client is caller-owned
// transport: Config.Transport does not apply to it.
func WithHTTPClient(client *http.Client) IdentityManagerOption {
	return func(m *IdentityManager) {
		m.https = defaultHTTPSFetcher{client: newSafeHTTPClientFrom(client)}
		m.httpsInjected = true
	}
}

func (m *IdentityManager) requireLocalIdentity() error {
	if m == nil || m.keys == nil || m.identity.Domain == "" {
		return NewArgumentError("dnsid: local identity and KeyProvider are required", nil)
	}
	return nil
}

// Domain returns this manager's local DNSid identity domain, or an empty
// string when the manager was constructed for verify-only use.
func (m *IdentityManager) Domain() string {
	if m == nil {
		return ""
	}
	return m.identity.Domain
}

// KeyProvider returns this manager's local signing key provider, or nil for verify-only managers.
func (m *IdentityManager) KeyProvider() KeyProvider {
	if m == nil {
		return nil
	}
	return m.keys
}

// OperationalKeyURL returns the HTTPS URL where the operational (ku) JWKS
// should be served. This is the ku= value that CreateTXTRecord would produce.
// Draft 01 defines no default path, so an unset KeyURL returns an empty string.
func (m *IdentityManager) OperationalKeyURL() string {
	if m == nil || m.identity.Domain == "" {
		return ""
	}
	return m.identity.KeyURL
}

// EntityKeyURL returns the HTTPS URL where the draft 01 entity (ek) JWKS should
// be served. It returns an empty string when no entity KeyProvider is
// configured. Draft 01 defines no default path, so an unset EntityKeyURL returns
// an empty string.
func (m *IdentityManager) EntityKeyURL() string {
	if m == nil || m.entityKeys == nil {
		return ""
	}
	return m.identity.EntityKeyURL
}

// NewIdentityManager constructs the DNSid SDK facade. A nil cfg.Identity with
// a nil KeyProvider yields a verification-only manager. A non-nil cfg.Identity
// requires a KeyProvider and enables acting as the configured local identity
// (record creation, JWKS publication, lifecycle events). Configuration is
// validated and snapshotted before any network work; it returns an
// *ArgumentError for invalid configuration, a KeyProvider or entity
// KeyProvider without identity, identity without a KeyProvider, or Config.Transport settings whose only
// SDK-managed consumers were all injected.
func NewIdentityManager(cfg Config, kp KeyProvider, opts ...IdentityManagerOption) (*IdentityManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var identity IdentityConfig
	switch {
	case cfg.Identity != nil && kp == nil:
		return nil, NewArgumentError("dnsid: KeyProvider is required when Config.Identity is set", nil)
	case cfg.Identity == nil && kp != nil:
		return nil, NewArgumentError("dnsid: Config.Identity is required when a KeyProvider is supplied", nil)
	case cfg.Identity != nil:
		identity = *cfg.Identity
		identity.Domain, _ = NormalizeFQDN(identity.Domain) // validated above
		identity.PolicyFlags = append([]PolicyFlag(nil), identity.PolicyFlags...)
	}
	m := &IdentityManager{identity: identity, verification: cfg.Verification.snapshot(), transport: cfg.Transport.snapshot(), keys: kp, cache: NewIdentityCache(5 * time.Minute)}
	for _, opt := range opts {
		opt(m)
	}
	if m.initErr != nil {
		return nil, m.initErr
	}
	if cfg.Identity == nil && m.entityKeys != nil {
		return nil, NewArgumentError("dnsid: Config.Identity is required when an entity KeyProvider is supplied", nil)
	}
	if cfg.Identity == nil && m.masterKeys != nil {
		return nil, NewArgumentError("dnsid: Config.Identity is required when a master KeyProvider is supplied", nil)
	}
	if err := m.applyTransportDefaults(); err != nil {
		return nil, err
	}
	return m, nil
}

// applyTransportDefaults builds the SDK-managed resolver and fetcher for any
// consumer the caller did not inject, applying Config.Transport to them. A
// transport setting with no remaining SDK-managed consumer is rejected.
func (m *IdentityManager) applyTransportDefaults() error {
	cfg := m.transport
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.DNSServer != "" && m.dnsInjected && m.httpsInjected {
		return NewArgumentError("dnsid: Config.Transport.DNSServer has no SDK-managed consumer: both DNSResolver and HTTPSFetcher are injected", nil)
	}
	if cfg.CABundlePath != "" && m.httpsInjected {
		return NewArgumentError("dnsid: Config.Transport.CABundlePath has no SDK-managed consumer: HTTPSFetcher is injected", nil)
	}
	if len(cfg.PrivateAddressHosts) > 0 && m.httpsInjected {
		return NewArgumentError("dnsid: Config.Transport.PrivateAddressHosts has no SDK-managed consumer: HTTPSFetcher is injected", nil)
	}
	if !m.dnsInjected {
		if cfg.DNSServer != "" {
			m.dns = customDNSServerResolver{server: cfg.DNSServer}
		} else {
			m.dns = netDNSResolver{}
		}
	}
	if !m.httpsInjected {
		client, err := httpClientWithTransportConfig(cfg)
		if err != nil {
			return err
		}
		m.https = defaultHTTPSFetcher{client: client}
	}
	return nil
}

// NewVerifier constructs an IdentityManager for verification without local
// identity configuration or key material. It is shorthand for
// NewIdentityManager with a zero Config and nil KeyProvider; pass a Config with
// nil Identity to NewIdentityManager to set verification or transport settings.
func NewVerifier(opts ...IdentityManagerOption) (*IdentityManager, error) {
	return NewIdentityManager(Config{}, nil, opts...)
}

// GetKeySet returns the current active operational (ku) public signing key for
// publication. Draft 01 live endpoints expose exactly one current key.
func (m *IdentityManager) GetKeySet() *JWKS {
	set := jwk.NewSet()
	if m == nil || m.keys == nil {
		return NewJWKS(set)
	}
	if key := m.keys.JWK(); publicationJWKValid(key) {
		_ = set.AddKey(key)
	}
	return NewJWKS(set)
}

// GetEntityKeySet returns the entity (ek) JWK set for publication: the master
// key, exactly one current record-signing key, and every superseded key of
// the current signing-key chain, each marked with its dnsid_role and each
// signing key carrying its certificate in dnsid_cert. It establishes the
// signing-key chain on first use (the master key certifies the current active
// entity key as the chain root) and returns nil when no entity or master
// KeyProvider is configured or the chain cannot be established.
func (m *IdentityManager) GetEntityKeySet() *JWKS {
	if m == nil || m.entityKeys == nil || m.masterKeys == nil {
		return nil
	}
	set, err := m.entityKeySetForPublication()
	if err != nil {
		return nil
	}
	return set
}

func publicationJWKValid(key jwk.Key) bool {
	if key == nil || !isSigningKey(key) {
		return false
	}
	if _, ok := algForJWK(key); !ok {
		return false
	}
	if err := validateJWKAlgConsistency(key); err != nil {
		return false
	}
	if kid, ok := key.KeyID(); !ok || kid == "" {
		return false
	}
	return true
}

// BuildUnsignedTXTRecord builds and validates this identity's unsigned _dnsid
// TXT record. The returned record is ready for its entity-key signature.
func (m *IdentityManager) BuildUnsignedTXTRecord() (*TXTRecord, error) {
	if err := m.requireLocalIdentity(); err != nil {
		return nil, err
	}
	if m.identity.PublishProfile != "" && m.identity.PublishProfile != DefaultPublishProfile {
		return nil, NewArgumentError(fmt.Sprintf("dnsid: unsupported publish profile %q", m.identity.PublishProfile), nil)
	}
	if err := validatePublicationConfig(m.identity, m.keys, m.entityKeys, m.masterKeys); err != nil {
		return nil, err
	}

	profile := m.identity.PublishProfile
	if profile == "" {
		profile = DefaultPublishProfile
	}
	rec := &TXTRecord{Version: profile, GovernanceID: m.identity.GovernanceID, EntityKeyURI: m.identity.EntityKeyURL, KeyURI: m.identity.KeyURL, LogRef: m.identity.LogRef, StatusURI: m.identity.StatusURL, KeyAge: string(m.identity.MaxKeyAge), Capabilities: m.identity.CapabilitiesURL}
	if len(m.identity.PolicyFlags) > 0 {
		rec.Flags = make([]string, len(m.identity.PolicyFlags))
		for i, f := range m.identity.PolicyFlags {
			rec.Flags[i] = string(f)
		}
	}
	if err := rec.validateUnsigned(m.identity.Domain); err != nil {
		return nil, NewArgumentError("dnsid: generated record fails validation", err)
	}
	return rec, nil
}

// CreateTXTRecord builds and signs this identity's _dnsid TXT record with the
// current record-signing key of the entity's signing-key chain, establishing
// the chain on first use.
func (m *IdentityManager) CreateTXTRecord() (*TXTRecord, error) {
	rec, err := m.BuildUnsignedTXTRecord()
	if err != nil {
		return nil, err
	}
	chain, err := m.ensureEntityKeyChain()
	if err != nil {
		return nil, err
	}
	if _, err := signRecordWithChainKey(rec, m.entityKeys, chain.current().kid, chain.root().thumbprint); err != nil {
		return nil, err
	}
	return rec, nil
}

func validatePublicationConfig(cfg IdentityConfig, operationalKeys, entityKeys, masterKeys KeyProvider) error {
	if entityKeys == nil {
		return NewArgumentError("dnsid: draft 01 publishing requires an entity KeyProvider", nil)
	}
	if cfg.KeyURL == "" || cfg.EntityKeyURL == "" {
		return NewArgumentError("dnsid: draft 01 publishing requires KeyURL and EntityKeyURL", nil)
	}
	if !isDomainName(cfg.GovernanceID) {
		return NewArgumentError(fmt.Sprintf("dnsid: draft 01 requires IdentityConfig.GovernanceID to be a domain name, got %q", cfg.GovernanceID), nil)
	}
	// gi and the ek host are ordinary DNS names, not agent FQDNs: they take the
	// 253-octet DNS limit, matching TXTRecord.Validate.
	giDomain, err := NormalizeDNSName(cfg.GovernanceID)
	if err != nil {
		return NewArgumentError("dnsid: invalid IdentityConfig.GovernanceID", err)
	}
	if cfg.GovernanceID != giDomain {
		return NewArgumentError(fmt.Sprintf("dnsid: IdentityConfig.GovernanceID must be lowercase ASCII in A-label form, got %q", cfg.GovernanceID), nil)
	}
	ekURL, err := url.Parse(cfg.EntityKeyURL)
	if err != nil {
		return NewArgumentError("dnsid: invalid IdentityConfig.EntityKeyURL", err)
	}
	ekHost, err := NormalizeDNSName(ekURL.Hostname())
	if err != nil || !isDomainOrSubdomain(ekHost, giDomain) {
		return NewArgumentError(fmt.Sprintf("dnsid: IdentityConfig.EntityKeyURL host %q must be at or under GovernanceID domain %q", ekURL.Hostname(), giDomain), err)
	}
	if err := validateDraft01PublishingKey(operationalKeys, "operational"); err != nil {
		return err
	}
	if err := validateDraft01PublishingKey(entityKeys, "entity"); err != nil {
		return err
	}

	if err := ensureDistinctActiveKeys(entityKeys, operationalKeys); err != nil {
		return err
	}

	if masterKeys != nil {
		if err := validateDraft01PublishingKey(masterKeys, "master"); err != nil {
			return err
		}
		// Key Role Separation: the master key is pairwise distinct from the
		// record-signing and operational keys.
		masterThumb, err := (&JWK{key: masterKeys.JWK()}).Thumbprint()
		if err != nil {
			return NewArgumentError("dnsid: master key thumbprint", err)
		}
		for role, kp := range map[string]KeyProvider{"entity": entityKeys, "operational": operationalKeys} {
			thumb, err := (&JWK{key: kp.JWK()}).Thumbprint()
			if err != nil {
				return NewArgumentError(fmt.Sprintf("dnsid: %s key thumbprint", role), err)
			}
			if thumb == masterThumb {
				return NewArgumentError(fmt.Sprintf("dnsid: master key and %s key must be distinct (same thumbprint %q)", role, thumb), nil)
			}
		}
	}
	return nil
}

func validateDraft01PublishingKey(kp KeyProvider, role string) error {
	if kp == nil || kp.JWK() == nil {
		return NewArgumentError(fmt.Sprintf("dnsid: draft 01 %s KeyProvider has no active key", role), nil)
	}
	key := kp.JWK()
	if kid, ok := key.KeyID(); !ok || kid == "" {
		return NewArgumentError(fmt.Sprintf("dnsid: draft 01 %s key must include kid", role), nil)
	}
	alg, ok := jwkAlg(key)
	if !ok || !alg.Valid() {
		return NewArgumentError(fmt.Sprintf("dnsid: draft 01 %s key must include alg", role), nil)
	}
	if inferred, supported := algForJWK(key); !supported || inferred != alg {
		return NewArgumentError(fmt.Sprintf("dnsid: draft 01 %s key alg is inconsistent with key type", role), nil)
	}
	return nil
}

func ensureDistinctActiveKeys(entity, operational KeyProvider) error {
	if entity == nil || operational == nil {
		return NewArgumentError("dnsid: entity and operational KeyProviders are required", nil)
	}
	entityKey := entity.JWK()
	if entityKey == nil {
		return NewArgumentError("dnsid: entity KeyProvider has no active key", nil)
	}
	operationalKey := operational.JWK()
	if operationalKey == nil {
		return NewArgumentError("dnsid: operational KeyProvider has no active key", nil)
	}
	entityThumbprint, err := (&JWK{key: entityKey}).Thumbprint()
	if err != nil {
		return NewArgumentError("dnsid: entity key thumbprint", err)
	}
	operationalThumbprint, err := (&JWK{key: operationalKey}).Thumbprint()
	if err != nil {
		return NewArgumentError("dnsid: operational key thumbprint", err)
	}
	if entityThumbprint == operationalThumbprint {
		return NewArgumentError(fmt.Sprintf("dnsid: entity key and operational key must be distinct (same thumbprint %q)", entityThumbprint), nil)
	}
	return nil
}

// VerifyDomain performs core DNSid trust establishment for a peer domain: it
// resolves the domain's _dnsid TXT record, verifies the record signature
// against the entity (ek) JWKS, fetches the runtime (ku) JWKS, checks
// lifecycle evidence through the log bound by lr=, and requires the su=
// status endpoint to report ACTIVE. Records with
// fl=logchk expose that policy through VerifiedDomain.RequiresLogCheck; callers
// decide which operations require fresh evidence through VerifyLogEvidence.
// Results are served from the manager's cache until they expire.
//
// The default DNSSECModeAuto accepts the built-in resolver's UNKNOWN DNSSEC
// state; stricter DNSSECModeValidated and DNSSECModeRequired deployments need
// a DNSSEC-aware resolver injected via WithDNSResolver. Failures are reported
// as *VerificationError; check Code(), Transient(), and HTTPStatus() to classify
// them. Caller cancellation/deadlines take precedence. After record authentication,
// runtime JWKS HTTP failures and transient identity failures let status finish.
// Validated non-ACTIVE status takes precedence over these failures, but not observed
// non-transient TLS, fetch-policy, key-age, record/key, or lifecycle integrity failures.
// Other status outcomes leave the identity error intact. A returned transient
// failure is INDETERMINATE, never verified-ACTIVE. Any validated non-ACTIVE status
// invalidates cached ACTIVE evidence.
// This also applies to RefreshDomain. VerifyDomain is shorthand for
// VerifyDomainWithOptions with zero options.
func (m *IdentityManager) VerifyDomain(ctx context.Context, domain string) (*VerifiedDomain, error) {
	return m.VerifyDomainWithOptions(ctx, domain, VerifyDomainOpts{})
}

var _ RefreshingIdentityResolver = (*IdentityManager)(nil)

// RefreshDomain performs complete verification with new identity evidence,
// bypassing the identity cache and revalidating HTTP resources. Concurrent
// refreshes share acquisition, except for invocation-local discovery evidence.
// Peer and acceptance checks remain per-caller.
// Failure never returns cached evidence. Observed non-ACTIVE status invalidates
// cached and in-flight evidence. DNS propagation can still delay rotation.
func (m *IdentityManager) RefreshDomain(ctx context.Context, domain string, opts VerifyDomainOpts) (*VerifiedDomain, error) {
	return m.verifyDomain(ctx, domain, opts, true, true)
}

// VerifyLocalPublication fully verifies new evidence for this manager's own
// identity, as RefreshDomain does, without application-peer or counterparty
// acceptance checks. Use it to confirm the manager's own
// publication, for example before activating a rotated operational key.
func (m *IdentityManager) VerifyLocalPublication(ctx context.Context) (*VerifiedDomain, error) {
	if m == nil || m.identity.Domain == "" {
		return nil, NewArgumentError("dnsid: local publication verification requires a local identity", nil)
	}
	return m.verifyDomain(ctx, m.identity.Domain, VerifyDomainOpts{}, false, true)
}

// VerifyDomainWithOptions performs core DNSid trust establishment with optional
// peer inputs, then enforces any configured VerificationConfig.TrustedEntities
// acceptance policy. Acceptance runs on every successful path, including cache
// hits; eligible protocol evidence is cached before acceptance, and denials are
// never cached. Evidence requiring new discovery origins remains invocation-local
// until all checks and checkpoint publication succeed. A denial is a permanent
// VerificationCodeCounterpartyNotAccepted error.
func (m *IdentityManager) VerifyDomainWithOptions(ctx context.Context, domain string, opts VerifyDomainOpts) (*VerifiedDomain, error) {
	return m.verifyDomain(ctx, domain, opts, true, false)
}

// verifyDomain is the shared per-invocation verification boundary. Only
// confirmation of the manager's own publication passes acceptance=false;
// there is no public bypass for other domains.
func (m *IdentityManager) verifyDomain(ctx context.Context, domain string, opts VerifyDomainOpts, acceptance, refresh bool) (result *VerifiedDomain, err error) {
	ctx, cancel := VerificationContext(ctx)
	defer cancel()
	ctx, scope := logadmission.Begin(ctx)
	defer scope.Close()
	admission := &admissionInvocation{scope: scope}
	ctx = context.WithValue(ctx, admissionInvocationKey{}, admission)
	defer func() {
		pending := scope.Pending()
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && acceptance {
			err = m.enforceCounterpartyAcceptance(result)
		}
		if err == nil {
			err = m.requireFreshIdentityEvidence(result, result.cachedState == "fresh")
		}
		if err == nil && pending {
			err = scope.Commit(ctx)
			if err == nil {
				err = m.requireFreshIdentityEvidence(result, result.cachedState == "fresh")
			}
		}
		if err == nil {
			err = ctx.Err()
		}
		if m != nil {
			err = m.finishAdmission(ctx, admission, result, pending, err)
		}
		if err != nil {
			result = nil
		}
	}()
	if m == nil {
		return nil, NewArgumentError("dnsid: IdentityManager is required", nil)
	}
	admission.isolated = m.logRegistry != nil && logadmission.Isolated(m.logRegistry)
	normalized, err := NormalizeFQDN(domain)
	if err != nil {
		return nil, NewArgumentError("dnsid: invalid domain", err)
	}
	kind := identityLookup
	if refresh {
		kind = identityRefresh
		ctx = httputil.WithRevalidation(ctx)
	} else if vd := m.cachedDomain(normalized); vd != nil {
		return m.verifyCachedDomain(ctx, normalized, opts, vd, acceptance)
	}
	acquire := func(sharedCtx context.Context) (*VerifiedDomain, error) {
		return m.verifyReusableDomain(sharedCtx, normalized)
	}
	vd, err := m.coalesceVerification(ctx, normalized, kind, acquire)
	if errors.Is(err, logadmission.ErrIsolation) {
		// A caller-composed registry may also return a discovery reader.
		admission.isolated = true
		vd, err = m.coalesceVerification(ctx, normalized, kind, acquire)
	}
	if err != nil {
		return nil, err
	}
	// The cache may have filled between the initial lookup and joining the
	// coordinator. Treat that result as a cache hit, including status refresh.
	if vd.cachedState == "cached" {
		return m.verifyCachedDomain(ctx, normalized, opts, vd, acceptance)
	}
	if acceptance {
		if err := m.enforcePerCallPolicy(vd.record, normalized, opts); err != nil {
			return nil, err
		}
	}
	return vd, nil
}

// enforceCounterpartyAcceptance applies the configured allowlist and pins to
// already-verified protocol evidence. A nil allowlist makes no decision. It
// performs no network work and never mutates or caches its result.
func (m *IdentityManager) enforceCounterpartyAcceptance(vd *VerifiedDomain) error {
	if m.verification.TrustedEntities == nil {
		return nil
	}
	if vd == nil || vd.record == nil {
		return NewVerificationError(VerificationCodeCounterpartyNotAccepted, false, "dnsid: counterparty not accepted: no verified record", nil)
	}
	gi, thumbprint := vd.record.GovernanceID, vd.signingKeyThumbprint
	deny := func(reason string) error {
		return NewVerificationError(VerificationCodeCounterpartyNotAccepted, false,
			fmt.Sprintf("dnsid: counterparty not accepted: %s (gi=%q, entity key thumbprint=%q)", reason, gi, thumbprint), nil,
			WithVerifiedIdentity(gi, thumbprint))
	}
	for _, e := range m.verification.TrustedEntities {
		if e.GovernanceID != gi {
			continue
		}
		if e.EntityKeyThumbprints == nil {
			return nil
		}
		for _, pin := range e.EntityKeyThumbprints {
			// A pin matches the record-signing key that verified sg, or the
			// entity's master key: the master key is the stable pin across
			// record-signing-key rotations.
			if pin != "" && (pin == thumbprint || (vd.masterKeyThumbprint != "" && pin == vd.masterKeyThumbprint)) {
				return nil
			}
		}
		return deny("entity key does not match a configured pin")
	}
	return deny("governance ID is not in the configured allowlist")
}

func (m *IdentityManager) verifyCachedDomain(ctx context.Context, domain string, opts VerifyDomainOpts, vd *VerifiedDomain, acceptance bool) (*VerifiedDomain, error) {
	if acceptance {
		if err := m.enforcePerCallPolicy(vd.record, domain, opts); err != nil {
			return nil, err
		}
	}
	return m.refreshCachedStatusIfNeeded(ctx, vd)
}

func (m *IdentityManager) verifyReusableDomain(ctx context.Context, normalized string) (*VerifiedDomain, error) {
	if !httputil.Revalidation(ctx) {
		if vd := m.cachedDomain(normalized); vd != nil {
			return vd, nil
		}
	}
	name := "_dnsid." + normalized
	dnsAcquiredAt := time.Now() // Lookup start is conservative even for injected resolvers.
	rdatas, dnssec, err := m.dns.FetchTXT(ctx, name)
	if isDNSNotFound(err) {
		rdatas, err = nil, nil
	}
	// A known validation failure takes precedence even when resolution also failed.
	if err != nil && dnssec != DNSSECStateFailed {
		return nil, NewVerificationError(VerificationCodeDNSResolution, true, fmt.Sprintf("dnsid: DNS lookup failed for %s", name), err)
	}
	if err := m.enforceDNSSECPolicy(dnssec); err != nil {
		return nil, err
	}
	if len(rdatas) == 0 {
		return nil, NewVerificationError(VerificationCodeRecordNotFound, false, fmt.Sprintf("dnsid: _dnsid TXT record not found at %s", name), nil)
	}
	if len(rdatas) > 1 {
		return nil, NewVerificationError(VerificationCodeRecordInvalid, false, fmt.Sprintf("dnsid: multiple _dnsid TXT records at %s (expected exactly one)", name), nil)
	}
	if rdatas[0].TTL < 0 || len(rdatas[0].Value) > 65535 {
		return nil, NewVerificationError(VerificationCodeDNSResolution, false, "dnsid: invalid DNS TTL or oversized TXT response", nil)
	}
	rec, err := ParseTXTRecord(rdatas[0].Value)
	if err != nil {
		return nil, NewVerificationError(VerificationCodeRecordInvalid, false,
			fmt.Sprintf("dnsid: invalid _dnsid TXT record at %s", name), err)
	}
	if err := rec.Validate(normalized); err != nil {
		cause := err
		var validationErr *ValidationError
		if !errors.As(err, &validationErr) {
			cause = NewValidationError("dnsid: TXT record validation failed", err)
		}
		return nil, NewVerificationError(VerificationCodeRecordInvalid, false,
			"dnsid: invalid _dnsid TXT record semantics", cause)
	}
	// The entity JWKS verifies the record signature; ku is operational only.
	set, jwksCert, err := m.fetchJWKS(ctx, rec.EntityKeyURI, rec.GovernanceID, true)
	if err != nil {
		return nil, jwksVerificationError(ctx, fmt.Sprintf("dnsid: fetching JWKS for %s", normalized), err)
	}
	sigResult, err := m.verifyRecordSignatureChain(ctx, rec, set, jwksCert)
	if err != nil {
		return nil, err
	}
	// The signature may have verified against a cache-bypassing refetch.
	set, jwksCert = sigResult.set, sigResult.tlsCert
	signingJWK := &JWK{key: sigResult.signingKey}
	signingKeyThumbprint := sigResult.signingKeyThumbprint
	// Key Role Separation: every served ek key (master included) and the
	// record-signing key (even when log-resolved and no longer served) must be
	// distinct from the ku operational key.
	ekThumbprints := map[string]bool{signingKeyThumbprint: true}
	if sigResult.served != nil {
		for thumbprint := range sigResult.served.thumbprints() {
			ekThumbprints[thumbprint] = true
		}
	}
	type identityResult struct {
		vd          *VerifiedDomain
		err         error
		runtimeHTTP bool
	}
	type statusResult struct {
		status *AgentStatus
		cert   *tls.Certificate
		err    error
	}
	workCtx := ctx
	if workCtx == nil {
		workCtx = context.Background()
	}
	workCtx, cancel := context.WithCancel(workCtx)
	defer cancel()
	identityResults := make(chan identityResult, 1)
	statusResults := make(chan statusResult, 1)
	go func() {
		reader, readerErr := m.logReaderFor(rec.LogRef)
		preloadDone := make(chan error, 1)
		go func() {
			if readerErr == nil {
				if preloader, ok := reader.(interface {
					PreloadHistory(context.Context, string) (dnsidlog.LogReader, error)
				}); ok {
					reader, readerErr = preloader.PreloadHistory(workCtx, normalized)
					readerErr = logVerificationError(readerErr)
				}
			}
			if readerErr != nil && !identityFailureAllowsStatus(readerErr, false) {
				cancel()
			}
			preloadDone <- readerErr
		}()
		var result identityResult
		defer func() {
			// Runtime HTTP and transient identity failures must let status finish.
			if result.err != nil && !identityFailureAllowsStatus(result.err, result.runtimeHTTP) {
				cancel()
			}
			if preloadDone != nil {
				if err := <-preloadDone; err != nil &&
					(errors.Is(result.err, context.Canceled) ||
						(identityFailureAllowsStatus(result.err, result.runtimeHTTP) &&
							!errors.Is(err, context.Canceled) && !identityFailureAllowsStatus(err, false))) {
					result.err, result.runtimeHTTP = err, false
				}
			}
			identityResults <- result
		}()
		kuSet, runtimeCert, err := m.fetchJWKSForDomain(workCtx, rec.KeyURI, normalized)
		if err != nil {
			result.err = jwksVerificationError(workCtx, fmt.Sprintf("dnsid: fetching ku JWKS for %s", normalized), err)
			var verificationErr *VerificationError
			result.runtimeHTTP = errors.As(result.err, &verificationErr) && verificationErr.Code() == VerificationCodeHTTPError
			return
		}
		kuOpKey, err := singleDraft01SigningKey(kuSet)
		if err != nil {
			result.err = NewVerificationError(VerificationCodeRecordInvalid, false,
				"dnsid: ku endpoint must serve exactly one current key", err)
			return
		}
		operationalKeyThumbprint, err := (&JWK{key: kuOpKey}).Thumbprint()
		if err != nil {
			result.err = NewVerificationError(VerificationCodeRecordInvalid, false, "dnsid: ku key thumbprint failed", err)
			return
		}
		if err := rejectIfEKKUCollide(ekThumbprints, operationalKeyThumbprint); err != nil {
			result.err = err
			return
		}
		readerErr = <-preloadDone
		preloadDone = nil
		if readerErr != nil {
			result.err = readerErr
			return
		}
		vd := &VerifiedDomain{domain: normalized, record: rec, keySet: NewJWKS(kuSet), recordSigningKeySet: NewJWKS(set), signingKey: signingJWK, signingKeyThumbprint: signingKeyThumbprint, dnssecState: dnssec, dnsTTL: rdatas[0].TTL, jwksTLSCertificate: runtimeCert, ekTLSCertificate: jwksCert, operationalKeyThumbprint: operationalKeyThumbprint, kuKey: kuOpKey,
			entityChainStatus:   sigResult.chainStatus,
			chainRootThumbprint: sigResult.chainRootThumbprint,
			entityResetReason:   sigResult.resetReason,
			entityResetTime:     sigResult.resetTime,
			entityKeyFromLog:    sigResult.fromLog}
		if sigResult.served != nil {
			vd.masterKey = sigResult.served.master.key
			vd.masterKeyThumbprint = sigResult.served.master.thumbprint
			if root := sigResult.served.byThumbprint[sigResult.chainRootThumbprint]; root != nil {
				vd.chainRootKey = root.key
			}
		}
		if err := m.enforceRecordPolicy(workCtx, reader, rec, normalized, signingKeyThumbprint, operationalKeyThumbprint, vd); err != nil {
			result.err = err
			return
		}
		// Keep the preloaded reader so VerifyLogEvidence can reuse its fresh bundle.
		// History queries fetch again once workCtx ends.
		vd.logReader = reader
		result.vd = vd
	}()
	go func() {
		status, cert, err := m.fetchAgentStatus(workCtx, rec.StatusURI)
		m.invalidateNonActiveDomain(normalized, err)
		statusResults <- statusResult{status: status, cert: cert, err: err}
	}()

	var identity identityResult
	var statusCheck statusResult
	for identityResults != nil || statusResults != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case identity = <-identityResults:
			identityResults = nil
			if identity.err != nil && !identityFailureAllowsStatus(identity.err, identity.runtimeHTTP) {
				cancel()
			}
		case statusCheck = <-statusResults:
			statusResults = nil
			if statusCheck.err != nil {
				cancel()
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var statusErr *VerificationError
	if identityFailureAllowsStatus(identity.err, identity.runtimeHTTP) && errors.As(statusCheck.err, &statusErr) &&
		statusErr.Code() == VerificationCodeStatusNotActive && statusErr.AgentState() != "" {
		return nil, statusCheck.err
	}
	// Keep observed identity failures ahead of status and sibling cancellation.
	if identity.err != nil && !errors.Is(identity.err, context.Canceled) {
		return nil, identity.err
	}
	if statusCheck.err != nil && !errors.Is(statusCheck.err, context.Canceled) {
		return nil, statusCheck.err
	}
	if identity.err != nil {
		return nil, identity.err
	}
	if statusCheck.err != nil {
		return nil, statusCheck.err
	}
	vd := identity.vd
	status, statusCert := statusCheck.status, statusCheck.cert
	now := time.Now()
	vd.status = status
	vd.verifiedAt = now
	vd.lastStatusCheckAt = now
	vd.statusTLSCertificate = statusCert
	vd.acquiredAt = dnsAcquiredAt
	vd.dnsExpiresAt = dnsAcquiredAt.Add(rdatas[0].TTL)
	vd.expiry = verifiedDomainExpiry(dnsAcquiredAt, rdatas[0].TTL, rec.KeyAge, vd.keyBoundAt, vd.jwksTLSCertificate, jwksCert)
	vd.cachedState = "fresh"
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := m.requireFreshIdentityEvidence(vd, true); err != nil {
		return nil, err
	}
	return vd, nil
}

func (m *IdentityManager) coalesceVerification(ctx context.Context, domain string, kind verificationWork, work func(context.Context) (*VerifiedDomain, error)) (*VerifiedDomain, error) {
	if ctx == nil {
		return work(ctx)
	}
	m.inFlightMu.Lock()
	if m.verifying == nil {
		m.verifying = make(map[verificationWorkKey]*inFlightVerification)
	}
	calls, key := m.verifying, verificationWorkKey{domain: domain, kind: kind}
	admission, _ := ctx.Value(admissionInvocationKey{}).(*admissionInvocation)
	if admission != nil && admission.isolated && kind != statusRefresh {
		key.admission = admission
	}
	call := calls[key]
	if call == nil {
		sharedCtx, cancel := VerificationContext(context.WithoutCancel(ctx))
		if key.admission == nil {
			sharedCtx = logadmission.WithSharedAcquisition(sharedCtx)
		}
		call = &inFlightVerification{startedAt: time.Now(), done: make(chan struct{}), cancel: cancel}
		if key.admission != nil {
			call.cancel = func() { cancel(); admission.scope.Cancel() }
			admission.key, admission.call = key, call
		}
		calls[key] = call
		go func() {
			result, err := work(sharedCtx)
			if err == nil {
				err = sharedCtx.Err()
			}
			cancel()

			m.inFlightMu.Lock()
			if err == nil && call.invalidated != nil {
				result, err = nil, call.invalidated
			}
			pending := key.admission != nil && admission.scope.Pending()
			if err == nil && !pending {
				m.cacheVerificationResult(key, call, result)
			}
			call.result, call.err = result, err
			if key.admission == nil && calls[key] == call {
				delete(calls, key)
			}
			close(call.done)
			m.inFlightMu.Unlock()
		}()
	}
	call.waiters++
	m.inFlightMu.Unlock()
	if m.inFlightHook != nil {
		m.inFlightHook(domain, kind != identityLookup)
	}

	select {
	case <-call.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return cloneVerifiedDomain(call.result), call.err
	case <-ctx.Done():
		m.inFlightMu.Lock()
		call.waiters--
		if call.waiters == 0 {
			if calls[key] == call {
				delete(calls, key)
			}
			call.cancel()
		}
		m.inFlightMu.Unlock()
		return nil, ctx.Err()
	}
}

// cacheVerificationResult runs under inFlightMu to fence older acquisitions.
func (m *IdentityManager) cacheVerificationResult(key verificationWorkKey, call *inFlightVerification, result *VerifiedDomain) {
	if result == nil || call.superseded || result.acquiredAt.Before(call.acquisitionFloor) {
		return
	}
	for otherKey, other := range m.verifying {
		if otherKey.domain == key.domain && result.acquiredAt.After(other.acquisitionFloor) {
			other.acquisitionFloor = result.acquiredAt
		}
	}
	if key.kind != statusRefresh {
		for otherKey, other := range m.verifying {
			if otherKey.domain == key.domain && other.startedAt.Before(call.startedAt) {
				other.superseded = true
			}
		}
	}
	m.cache.put(result, m)
}

func (m *IdentityManager) finishAdmission(ctx context.Context, admission *admissionInvocation, result *VerifiedDomain, pending bool, err error) error {
	if admission.call == nil {
		return err
	}
	m.inFlightMu.Lock()
	defer m.inFlightMu.Unlock()
	if call := admission.call; call != nil {
		if err == nil {
			err = ctx.Err()
		}
		if call.invalidated != nil && (err == nil || errors.Is(err, context.Canceled)) {
			err = call.invalidated
		}
		if err == nil && pending {
			err = m.requireFreshIdentityEvidence(result, result.cachedState == "fresh")
			if err == nil {
				m.cacheVerificationResult(admission.key, call, result)
			}
		}
		if m.verifying[admission.key] == call {
			delete(m.verifying, admission.key)
		}
	}
	return err
}

// rejectIfEKKUCollide enforces the spec's Key Role Separation rule: a verifier
// MUST reject a record whose ku (operational) key shares an RFC 7638 JWK
// Thumbprint with any key served at ek (the master key or any record-signing
// key). This holds unconditionally for every two-key profile, even when the
// DNSid is self-accounted.
func rejectIfEKKUCollide(ekThumbprints map[string]bool, kuThumbprint string) error {
	if ekThumbprints[kuThumbprint] {
		return NewVerificationError(VerificationCodeRecordInvalid, false,
			"dnsid: ek and ku keys must be distinct key material (RFC 7638 thumbprints match)", nil)
	}
	return nil
}

func (m *IdentityManager) enforceDNSSECPolicy(state DNSSECState) error {
	if state == "" {
		state = DNSSECStateUnknown
	}
	switch state {
	case DNSSECStateValid, DNSSECStateUnsigned, DNSSECStateUnknown, DNSSECStateFailed:
	default:
		return NewVerificationError(VerificationCodeDNSSECFailed, false,
			fmt.Sprintf("dnsid: resolver reported invalid DNSSEC state %q", state), nil)
	}
	if state == DNSSECStateFailed {
		return NewVerificationError(VerificationCodeDNSSECFailed, false,
			"dnsid: DNSSEC validation failed", nil)
	}
	mode := m.verification.DNSSECMode
	if mode == "" {
		mode = DNSSECModeAuto
	}
	switch mode {
	case DNSSECModeAuto:
		return nil
	case DNSSECModeValidated:
		if state == DNSSECStateUnknown {
			return NewVerificationError(VerificationCodeDNSSECFailed, false,
				"dnsid: DNSSEC validation state is required but resolver reported UNKNOWN", nil)
		}
		return nil
	case DNSSECModeRequired:
		if state != DNSSECStateValid {
			return NewVerificationError(VerificationCodeDNSSECFailed, false,
				fmt.Sprintf("dnsid: DNSSEC required but resolver state is %s", state), nil)
		}
		return nil
	default:
		return NewVerificationError(VerificationCodeDNSSECFailed, false,
			fmt.Sprintf("dnsid: unsupported DNSSEC mode %q", mode), nil)
	}
}

func (m *IdentityManager) enforceRecordPolicy(ctx context.Context, reader dnsidlog.LogReader, rec *TXTRecord, domain, signingKeyThumbprint, operationalKeyThumbprint string, vd *VerifiedDomain) error {
	if vd != nil {
		vd.logReader = reader
	}
	govID := rec.GovernanceID
	// A delegated governance domain requires an ISSUANCE evidence binding.
	// gi is a registrant domain, not an agent FQDN, so it is normalized under
	// the 253-octet DNS limit, the same rule TXTRecord.Validate applies. A gi
	// with no canonical form fails closed: skipping the relationship check on
	// a normalization error would let such a record bypass it.
	giDomain, err := NormalizeDNSName(govID)
	if err != nil {
		return NewVerificationError(VerificationCodeRecordInvalid, false, fmt.Sprintf("dnsid: invalid gi %q", govID), err)
	}
	if !isDomainOrSubdomain(domain, giDomain) {
		verifier, ok := reader.(interface {
			VerifyGovernanceRelationship(context.Context, string, string) error
		})
		if !ok {
			return NewVerificationError(VerificationCodeLogError, false, "dnsid: delegated governance requires log relationship verification", nil)
		}
		if err := verifier.VerifyGovernanceRelationship(ctx, domain, govID); err != nil {
			return logVerificationError(err)
		}
	}
	if rec.KeyAge != "" {
		// ka is tied to the operational (ku) key, not the ek record-signing key.
		kaThumbprint := operationalKeyThumbprint
		if kaThumbprint == "" {
			kaThumbprint = signingKeyThumbprint
		}
		keyBoundAt, err := reader.KeyTimestamp(ctx, domain, kaThumbprint)
		if err != nil {
			return logVerificationError(err)
		}
		if vd != nil {
			vd.keyBoundAt = keyBoundAt
		}
		maxAge, err := parseKeyAgeDuration(rec.KeyAge)
		if err != nil {
			return NewVerificationError(VerificationCodeRecordInvalid, false, "dnsid: invalid ka value", err)
		}
		if time.Since(keyBoundAt) > maxAge {
			return NewVerificationError(VerificationCodeKeyAgeExceeded, false,
				fmt.Sprintf("dnsid: signing key exceeds maximum key age %s", rec.KeyAge), nil)
		}
	}
	if vd == nil || vd.signingKey == nil {
		return NewVerificationError(VerificationCodeLogError, false, "dnsid: verified record key is unavailable for lifecycle binding", nil)
	}
	bindingInput := dnsidlog.BilateralBindingInput{
		Domain:         domain,
		GovernanceID:   govID,
		EntityKey:      vd.signingKey.key,
		OperationalKey: vd.kuKey,
		MasterKey:      vd.masterKey,
		ChainRootKey:   vd.chainRootKey,
	}
	if verifier, ok := reader.(dnsidlog.LifecycleBindingVerifier); ok {
		if _, err := verifier.VerifyLifecycleBinding(ctx, bindingInput, operationalKeyThumbprint); err != nil {
			return logVerificationError(err)
		}
	} else {
		binding, err := reader.VerifyBilateralBinding(ctx, bindingInput)
		if err != nil {
			return logVerificationError(err)
		}
		if err := reader.VerifyOperationalContinuity(ctx, domain, binding.InitialOperationalThumbprint, operationalKeyThumbprint); err != nil {
			return logVerificationError(err)
		}
	}
	// Whenever the lifecycle log is consulted and provides entity-key events,
	// the chain-consistency and fork checks apply.
	if provider, ok := reader.(dnsidlog.EntityKeyEventProvider); ok {
		events, err := provider.EntityKeyEvents(ctx, govID)
		if err != nil {
			return logVerificationError(err)
		}
		if err := vd.checkServedChainConsistency(events, govID); err != nil {
			return err
		}
	}
	return nil
}

// enforcePerCallPolicy applies connection-specific policy even when core
// identity evidence came from the cache. Operation-level log checking remains
// caller policy through VerifyLogEvidence.
func (m *IdentityManager) enforcePerCallPolicy(rec *TXTRecord, domain string, opts VerifyDomainOpts) error {
	if hasPolicyFlag(rec, PolicyFlagMTLS) {
		return verifyMTLSPeerChains(domain, opts.VerifiedPeerCertificateChains)
	}
	return nil
}

func hasPolicyFlag(rec *TXTRecord, want PolicyFlag) bool {
	if rec == nil {
		return false
	}
	for _, flag := range rec.Flags {
		if strings.TrimSpace(flag) == string(want) {
			return true
		}
	}
	return false
}

func verifyMTLSPeerChains(domain string, chains [][]*x509.Certificate) error {
	if len(chains) == 0 {
		return NewVerificationError(VerificationCodeTLSError, false,
			"dnsid: fl=mtls requires an already-verified peer certificate chain", nil)
	}
	for _, chain := range chains {
		if len(chain) == 0 || chain[0] == nil {
			continue
		}
		if err := chain[0].VerifyHostname(domain); err != nil {
			continue
		}
		return nil
	}
	return NewVerificationError(VerificationCodeTLSError, false,
		fmt.Sprintf("dnsid: verified peer certificate chain is not valid for %s", domain), nil)
}

func (m *IdentityManager) fetchJWKSForDomain(ctx context.Context, keyURL, domain string) (jwk.Set, *tls.Certificate, error) {
	return m.fetchJWKS(ctx, keyURL, domain, false)
}

func (m *IdentityManager) fetchJWKS(ctx context.Context, keyURL, domain string, domainBoundary bool) (jwk.Set, *tls.Certificate, error) {
	msg, cert, err := m.https.FetchJSON(ctx, keyURL, FetchOptions{AllowedHost: domain, DomainBoundary: domainBoundary, MaxResponseBytes: 1 << 20, RedirectPolicy: RedirectPolicySameHost, Revalidate: httputil.Revalidation(ctx)})
	if err != nil {
		return nil, nil, err
	}
	if len(msg) > 1<<20 {
		return nil, nil, NewValidationError("dnsid: JWKS response exceeds 1048576 bytes", nil)
	}
	set, err := ParseJWKSet(msg)
	if err != nil {
		return nil, nil, err
	}
	return set, cert, nil
}

func jwksVerificationError(ctx context.Context, message string, err error) error {
	return verificationFetchError(ctx, VerificationCodeJWKSUnavailable, message, err)
}

func verificationFetchError(ctx context.Context, unavailable VerificationCode, message string, err error) error {
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return ctx.Err()
	}
	var unsafeErr *netguard.UnsafeDestinationError
	if errors.Is(err, errFetchPolicy) || errors.As(err, &unsafeErr) {
		return NewVerificationError(VerificationCodeFetchPolicyDenied, false, message, err)
	}
	if isTLSError(err) {
		return NewVerificationError(VerificationCodeTLSError, false, message, err)
	}
	var verificationErr *VerificationError
	if errors.As(err, &verificationErr) {
		switch verificationErr.Code() {
		case VerificationCodeHTTPError:
			status := verificationErr.HTTPStatus()
			return NewVerificationError(VerificationCodeHTTPError, httpStatusTransient(status), message, err, WithHTTPStatus(status))
		case VerificationCodeRecordInvalid, VerificationCodeFetchPolicyDenied:
			return NewVerificationError(verificationErr.Code(), false, message, err)
		}
	}
	var parseErr *ParseError
	var validationErr *ValidationError
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &parseErr) || errors.As(err, &validationErr) || errors.As(err, &syntaxErr) || errors.As(err, &typeErr) {
		return NewVerificationError(VerificationCodeRecordInvalid, false, message, err)
	}
	return NewVerificationError(unavailable, true, message, err)
}

func identityFailureAllowsStatus(err error, runtimeHTTP bool) bool {
	var verificationErr *VerificationError
	return errors.As(err, &verificationErr) &&
		(verificationErr.Transient() || (runtimeHTTP && verificationErr.Code() == VerificationCodeHTTPError))
}

func httpStatusTransient(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests ||
		(status >= http.StatusInternalServerError && status <= 599)
}

func (m *IdentityManager) invalidateNonActiveDomain(domain string, err error) {
	var verificationErr *VerificationError
	if !errors.As(err, &verificationErr) || verificationErr.Code() != VerificationCodeStatusNotActive {
		return
	}
	m.inFlightMu.Lock()
	defer m.inFlightMu.Unlock()
	// Eviction and worker invalidation must be atomic with cache insertion.
	m.cache.evict(domain, m)
	for key, call := range m.verifying {
		if key.domain == domain {
			call.superseded, call.invalidated = true, err
			if key.admission != nil {
				// Completed acquisitions must also stop pending publication.
				select {
				case <-call.done:
					call.cancel()
				default:
				}
			}
			delete(m.verifying, key)
		}
	}
}

func (m *IdentityManager) refreshCachedStatusIfNeeded(ctx context.Context, vd *VerifiedDomain) (*VerifiedDomain, error) {
	if !m.cachedStatusNeedsRefresh(vd) {
		return vd, nil
	}
	domain, err := NormalizeFQDN(vd.domain)
	if err != nil {
		return nil, NewArgumentError("dnsid: invalid cached domain", err)
	}
	return m.coalesceVerification(ctx, domain, statusRefresh, func(sharedCtx context.Context) (*VerifiedDomain, error) {
		base := vd
		if current := m.cachedDomain(domain); current != nil {
			base = current
			if m.verification.StatusCheckInterval > 0 && !m.cachedStatusNeedsRefresh(current) {
				return current, nil
			}
		}
		status, statusCert, err := m.fetchAgentStatus(sharedCtx, base.record.StatusURI)
		if err != nil {
			m.invalidateNonActiveDomain(domain, err)
			return nil, err
		}
		now := time.Now()
		updated := *base
		updated.status = status
		updated.statusTLSCertificate = statusCert
		updated.lastStatusCheckAt = now
		updated.cachedState = "refreshed"
		if err := sharedCtx.Err(); err != nil {
			return nil, err
		}
		if err := m.requireFreshIdentityEvidence(&updated, false); err != nil {
			return nil, err
		}
		return &updated, nil
	})
}

func (m *IdentityManager) cachedStatusNeedsRefresh(vd *VerifiedDomain) bool {
	if vd == nil || vd.record == nil {
		return false
	}
	interval := m.verification.StatusCheckInterval
	return vd.status == nil || interval <= 0 || vd.lastStatusCheckAt.IsZero() || time.Since(vd.lastStatusCheckAt) >= interval
}

func (m *IdentityManager) fetchAgentStatus(ctx context.Context, statusURL string) (*AgentStatus, *tls.Certificate, error) {
	msg, cert, err := m.https.FetchJSON(ctx, statusURL, FetchOptions{AllowedHost: allowedHostFromURL(statusURL), MaxResponseBytes: 64 << 10, RedirectPolicy: RedirectPolicyHTTPS, Revalidate: httputil.Revalidation(ctx)})
	if err != nil {
		return nil, nil, verificationFetchError(ctx, VerificationCodeStatusUnavailable, "dnsid: fetching agent status", err)
	}
	if len(msg) > 64<<10 {
		return nil, nil, NewVerificationError(VerificationCodeRecordInvalid, false, "dnsid: agent status response too large",
			NewValidationError("dnsid: status response exceeds 65536 bytes", nil))
	}
	var status AgentStatus
	if err := json.Unmarshal(msg, &status); err != nil {
		return nil, nil, NewVerificationError(VerificationCodeRecordInvalid, false, "dnsid: parsing agent status", NewParseError("dnsid: invalid agent status JSON", err))
	}
	if err := status.Validate(); err != nil {
		return nil, nil, NewVerificationError(VerificationCodeRecordInvalid, false,
			"dnsid: invalid agent status profile", err)
	}
	state := status.State
	if state != AgentStateActive {
		if status.RevocationReason == "" {
			return nil, nil, NewVerificationError(VerificationCodeStatusNotActive, false, fmt.Sprintf("dnsid: agent status is not %s: %s", AgentStateActive, state), nil, WithAgentState(state))
		}
		return nil, nil, NewVerificationError(VerificationCodeStatusNotActive, false, fmt.Sprintf("dnsid: agent status is not %s: %s (%s)", AgentStateActive, state, status.RevocationReason), nil, WithAgentState(state))
	}
	// lastTransitionAt describes when the state changed, not when this response
	// was generated or fetched. It may legitimately be very old for a stable
	// ACTIVE identity, but it cannot describe a transition in the future.
	if status.LastTransitionAt.After(time.Now()) {
		return nil, nil, NewVerificationError(VerificationCodeStatusNotActive, false,
			fmt.Sprintf("dnsid: agent status lastTransitionAt %s is in the future", status.LastTransitionAt.Format(time.RFC3339)), nil)
	}
	return &status, cert, nil
}

// EvictDomain removes a domain's entry from the verified-domain cache so the
// next VerifyDomain call performs a full re-verification. Domains that fail
// normalization are ignored.
func (m *IdentityManager) EvictDomain(domain string) {
	if d, err := NormalizeFQDN(domain); err == nil {
		m.inFlightMu.Lock()
		defer m.inFlightMu.Unlock()
		m.cache.evict(d, m)
		for key, call := range m.verifying {
			if key.domain == d {
				call.superseded = true
				delete(m.verifying, key)
			}
		}
	}
}

func validateHTTPSURL(raw, field string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return NewValidationError(fmt.Sprintf("dnsid: %s must be an HTTPS URL", field), err)
	}
	return nil
}

func validateManagerFetchURL(raw, allowedHost string, domainBoundary bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid URL: %w", errTLSPolicy, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%w: URL must use https", errTLSPolicy)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL must not include userinfo", errFetchPolicy)
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("%w: URL must not include a fragment", errFetchPolicy)
	}
	if allowedHost != "" && !fetchHostAllowed(u.Hostname(), allowedHost, domainBoundary) {
		return fmt.Errorf("%w: URL host %q does not match allowed host %q", errTLSPolicy, u.Hostname(), allowedHost)
	}
	return nil
}

// fetchHostAllowed reports whether a fetch, or a redirect hop, to host stays on
// the allowed host: equal to it or, when domainBoundary is set, at or under it
// on a DNS-label boundary.
//
// Both names are compared in the canonical form produced by NormalizeDNSName
// (UTS 46 mapping, A-label encoding, ASCII lowercase, no trailing dot): the
// NormalizeFQDN form without the 246-octet identity FQDN limit, since an
// endpoint host such as a status or ek host is an ordinary DNS name and may be
// up to 253 octets. That is the name net/http resolves and presents as TLS SNI, so the boundary is
// enforced on exactly the name that will be dialed. A strings.ToLower
// comparison is not equivalent: Go's ToLower applies simple case mappings,
// under which U+0130 (LATIN CAPITAL LETTER I WITH DOT ABOVE) becomes ASCII
// "i", whereas UTS 46 maps it to "i\u0307" and the label is then
// punycode-encoded. The host "keys.b\u0130gcorp.com" lowercases to a name
// under bigcorp.com while the transport dials "keys.xn--bigcorp-....com".
// Canonical comparison closes that gap for every source of a host name: a TXT
// record, a redirect Location header, or configuration.
//
// A trailing dot is not canonicalized away: host and allowed must agree on
// it, exactly as the byte-wise comparison this replaces required. In practice
// allowed never carries one for a ku or ek fetch (the identity FQDN and gi are
// canonical, and TXTRecord.Validate rejects a trailing dot in those hosts), so
// a redirect to "keys.example.com." is refused, while a status URL whose
// allowed host is its own host keeps matching itself as before.
//
// IP literals are compared as addresses, never on a domain boundary. A host
// that is neither a valid DNS name nor an IP literal is never allowed.
func fetchHostAllowed(host, allowed string, domainBoundary bool) bool {
	if ip := net.ParseIP(host); ip != nil {
		allowedIP := net.ParseIP(allowed)
		return allowedIP != nil && ip.Equal(allowedIP)
	}
	if strings.HasSuffix(host, ".") != strings.HasSuffix(allowed, ".") {
		return false
	}
	canonicalHost, err := NormalizeDNSName(host)
	if err != nil {
		return false
	}
	canonicalAllowed, err := NormalizeDNSName(allowed)
	if err != nil {
		return false
	}
	if domainBoundary {
		return isDomainOrSubdomain(canonicalHost, canonicalAllowed)
	}
	return canonicalHost == canonicalAllowed
}

func isTLSError(err error) bool {
	if errors.Is(err, errTLSPolicy) {
		return true
	}
	var verificationErr *VerificationError
	if errors.As(err, &verificationErr) && verificationErr.Code() == VerificationCodeTLSError {
		return true
	}
	var certificateErr *tls.CertificateVerificationError
	var authorityErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidCertErr x509.CertificateInvalidError
	var rootsErr x509.SystemRootsError
	return errors.As(err, &certificateErr) || errors.As(err, &authorityErr) ||
		errors.As(err, &hostnameErr) || errors.As(err, &invalidCertErr) ||
		errors.As(err, &rootsErr)
}

func parseKeyAgeDuration(value string) (time.Duration, error) {
	switch value {
	case "24h":
		return 24 * time.Hour, nil
	case "7d":
		return 7 * 24 * time.Hour, nil
	case "30d":
		return 30 * 24 * time.Hour, nil
	case "90d":
		return 90 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("dnsid: invalid key age %q", value)
	}
}

func isDomainName(value string) bool {
	if value == "" || strings.Contains(value, ":") || strings.Contains(value, "/") {
		return false
	}
	// An all-numeric top label is an IPv4 literal, not a domain name (RFC 1123 section 2.1).
	top := value[strings.LastIndexByte(value, '.')+1:]
	if strings.Trim(top, "0123456789") == "" {
		return false
	}
	return hostnameRegex.MatchString(value)
}

func allowedHostFromURL(raw string) string {
	u, _ := url.Parse(raw)
	if u == nil {
		return ""
	}
	return u.Hostname()
}

func resolverForDNSServer(server string) ipResolverFunc {
	if server == "" {
		return nil
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "udp", server)
		},
	}
	return resolver.LookupIPAddr
}

func httpClientWithTransportConfig(cfg TransportConfig) (*http.Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var base *http.Client
	if cfg.CABundlePath != "" {
		client, err := httpClientWithCABundle(cfg.CABundlePath)
		if err != nil {
			return nil, err
		}
		base = client
	}
	return newSafeHTTPClientFromWithResolver(base, resolverForDNSServer(cfg.DNSServer), slices.Clone(cfg.PrivateAddressHosts)), nil
}

func httpClientWithCABundle(path string) (*http.Client, error) {
	pem, err := os.ReadFile(path) // #nosec G304 -- The application selects its CA bundle; this is not a peer-supplied path.
	if err != nil {
		return nil, NewParseError(fmt.Sprintf("dnsid: reading CA bundle %q", path), err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ok := pool.AppendCertsFromPEM(pem); !ok {
		return nil, NewParseError(fmt.Sprintf("dnsid: CA bundle %q contains no certificates", path), nil)
	}
	base := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	return newSafeHTTPClientFrom(base), nil
}
