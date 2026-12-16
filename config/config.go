// Package config loads DNSid SDK configuration from sources other than code
// (DNSID_* environment variables, a deployment file, and a DNSid CLI identity directory), merges
// partial results, and constructs an IdentityManager from them.
//
// Loaders parse; constructors default. Each Load function returns only the
// fields present in its source: empty or whitespace-only values are absent,
// nothing is defaulted or derived, and no second source is consulted. Merge
// combines partial results field-wise (later wins; lists replace; LogTrust is
// atomic). Construct fills the dependencies the caller did not supply from
// LogTrust and KeySource, then calls dnsid.NewIdentityManager, which applies
// every default and validation. Configuration-selected operational keys must
// match fresh, verified local publication before Construct returns.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// Loaded is the partial configuration produced by every source. Absent fields
// are their Go zero value; nil slices are absent while empty non-nil slices are
// present and meaningful (an explicit empty allowlist denies all).
type Loaded struct {
	Dnsid     dnsid.Config
	LogTrust  LogTrust
	Registry  Registry
	Foundry   FoundryConfig
	KeySource KeySource
}

// LogTrust selects the lifecycle-log trust used to build a LogRegistry when
// the caller does not inject one. Set one field or combine Managed with
// Profiles. No other combination is valid.
type LogTrust struct {
	// Discovery explicitly trusts current roots from the authenticated lr's HTTPS
	// endpoint. It admits verified unseen origins after mandatory checks and any
	// configured entity acceptance; an entity allowlist is not required.
	Discovery bool
	// Managed selects the SDK-embedded DNSid-managed trust catalog.
	Managed bool
	// Profiles supplies exact-log trust profiles, optionally added to Managed.
	Profiles []c2sptlog.TrustProfile
	// PolicyDocument is an independently trusted C2SP tlog-policy document.
	PolicyDocument []byte
	// PolicyURL is an independently trusted HTTPS trust-policy location.
	PolicyURL string
}

func (t LogTrust) isZero() bool {
	return !t.Discovery && !t.Managed && t.Profiles == nil && t.PolicyDocument == nil && t.PolicyURL == ""
}

// Registry holds registry control-plane settings.
type Registry struct {
	RegistryURL string
	API         dnsid.RegistryAPI
}

// FoundryConfig holds optional account expectations for Known Foundry create.
// These fields do not select a core identity or grant counterparty trust.
type FoundryConfig struct {
	OrganizationID string `json:"organizationId,omitempty"`
	GovernanceID   string `json:"governanceId,omitempty"`
}

// KeySource selects an operational provider and non-secret settings.
// Missing Provider selects file. CLI/key-store paths cannot combine with cloud
// selection or KeyRef. EntityKeyPath independently supplies an entity key.
type KeySource struct {
	Provider string            `json:"provider,omitempty"`
	KeyRef   string            `json:"keyRef,omitempty"`
	Settings map[string]string `json:"settings,omitempty"`
	// CliDirectory is a DNSid CLI identity directory holding private.jwk or
	// <domain>/private.jwk.
	CliDirectory string `json:"cliDirectory,omitempty"`
	// EntityKeyPath is the accountable-entity record-signing key file.
	// LoadCliDirectory resolves config.json entity_key_path against the
	// directory.
	EntityKeyPath string `json:"entityKeyPath,omitempty"`
	// MasterKeyPath is the accountable-entity master key file, required for
	// draft 01 publishing. LoadCliDirectory resolves config.json
	// master_key_path against the directory.
	MasterKeyPath string `json:"masterKeyPath,omitempty"`
	// KeyStorePath is a local key store file readable by dnsid.NewLocalKeyProvider.
	KeyStorePath string `json:"keyStorePath,omitempty"`
}

func (k KeySource) isZero() bool {
	return k.Provider == "" && k.KeyRef == "" && len(k.Settings) == 0 && k.CliDirectory == "" && k.EntityKeyPath == "" && k.MasterKeyPath == "" && k.KeyStorePath == ""
}

// Dependencies are the caller-supplied runtime dependencies for Construct.
// Explicit fields let Construct skip loaded values displaced by the caller.
type Dependencies struct {
	KeyProvider       dnsid.KeyProvider
	EntityKeyProvider dnsid.KeyProvider
	MasterKeyProvider dnsid.KeyProvider
	LogRegistry       *dnsidlog.LogRegistry
	DNSResolver       dnsid.DNSResolver
	HTTPSFetcher      dnsid.HTTPSFetcher
	IdentityCache     *dnsid.IdentityCache
	HTTPClient        *http.Client
}

// LoadEnvironment reads the DNSID_* variables defined by the SDK environment
// schema. A nil getenv reads the process environment. Values are trimmed;
// unset, empty, or whitespace-only variables are absent. Unknown DNSID_*
// variables are ignored. DNSID_DNSSEC_MODE outside auto/validated/required is
// an *dnsid.ArgumentError; DNSID_LOG_POLICY_FILE and
// DNSID_LOG_TRUST_PROFILE_FILE are read and parsed here. DNSID_API_KEY is a
// secret, not loaded configuration; RegistryClientFromEnvironment reads it
// directly without placing it in Loaded.
func LoadEnvironment(getenv func(string) string) (Loaded, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	env := func(name string) string { return strings.TrimSpace(getenv(name)) }
	var l Loaded

	identity := dnsid.IdentityConfig{
		Domain:          env("DNSID_DOMAIN"),
		GovernanceID:    env("DNSID_GOVERNANCE_ID"),
		StatusURL:       env("DNSID_STATUS_URL"),
		LogRef:          env("DNSID_LOG_REF"),
		EntityKeyURL:    env("DNSID_EK_URL"),
		KeyURL:          env("DNSID_KU_URL"),
		PublishProfile:  env("DNSID_PUBLISH_PROFILE"),
		CapabilitiesURL: env("DNSID_CAPABILITIES_URL"),
	}
	if !reflect.ValueOf(identity).IsZero() {
		l.Dnsid.Identity = &identity
	}

	switch mode := dnsid.DNSSECMode(env("DNSID_DNSSEC_MODE")); mode {
	case "", dnsid.DNSSECModeAuto, dnsid.DNSSECModeValidated, dnsid.DNSSECModeRequired:
		l.Dnsid.Verification.DNSSECMode = mode
	default:
		return Loaded{}, dnsid.NewArgumentError("dnsid: DNSID_DNSSEC_MODE must be auto, validated, or required", nil)
	}

	l.Dnsid.Transport.DNSServer = env("DNSID_DNS_SERVER")
	l.Dnsid.Transport.CABundlePath = env("DNSID_CA_BUNDLE")
	for _, host := range strings.Split(env("DNSID_PRIVATE_HOSTS"), ",") {
		if host = strings.TrimSpace(host); host != "" {
			l.Dnsid.Transport.PrivateAddressHosts = append(l.Dnsid.Transport.PrivateAddressHosts, host)
		}
	}

	l.LogTrust.PolicyURL = env("DNSID_LOG_POLICY_URL")
	if path := env("DNSID_LOG_POLICY_FILE"); path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- The application selects its local policy file.
		if err != nil {
			return Loaded{}, dnsid.NewParseError("dnsid: reading DNSID_LOG_POLICY_FILE", err)
		}
		l.LogTrust.PolicyDocument = data
	}
	if path := env("DNSID_LOG_TRUST_PROFILE_FILE"); path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- The application selects its local trust profile.
		if err != nil {
			return Loaded{}, dnsid.NewParseError("dnsid: reading DNSID_LOG_TRUST_PROFILE_FILE", err)
		}
		profile, err := c2sptlog.ParseTrustProfile(data)
		if err != nil {
			return Loaded{}, err
		}
		l.LogTrust.Profiles = []c2sptlog.TrustProfile{profile}
	}

	l.Registry.RegistryURL = env("DNSID_REGISTRY_URL")
	l.Registry.API = dnsid.RegistryAPI(env("DNSID_REGISTRY_API"))
	if err := l.Registry.API.Validate(); err != nil {
		return Loaded{}, err
	}
	l.KeySource.CliDirectory = env("DNSID_CONFIG_DIR")
	l.KeySource.KeyStorePath = env("DNSID_KEY_STORE")
	return l, nil
}

// cliConfig is the snake_case config.json the DNSid CLI writes. Fields that
// are not SDK configuration (server_url, agent_id, environment) are ignored.
type cliConfig struct {
	Domain          string `json:"domain"`
	GovernanceID    string `json:"governance_id"`
	StatusURL       string `json:"status_url"`
	KeyURL          string `json:"ku_url"`
	EntityKeyURL    string `json:"ek_url"`
	EntityKeyPath   string `json:"entity_key_path"`
	MasterKeyPath   string `json:"master_key_path"`
	LogRef          string `json:"log_ref"`
	CapabilitiesURL string `json:"capabilities_url"`
	PublishProfile  string `json:"publish_profile"`
	MaxKeyAge       string `json:"max_key_age"`
}

// LoadCliDirectory reads <dir>/config.json written by the DNSid CLI. An empty
// dir reads ~/.dnsid; DNSID_CONFIG_DIR is not consulted (LoadEnvironment
// carries it as KeySource.CliDirectory). Persisted publication fields map into
// Dnsid.Identity exactly as written: status_url is never derived from
// server_url and no log reference is substituted. The directory becomes
// KeySource.CliDirectory and entity_key_path, resolved against the directory
// of the config.json that carries it, becomes KeySource.EntityKeyPath.
//
// The CLI treats a root config.json as the current-identity pointer: when it
// names a domain and <dir>/<domain>/config.json exists, that per-identity file
// is read instead. A leaf identity directory is read as-is.
func LoadCliDirectory(dir string) (Loaded, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Loaded{}, dnsid.NewArgumentError("dnsid: locating home directory", err)
		}
		dir = filepath.Join(home, ".dnsid")
	}
	configDir := dir
	cfg, err := readCliConfig(configDir)
	if err != nil {
		return Loaded{}, err
	}
	if pointer := strings.TrimSpace(cfg.Domain); pointer != "" {
		if normalized, err := dnsid.NormalizeFQDN(pointer); err == nil {
			if leaf := filepath.Join(dir, normalized); fileExists(filepath.Join(leaf, "config.json")) {
				if cfg, err = readCliConfig(leaf); err != nil {
					return Loaded{}, err
				}
				configDir = leaf
			}
		}
	}
	identity := dnsid.IdentityConfig{
		Domain:          strings.TrimSpace(cfg.Domain),
		GovernanceID:    strings.TrimSpace(cfg.GovernanceID),
		StatusURL:       strings.TrimSpace(cfg.StatusURL),
		KeyURL:          strings.TrimSpace(cfg.KeyURL),
		EntityKeyURL:    strings.TrimSpace(cfg.EntityKeyURL),
		LogRef:          strings.TrimSpace(cfg.LogRef),
		CapabilitiesURL: strings.TrimSpace(cfg.CapabilitiesURL),
		PublishProfile:  strings.TrimSpace(cfg.PublishProfile),
		MaxKeyAge:       dnsid.KeyAge(strings.TrimSpace(cfg.MaxKeyAge)),
	}
	l := Loaded{KeySource: KeySource{CliDirectory: dir}}
	if !reflect.ValueOf(identity).IsZero() {
		l.Dnsid.Identity = &identity
	}
	if p := strings.TrimSpace(cfg.EntityKeyPath); p != "" {
		if !filepath.IsAbs(p) {
			p = filepath.Join(configDir, p)
		}
		l.KeySource.EntityKeyPath = p
	}
	if p := strings.TrimSpace(cfg.MasterKeyPath); p != "" {
		if !filepath.IsAbs(p) {
			p = filepath.Join(configDir, p)
		}
		l.KeySource.MasterKeyPath = p
	}
	return l, nil
}

func readCliConfig(dir string) (cliConfig, error) {
	data, err := os.ReadFile(filepath.Join(dir, "config.json")) // #nosec G304 -- dir is the application-selected CLI configuration directory.
	if err != nil {
		return cliConfig{}, dnsid.NewParseError("dnsid: reading DNSid config", err)
	}
	var cfg cliConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cliConfig{}, dnsid.NewParseError("dnsid: parsing DNSid config", err)
	}
	return cfg, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// Merge applies overlay onto base field-wise: a present overlay field replaces
// the base field, an absent one leaves base unchanged. Slices replace as a
// whole (nil is absent, empty is present). LogTrust is replaced as a whole
// section when overlay sets any variant.
//
// Scalar zero values are absent: overlays cannot clear loaded Identity strings,
// Verification.DNSSECMode or StatusCheckInterval, Transport.DNSServer or
// CABundlePath, Registry.RegistryURL, Foundry fields, or KeySource.EntityKeyPath.
// Operational KeySource fields replace as a group; EntityKeyPath merges separately.
// Non-nil empty slices and maps remain present. To clear a scalar field, edit
// the merged config before passing it to the ordinary constructor.
func Merge(base, overlay Loaded) Loaded {
	if overlay.Dnsid.Identity != nil {
		merged := overlayIdentity(derefIdentity(base.Dnsid.Identity), *overlay.Dnsid.Identity)
		base.Dnsid.Identity = &merged
	}
	if overlay.Dnsid.Verification.DNSSECMode != "" {
		base.Dnsid.Verification.DNSSECMode = overlay.Dnsid.Verification.DNSSECMode
	}
	if overlay.Dnsid.Verification.StatusCheckInterval != 0 {
		base.Dnsid.Verification.StatusCheckInterval = overlay.Dnsid.Verification.StatusCheckInterval
	}
	if overlay.Dnsid.Verification.TrustedEntities != nil {
		base.Dnsid.Verification.TrustedEntities = overlay.Dnsid.Verification.TrustedEntities
	}
	if overlay.Dnsid.Transport.DNSServer != "" {
		base.Dnsid.Transport.DNSServer = overlay.Dnsid.Transport.DNSServer
	}
	if overlay.Dnsid.Transport.CABundlePath != "" {
		base.Dnsid.Transport.CABundlePath = overlay.Dnsid.Transport.CABundlePath
	}
	if overlay.Dnsid.Transport.PrivateAddressHosts != nil {
		base.Dnsid.Transport.PrivateAddressHosts = overlay.Dnsid.Transport.PrivateAddressHosts
	}
	if !overlay.LogTrust.isZero() {
		base.LogTrust = overlay.LogTrust
	}
	if overlay.Registry.RegistryURL != "" {
		base.Registry.RegistryURL = overlay.Registry.RegistryURL
	}
	if overlay.Registry.API != "" {
		base.Registry.API = overlay.Registry.API
	}
	if overlay.Foundry.OrganizationID != "" {
		base.Foundry.OrganizationID = overlay.Foundry.OrganizationID
	}
	if overlay.Foundry.GovernanceID != "" {
		base.Foundry.GovernanceID = overlay.Foundry.GovernanceID
	}
	if overlay.KeySource.Provider != "" || overlay.KeySource.KeyRef != "" || overlay.KeySource.Settings != nil || overlay.KeySource.CliDirectory != "" || overlay.KeySource.KeyStorePath != "" {
		entityKeyPath := base.KeySource.EntityKeyPath
		masterKeyPath := base.KeySource.MasterKeyPath
		base.KeySource = overlay.KeySource
		base.KeySource.EntityKeyPath = entityKeyPath
		base.KeySource.MasterKeyPath = masterKeyPath
	}
	if overlay.KeySource.EntityKeyPath != "" {
		base.KeySource.EntityKeyPath = overlay.KeySource.EntityKeyPath
	}
	if overlay.KeySource.MasterKeyPath != "" {
		base.KeySource.MasterKeyPath = overlay.KeySource.MasterKeyPath
	}
	return base
}

func derefIdentity(p *dnsid.IdentityConfig) dnsid.IdentityConfig {
	if p == nil {
		return dnsid.IdentityConfig{}
	}
	return *p
}

func overlayIdentity(base, o dnsid.IdentityConfig) dnsid.IdentityConfig {
	if o.Domain != "" {
		base.Domain = o.Domain
	}
	if o.GovernanceID != "" {
		base.GovernanceID = o.GovernanceID
	}
	if o.LogRef != "" {
		base.LogRef = o.LogRef
	}
	if o.StatusURL != "" {
		base.StatusURL = o.StatusURL
	}
	if o.PolicyFlags != nil {
		base.PolicyFlags = o.PolicyFlags
	}
	if o.MaxKeyAge != "" {
		base.MaxKeyAge = o.MaxKeyAge
	}
	if o.KeyURL != "" {
		base.KeyURL = o.KeyURL
	}
	if o.EntityKeyURL != "" {
		base.EntityKeyURL = o.EntityKeyURL
	}
	if o.CapabilitiesURL != "" {
		base.CapabilitiesURL = o.CapabilitiesURL
	}
	if o.PublishProfile != "" {
		base.PublishProfile = o.PublishProfile
	}
	return base
}

// Fixed defaults the managed catalog documents; applied to the generic
// factory for profile, policy-document, and policy-URL trust.
const logTrustFreshness = 10 * time.Minute

// Construct builds an IdentityManager from a merged Loaded and the caller's
// dependencies. Caller dependencies win: LogRegistry is built from LogTrust
// only when deps.LogRegistry is nil, and key providers are built from
// KeySource only when Dnsid.Identity is present and the corresponding provider
// is nil. loaded.Dnsid is validated first so invalid configuration never
// triggers a key-file read or policy fetch; dnsid.NewIdentityManager then
// applies every default and validation. Configuration-selected operational keys
// must match fresh, verified local publication before return; missing or invalid
// publication fails closed. Initial setup can inject its operational provider
// and is responsible for its own binding checks.
func Construct(ctx context.Context, loaded Loaded, deps Dependencies) (*dnsid.IdentityManager, error) {
	// Fail on configuration before reading key files or fetching a policy.
	if err := loaded.Dnsid.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTPClient != nil && deps.HTTPSFetcher != nil {
		return nil, dnsid.NewArgumentError("dnsid: HTTPClient and HTTPSFetcher cannot both be supplied", nil)
	}
	configuredOperational := loaded.Dnsid.Identity != nil && !loaded.KeySource.isZero() && deps.KeyProvider == nil
	if configuredOperational {
		if err := ValidateKeySource(loaded.KeySource); err != nil {
			return nil, err
		}
	}
	if deps.LogRegistry == nil && !loaded.LogTrust.isZero() {
		registry, err := LogRegistryFromTrust(ctx, loaded.LogTrust, loaded.Dnsid.Transport)
		if err != nil {
			return nil, err
		}
		deps.LogRegistry = registry
	}
	constructed := false
	if loaded.Dnsid.Identity != nil && !loaded.KeySource.isZero() {
		if deps.KeyProvider == nil {
			kp, err := OperationalKeyProviderFrom(ctx, loaded.KeySource, loaded.Dnsid.Identity.Domain)
			if err != nil {
				return nil, err
			}
			if closer, ok := kp.(io.Closer); ok {
				defer func() {
					if !constructed {
						_ = closer.Close()
					}
				}()
			}
			deps.KeyProvider = kp
		}
		if deps.EntityKeyProvider == nil && loaded.KeySource.EntityKeyPath != "" {
			kp, err := dnsid.NewLocalKeyProvider(loaded.KeySource.EntityKeyPath)
			if err != nil {
				return nil, err
			}
			deps.EntityKeyProvider = kp
		}
		if deps.MasterKeyProvider == nil && loaded.KeySource.MasterKeyPath != "" {
			kp, err := dnsid.NewLocalKeyProvider(loaded.KeySource.MasterKeyPath)
			if err != nil {
				return nil, err
			}
			deps.MasterKeyProvider = kp
		}
	}
	var opts []dnsid.IdentityManagerOption
	if deps.DNSResolver != nil {
		opts = append(opts, dnsid.WithDNSResolver(deps.DNSResolver))
	}
	if deps.HTTPClient != nil {
		opts = append(opts, dnsid.WithHTTPClient(deps.HTTPClient))
	}
	if deps.HTTPSFetcher != nil {
		opts = append(opts, dnsid.WithHTTPSFetcher(deps.HTTPSFetcher))
	}
	if deps.IdentityCache != nil {
		opts = append(opts, dnsid.WithIdentityCache(deps.IdentityCache))
	}
	if deps.LogRegistry != nil {
		opts = append(opts, dnsid.WithLogRegistry(deps.LogRegistry))
	}
	if deps.EntityKeyProvider != nil {
		opts = append(opts, dnsid.WithEntityKeyProvider(deps.EntityKeyProvider))
	}
	if deps.MasterKeyProvider != nil {
		opts = append(opts, dnsid.WithMasterKeyProvider(deps.MasterKeyProvider))
	}
	manager, err := dnsid.NewIdentityManager(loaded.Dnsid, deps.KeyProvider, opts...)
	if err != nil {
		return nil, err
	}
	if configuredOperational {
		if err := verifyConfiguredOperationalKey(ctx, manager); err != nil {
			return nil, err
		}
	}
	constructed = true
	return manager, nil
}

// verifyConfiguredOperationalKey authenticates publication independently of
// selected custody. It never changes either the provider or the publication.
func verifyConfiguredOperationalKey(ctx context.Context, manager *dnsid.IdentityManager) error {
	verified, err := manager.VerifyLocalPublication(ctx)
	if err != nil {
		return err
	}
	if verified == nil || verified.Record() == nil {
		return dnsid.NewValidationError("dnsid: local publication evidence is unavailable", nil)
	}
	profile := verified.Record().Version
	published, err := verified.KeySet().CurrentOperationalSigningKey(profile)
	if err != nil {
		return err
	}
	selected, err := manager.GetKeySet().CurrentOperationalSigningKey(profile)
	if err != nil {
		return err
	}
	selectedThumbprint, err := selected.Thumbprint()
	if err != nil {
		return err
	}
	publishedThumbprint, err := published.Thumbprint()
	if err != nil {
		return err
	}
	if selected.Kid() != published.Kid() || selected.Alg() != published.Alg() || selectedThumbprint != publishedThumbprint {
		return dnsid.NewArgumentError("dnsid: configured operational key does not match verified local publication; use authorized key rotation", nil)
	}
	return nil
}

// LogRegistryFromTrust builds verification-only log bindings from explicit trust.
func LogRegistryFromTrust(ctx context.Context, t LogTrust, transport dnsid.TransportConfig) (*dnsidlog.LogRegistry, error) {
	variants := 0
	for _, set := range []bool{t.Discovery, t.Managed || t.Profiles != nil, t.PolicyDocument != nil, t.PolicyURL != ""} {
		if set {
			variants++
		}
	}
	if variants != 1 || (t.Profiles != nil && len(t.Profiles) == 0) || (t.PolicyDocument != nil && len(bytes.TrimSpace(t.PolicyDocument)) == 0) {
		return nil, dnsid.NewArgumentError("dnsid: LogTrust must select Discovery, Managed with optional Profiles, Profiles, PolicyDocument, or PolicyURL", nil)
	}
	if t.Managed {
		return c2sptlog.NewDnsidManagedVerificationRegistry(ctx, c2sptlog.DnsidManagedVerificationConfig{Transport: transport, AdditionalProfiles: t.Profiles})
	}
	return c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
		Discovery:         t.Discovery,
		TrustProfiles:     t.Profiles,
		PolicyDocument:    t.PolicyDocument,
		PolicyURL:         t.PolicyURL,
		Transport:         transport,
		CheckpointMaxAge:  logTrustFreshness,
		MaxBundleLifetime: logTrustFreshness,
	})
}

// operationalKeyProvider locates the operational key under CliDirectory
// (private.jwk, then <domain>/private.jwk using the effective identity
// domain) or, without a directory, at KeyStorePath.
func operationalKeyProvider(src KeySource, domain string) (dnsid.KeyProvider, error) {
	if src.CliDirectory == "" {
		if src.KeyStorePath == "" {
			return nil, dnsid.NewArgumentError("dnsid: KeySource has no operational key location for the configured identity", nil)
		}
		return dnsid.NewLocalKeyProvider(src.KeyStorePath)
	}
	path := filepath.Join(src.CliDirectory, "private.jwk")
	if _, err := os.Stat(path); os.IsNotExist(err) && domain != "" {
		normalized, err := dnsid.NormalizeFQDN(domain)
		if err != nil {
			return nil, dnsid.NewArgumentError("dnsid: invalid IdentityConfig.Domain", err)
		}
		path = filepath.Join(src.CliDirectory, normalized, "private.jwk")
	}
	return dnsid.NewLocalKeyProvider(path)
}

// IdentityManagerFromEnvironment is Construct(Merge(LoadEnvironment(getenv),
// {Dnsid: overlay}), deps). A nil getenv reads the process environment. With
// no DNSID_DOMAIN the result is a verification-only manager; under `dnsid
// local run`, DNSID_CONFIG_DIR supplies the key files.
func IdentityManagerFromEnvironment(ctx context.Context, getenv func(string) string, overlay dnsid.Config, deps Dependencies) (*dnsid.IdentityManager, error) {
	loaded, err := LoadEnvironment(getenv)
	if err != nil {
		return nil, err
	}
	return Construct(ctx, Merge(loaded, Loaded{Dnsid: overlay}), deps)
}

// IdentityManagerFromDnsid is Construct(Merge(LoadCliDirectory(dir),
// {Dnsid: overlay}), deps). An empty dir reads ~/.dnsid.
func IdentityManagerFromDnsid(ctx context.Context, dir string, overlay dnsid.Config, deps Dependencies) (*dnsid.IdentityManager, error) {
	loaded, err := LoadCliDirectory(dir)
	if err != nil {
		return nil, err
	}
	return Construct(ctx, Merge(loaded, Loaded{Dnsid: overlay}), deps)
}

// RegistryClientFromEnvironment builds a registry client from
// DNSID_REGISTRY_URL, DNSID_REGISTRY_API, and DNSID_API_KEY. A nil getenv reads the process
// environment. The constructor applies the loopback default when the URL is
// absent. Explicit opts are applied after the environment credential and win.
func RegistryClientFromEnvironment(getenv func(string) string, opts ...dnsid.RegistryClientOption) (*dnsid.HTTPRegistryClient, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	loaded, err := LoadEnvironment(getenv)
	if err != nil {
		return nil, err
	}
	if token := strings.TrimSpace(getenv("DNSID_API_KEY")); token != "" {
		opts = append([]dnsid.RegistryClientOption{dnsid.WithAuthToken(token)}, opts...)
	}
	opts = append([]dnsid.RegistryClientOption{dnsid.WithRegistryAPI(loaded.Registry.API)}, opts...)
	return dnsid.NewRegistryClientWithOptions(loaded.Registry.RegistryURL, opts...)
}
