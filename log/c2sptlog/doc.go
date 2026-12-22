// Package c2sptlog binds DNSid lifecycle logs to C2SP transparency logs: it
// reads, verifies, and writes DNSid lifecycle events stored as entries in a
// tiled Merkle log that follows the C2SP tlog-tiles, tlog-checkpoint,
// tlog-witness, and tlog-policy specifications (see PinnedSpecificationVersions
// for the exact pinned versions).
//
// Status: this method implements the core event set of the previous base
// DNSid revision and does not yet conform to the current base revision: it
// does not carry the entity-key events (ENTITY_KEY_ROTATION,
// ENTITY_KEY_RESET), the master-signed REVOCATION path, or the extended
// ISSUANCE fields (the accountable entity master public key material and the
// chain-root master certificate). Its event envelope is frozen; writing an
// entity-key event is rejected, an ISSUANCE carrying the extended entity-key
// fields is rejected rather than silently reduced (draft 01 publishers must
// record ISSUANCE through a method that can carry the master anchor), and sg
// verification under record-signing keys absent from the live ek endpoint
// fails closed because chain status cannot be established through this
// method. A revision of this method covering them is planned (see
// SDKConformance KnownDeviations).
//
// The log method is "c2sp-tlog". An identity record references a stream with
// an lr value of the form c2sp-tlog:<scope>:<log-prefix>#<stream-id>
// (Reference); individual entries are addressed by appending @<index>. Client
// implements the log package's LogReader interface on top of a Source that
// supplies inclusion-proven entries, a Policy that verifies signed checkpoints
// and witness cosignature quorums, and an optional Appender for writes.
// NewVerificationRegistry provides the standard verification setup:
//
//	registry, err := c2sptlog.NewVerificationRegistry(ctx,
//		c2sptlog.VerificationRegistryConfig{
//			PolicyURL:      "https://policy.example/dnsid-policy",
//			ExpectedOrigin: "tlog.example/log", // Reference.Origin of the record's lr
//		})
//
// TrustProfiles supplies a nonempty catalog of independently accepted profiles.
// Each exact scope and log prefix retains its own policy and bundle signers.
// Duplicate selectors or checkpoint origins are rejected. Migration predecessors
// route through the returned registry under their own exact trust selection.
// Empty bundle-key arrays select the bounded scanner. NewDnsidManagedVerificationRegistry is
// the separately named, opt-in factory for SDK-embedded Identity Digital trust
// roots and supports caller AdditionalProfiles without replacing managed trust;
// the generic factory never selects those roots implicitly. The policy
// URL is caller-selected trusted configuration and is never derived from an
// unverified log reference. The factory uses one bounded, redirect-free,
// rebinding-resistant ResourceFetcher for policy and standard log resources;
// custom fetchers must declare all public-read SecurityGuarantees. Supplying
// independently trusted BundleVerifiers and MaxBundleLifetime makes verified
// per-domain stream bundles the preferred source; RequireStreamBundle disables
// raw-scan fallback for deployment checks. Configure CheckpointMaxAge to enable
// fresh logged-state and non-revocation checks, which otherwise fail closed.
// Checkpoint growth reuses an already verified complete scan, then an explicit
// consistency proof source, then candidate-authenticated hash tiles. Built-in
// readers use tiles in both preferred- and required-bundle modes; consistency
// failures never trigger a raw scan. Advanced deployments can compose
// ParsePolicy, NewScanSource, Register, and a durable checkpoint store directly.
//
// Discovery explicitly delegates trust to the authenticated record's advertised
// HTTPS log. It fetches exactly <log-prefix>/dnsid-trust-profile, validates its
// exact selector, and reuses the ordinary profile reader. MaxBundleLifetime is
// required. Discovery is mutually exclusive with all other trust inputs and
// performs no network I/O at construction. Each uncached operation fetches a
// new immutable profile snapshot, including migration predecessors. Root changes
// never reset checkpoint continuity. The endpoint controls log, witness, and
// bundle roots; this mode does not establish independent witness operation or
// change TrustedEntities. Explicit discovery opt-in admits verified unseen logs
// without an entity allowlist. If TrustedEntities is configured, it must accept
// the verified entity; an empty list denies all. See examples/dynamic-log-trust.
//
// New-origin checkpoints, including migration predecessors, remain invocation-local
// until the complete requested verification succeeds. IdentityManager also waits
// for status, current-peer, freshness, and any configured acceptance checks before
// publication or caching. Discovery acquisitions do not share provisional evidence
// between invocations; ordinary verified-domain cache hits remain available.
// Direct-reader verification approves its target and fully verified predecessors,
// but profile retrieval or preloading alone does not. No successful result depends
// on an uncommitted checkpoint. Authorized multi-origin publication is not a
// transaction: retain and reconcile checkpoints installed before a later failure.
// Private-host allowances include counterparty-selected paths and HTTPS ports
// before acceptance; record authentication does not authorize internal access.
//
// The default checkpoint store is restart-ephemeral. Inject durable storage for
// rollback protection across restarts. Never share checkpoint storage between
// discovery and pinned/managed trust for the same origin, or between registries
// using different policies for that origin. DiscoveryScope is committed with
// the first accepted checkpoint, survives reopening durable storage, and cannot
// change on replacement. Discovery rejects existing records without its scope
// marker. The memory store admits at most 4096 discovery origins and continues
// serving existing origins at capacity; failed reads install no ownership.
// Custom stores must preserve the marker and enforce a finite admission limit.
// Valid counterparties can exhaust capacity, including without an entity allowlist.
// Bound verification targets where feasible; rate limits alone do not prevent
// exhaustion. Recovery increases capacity or migrates all retained state under
// fenced administration, never by automatic expiry, eviction, or trust reset.
//
// Every event is an entity- or operational-key-signed JCS-canonical JSON
// envelope. Verification replays a domain's entries in log order, checks the
// lifecycle signature chain (ISSUANCE bilateral signatures, rotation
// old-key/new-key signatures, entity signatures on later events), and logical
// predecessor metadata (Chain) in every scope. EventID excludes signatures;
// signature-only copies never advance state. Indexes and exact complete entry
// bytes remain inclusion evidence. DNSidMethodRevision pins this breaking
// pre-1.0 correction; old index/leaf chains are not accepted. A
// TrustedC2spCheckpointStore protects verified checkpoints against rollback.
//
// Multi-party signing flows use PreparedEvent: Client.PrepareEvent builds the
// unsigned envelope, Client.SignPreparedEvent collects each SignerRole
// signature, and Client.WritePreparedEvent appends the exact signed bytes.
// ParsePreparedIssuance returns a validated registry-prepared ISSUANCE and its
// client bound to the signed lr; callers must still check expected identity and
// keys before countersigning. Later events use Client.ParsePreparedEvent with
// the identity's verified reference, never a reference from the response body.
// VerifyStreamBundle verifies an offline, producer-signed evidence bundle
// without network access. RebuildHistoryThrough supplies exact-cutoff source
// evidence for migration verification, including valid later copies of the final
// logical event. Convenience factories resolve predecessors through their
// returned registry; lower-level clients can inject a MigrationVerifier.
//
// See https://docs.dnsid.ai for protocol guides and account setup.
package c2sptlog
