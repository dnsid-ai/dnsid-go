# Compatibility & Support Baseline

This is the support baseline for the `dnsid-go` SDK: which Go toolchains, dependency versions,
and platforms are tested and supported. It is the source of truth for the version numbers echoed
in `go.mod`, `.github/workflows/test.yml`, and the README. Production runtime behavior, key
rotation, revocation, transport, cache, and error guidance are documented in
[OPERATIONS.md](OPERATIONS.md).

## Supported Go versions

| | Version | Notes |
|---|---|---|
| **Minimum** | Go 1.26.10 | The `go` directive in [`go.mod`](go.mod). Building or `go get`ing with an older toolchain fails. |
| **Maximum** | Latest stable | Go's [compatibility promise](https://go.dev/doc/go1compat) covers newer releases; we test against the current stable line. |

CI tests the exact minimum toolchain and the latest stable Go release. The minimum changes only
when the module adopts a newer language or standard-library requirement, including security fixes.

Go 1.26.10 and Go 1.27.3 block the compromised emSign intermediate keys
([CVE-2026-111943](https://github.com/golang/go/issues/82345)). Use Go 1.26.10+
on the 1.26 line or Go 1.27.3+ on the 1.27 line, then rebuild and redeploy
applications. Updating this module or the OS CA bundle alone does not patch an
existing binary.

## CI-validated Go versions

[`.github/workflows/test.yml`](.github/workflows/test.yml) runs the full test suites for all four modules
(root, including `log/c2sptlog`; `key/aws`; `key/gcp`; and `examples/deployment-identity`)
on `ubuntu-latest` with a Go matrix of:

- **`1.26.10`** — the minimum, pinned to the `go.mod` directive.
- **`stable`** — the latest stable release resolved by `actions/setup-go` at run time.

The matrix uses an exact minimum rather than the moving `oldstable` alias, so it
continues to test the security baseline when Go's supported release lines change.
A separate `macos-latest` job uses Go 1.26.10 and runs only
`TestRegisteredGCPConsumer`, `TestRegisteredGCPExternalConsumerModule`, and
`TestRegisteredGCPTransportTrust` in `key/gcp`,
with local TLS/ADC/publication fixtures. It is not a full macOS suite, coverage of
both Mac architectures, a published-module install check, or a live GCP test.

## Module dependency versions

Supported versions are the ones pinned in the module's `go.mod` files. Go's minimal version
selection means these are the *floors*; patch/minor upgrades within the same major version are
expected to work. Cross a major version (e.g. `jwx/v3` → `v4`) only after it is tested here.

Until the SDK reaches v1.0.0, breaking public API changes increment the minor version. Features
increment the minor version and backward-compatible fixes increment the patch version.

<<<<<<< HEAD
### Entity key rotation (master-rooted signing chain)

The SDK implements the base specification's entity-key rotation revision (spec PR #36). This is a
breaking API and wire-format change with no old-format fallback: records signed under the previous
rules do not verify under these rules, and vice versa. Upgrade publishers and verifiers together,
then re-sign and republish records and the `ek` JWKS.

- Publishing requires a master key: pass `dnsid.WithMasterKeyProvider` (config.json
  `master_key_path` / `config.Dependencies.MasterKeyProvider`) alongside the entity key provider.
- `sg=` carries two colon-separated components (signature and signing-key thumbprint), computed
  over a signed record input that binds the signing-key chain root; both `dnsid-draft-01` and
  `DNSid1` selectors use the new format.
- The `ek` JWKS serves the master key plus the signing-key chain with `dnsid_role`/`dnsid_cert`
  members; `GetEntityKeySet` produces it. The exactly-one-key rule still applies to `ku` only.
- New lifecycle event types `ENTITY_KEY_ROTATION` and `ENTITY_KEY_RESET`; ISSUANCE additionally
  records the master key and the chain root's master certificate.
- The `c2sp-tlog` log method is a frozen earlier revision: it cannot carry the new event types or
  the extended ISSUANCE fields (see `SDKConformance().KnownDeviations`); records signed by keys no
  longer served at `ek` fail closed through it.
=======
### Migrating Known Foundry after v0.54.0

This is a breaking change even for builds without the Foundry tag.
DNSid no longer exports `config.FoundryConfig` or `config.Loaded.Foundry`.
Both `config.LoadDeploymentFile` and `config.LoadDocument` reject a top-level
`foundry` section, even if it is empty.

- For DNSid alone, remove that section from the DNSid input and remove references
  to the deleted fields. Keep `dnsid.identity.governanceId` unchanged.
- For mixed files, use `github.com/known-systems/known-go/config` and its
  `LoadDeploymentFile(path)`. Keep the file intact. Use Known's `Loaded` and
  `Merge` for account expectations.
- For the workflow, replace the DNSid Foundry import with
  `github.com/known-systems/known-go/foundry` and remove the `dnsid_foundry`
  build tag. Keep the original key, recovery directory, registry, account and
  name. Known returns `Terminal` for a revoked or retired identity even with
  a new key.

If you need either Known package, stay on DNSid v0.54.0 until a compatible
[Known Go](https://github.com/known-systems/known-go) release is available.

>>>>>>> main
### C2SP trust catalogs and advertised-log trust

Replace `VerificationRegistryConfig.TrustProfile` with `TrustProfiles` and
`config.LogTrust.Profile` with `Profiles`, wrapping a single profile in a slice.
Deployment JSON now uses `"profiles": [profile]`; the old `"profile"` member is
rejected. `DNSID_LOG_TRUST_PROFILE_FILE` still reads one document. Managed trust
accepts `AdditionalProfiles`, or `Managed: true` with `Profiles` through config.
Duplicate selectors and checkpoint origins are constructor errors.

Profiles may contain an empty bundle-key array. Policy parsing now requires
`0x04` witness keys and accepts multiple log lines, but only the key named for
the bound checkpoint origin satisfies its log signature. Public profiles reject
`quorum none`. Convert ordinary Ed25519 witness keys to cosignature verifier keys
before supplying a policy. Log and witness keys must have distinct public-key
bytes, regardless of note encoding or name. Policies permit at most 4,096
directives and group-member references, 32 nested groups, and 4,096 expanded
nodes per group. Catalog and standalone-policy factories route migrations through
the returned registry without acquiring fallback trust.

Checkpoint stores must persist `TrustedC2spCheckpoint.DiscoveryScope` and include
it in exact-state comparisons. Empty means independently configured trust;
discovery requires its exact scope. Ownership is immutable, and the first
checkpoint write atomically consumes an origin slot. The memory store permits
4,096 discovery origins; custom stores need a documented finite limit. Failed
reads that install no checkpoint consume no slot.

New discovery origins are now staged until the complete verification operation
succeeds. The manager also requires status, current-peer, freshness, and any
configured `TrustedEntities` acceptance checks before publication. The allowlist
is optional; an empty list denies all. Provisional evidence is not cached or
shared between invocations. Direct readers publish only after their requested
verification and complete migration chain succeed; preloading alone is not
approval. No new public admission interface or configuration is required.

An older discovery store without scope metadata fails closed. Before reuse,
perform an explicit, fenced adapter migration using independently retained
selector configuration, preserving all checkpoint tuples. Do not infer scope
from a newly fetched profile, delete checkpoints, or create an empty replacement.
Pinned stores with empty scope metadata retain their existing behavior.

`Discovery: true` opts into the advertised HTTPS trust-profile model in
[compliance PR #84](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/84),
with catalogs from [PR #72](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/72).
Discovery stays disabled unless selected; it never supplies fallback roots for
pinned or managed registries. It changes trust bootstrap only. The advertised-log
method amendment is still a draft requiring upstream agreement before release.
See the [verifier example](examples/dynamic-log-trust/) for configuration and
security limits. Existing record, entry, bundle, and checkpoint formats are
unchanged.

### Web Bot Auth draft -01

The Web Bot Auth profile now targets
[draft-ietf-webbotauth-httpsig-protocol-01](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01).
This is a breaking API and wire-format change from draft -00. Upgrade signers,
directory servers, and verifiers together; this profile has no draft -00 fallback.
Explicit `Config.DirectoryURL` values must identify the full directory endpoint;
append `/.well-known/http-message-signatures-directory` to existing origin-only values.

### Unified registration

Ordinary registration now preserves explicit GI/root selectors and omits legacy
selector defaults. A public-key-only request selects the server sandbox default;
set `Environment: "production"` with `Managed: true` explicitly for the supported
legacy production flow. The registry determines hosting even for an exact domain.
Use `CreateAgentWithIdempotencyKey` for retry-safe creation or `RegisterAgent` to
also read publication authority with an organization credential. Retain the
returned immutable ID, publication configuration, and OIDC issuer. Recover
failed attempts from `RegistrationError` with the same request and key; a failure
does not establish that no agent exists. Publication configuration is not trust
policy. Managed Live accepts HTTP 201/202 and validates HTTP 200 named
convergence. Registration challenge fields, `ChallengeRequest`, and
`SubmitChallenge` were removed. The operational signature on ISSUANCE proves
key possession.

### Verification fetch errors

Verification follows compliance commit `1b07343`. Destination-address policy,
URL credentials/fragments, and redirect-count rejections now use the permanent
`VerificationCodeFetchPolicyDenied`. Certificate, non-HTTPS, and forbidden
redirect-host failures remain `VerificationCodeTLSError`.

Unexpected HTTP responses now use `VerificationCodeHTTPError` and expose
`VerificationError.HTTPStatus()`. HTTP 408, 429, and 500–599 are transient;
other unexpected statuses are permanent. `VerificationCodeJWKSUnavailable`
is a core code for transport acquisition failures. Malformed or oversized
JWKS/status responses use `VerificationCodeRecordInvalid`, not an availability
code. Update code-based retry handlers and injected `HTTPSFetcher` error
reporting; see [OPERATIONS.md](OPERATIONS.md) for the full matrix and failure
precedence. The `HTTPSFetcher` method signature is unchanged.

### Managed recovery records and injected clients

Managed issuance and rotation retain the existing `IdempotencyKey` and exact
signed bytes on both APIs. V2 uses the key only as a local recovery identifier
and sends no `Idempotency-Key` header. Existing records need no additional
operation-identifier field or migration.

Prepared-event clients must implement
`RegistryTarget() dnsid.RegistryConfig` with a canonical URL and resolved
`v1` or `v2` API. Wrappers embedding `RegistryPreparedEventClient` forward it
automatically. `SubmitPreparedEvent` takes a final `dnsid.SubmissionSearch`,
which may be nil; wrappers must forward it.

`RegistryClient` now embeds `RegistryPreparedEventClient`. Custom implementations
must provide its preparation/submission methods and `RegistryTarget`, and change
cancel to `CancelAgent(ctx, fqdn, agentID ...string)`. Existing v1 calls without
an ID still work; v1 ignores any supplied cancel ID and cannot protect a replacement
registration. v2 requires the saved stream ID.

Managed issuance and rotation records now contain `registry_target`.
A missing saved API means v1; v2 records always save it explicitly.
Legacy v1 managed issuance and rotation
records may inherit a missing URL from the supplied v1 client. A saved URL or
API must still match before requests; v2 records cannot use this fallback.

### Alternate registry management

Existing callers retain the original `/api/v1` contract. Select
`WithRegistryAPI(RegistryAPIV2)` or `DNSID_REGISTRY_API=v2` for the alternate
server's [OpenAPI contract `0.3.0`](https://github.com/dnsid-ai/server/blob/5b0c813a4f08e9ff03616c1eaa8e5d2e1ea439f8/api/openapi.yaml).
An explicit base URL is required for v2; only v1 can use the loopback default.
The SDK does not read `info.version` or negotiate compatibility. Later server
contracts require separate compatibility validation.

All registry clients now reject redirects, including original `/api/v1` clients
and clients supplied through `WithRegistryHTTPClient`. Configure the final base
URL directly; previous loopback redirect allowances and custom redirect policies
no longer apply to registry management calls.

V2 creation has no keyed replay and rejects unsupported selectors and metadata.
It sends no `Managed`; every v2 registration is registry-managed.
Its immutable ID is `stream_id`; revoke, retire, and cancel send the saved ID
as a query condition. Unregister, Live, and client signature
publication are unavailable. No OIDC issuer is inferred. V2 submission reads
status first and searches verified saved-stream history only when the status
cannot locate the saved bytes. V2 requires a lowercase SHA-256 `entry_hash`
on every chain head and limits capabilities URLs to 256 ASCII characters (256 bytes).
Lifecycle `stream_moved` errors set `RegistrationReplaced` without a status read.
The flag means the saved stream is not current, not that re-registration occurred.
Call `GetRegistration` if the current registration is needed. A 422 validation
refusal needs no follow-up status read.

A v2 list page can contain fewer than the requested limit and still return
`NextCursor`. Continue until that cursor is empty. The server targets 1 MiB per
page but returns an oversized single row alone; Go's 1 MiB response limit still
applies to that row.

`AwaitRegistryManagedPublication` now requires readers to return the immutable
ID, registry URL/API, and publication configuration matching the local identity,
including on v1. Verified publication must also match that configuration and the
local operational key or a verified successor.

See [registry recovery](OPERATIONS.md#registry-contracts-and-recovery) for
supported operations and unresolved-outcome handling.

### Since v0.36.0: breaking C2SP logical-identity correction

This SDK targets DNSid C2SP method revision
`d5a65d06f76eff4db81e50f8767a600d2ca7fc2a` of the C2SP TLog log-method specification (`log-method-extensions/c2sp-tlog-log-method.md` in the DNSid specification repository).
`SDKConformance().LogBindings` now includes that method pin.
Verification selects keys by role and treats `kid` as a label. The method name,
envelope `v:1`, bundle `@v1`, and base C2SP dependency pins are unchanged.

- Replace `Chain.PreviousIndex` / `PreviousLeafHash` with `PreviousEventID`.
  Every scope now requires signed binding context and logical predecessor
  metadata. Use bound `Client` preparation/canonicalization, not the unbound
  hash primitives. `PreparedEvent.EventID()` derives identity excluding signatures.
- Deploy corrected readers, writers, monitors, and bundle producers together.
  Do not run old and corrected writers on the same stream. Inventory histories
  and reconcile outstanding exact-byte submissions before cutover.
- Preserve already-conforming streams (including public ISSUANCE-only histories)
  without re-signing. Terminal histories remain terminal. Incompatible histories
  are retained as historical evidence, not rewritten or continued: use fresh
  identity-instance streams for new histories. There is no old-format fallback.
- `ReadEvent` verifies the requested occurrence under historical signer authority,
  even when it is a later copy. Configured migration verifiers can use
  `Client.RebuildHistoryThrough` for exact-cutoff evidence and proofs. Select the
  source's trust configuration independently; untrusted `prev_lr` never grants trust.
- Application helpers no longer automatically enforce `fl=logchk`. Applications
  that require operation-level log checks must call `VerifyLogEvidence` explicitly.
  JWT/OIDC expiration no longer receives clock-skew grace; all JWT algorithms
  require a nonempty `kid`. See [OPERATIONS.md](OPERATIONS.md) for peer inputs,
  explicit duration options, cache namespaces, and resource limits.

CI pins the shared compliance workflow to a commit. The checked-in corrected bundle
is copied verbatim from `dnsid-sdk-compliance/fixtures/c2sp-stream-bundle-logical-v1.json`;
regeneration belongs there, not in this SDK. The old bundle remains only a
rejection regression. Shared selection and portable-bundle tests cover the
corrected chains; they do not establish full recursive-migration interoperability.

### Migrating from the standalone `log/c2sptlog` module

Starting with v0.18.0, `log/c2sptlog` is distributed as part of the root
`github.com/dnsid-ai/dnsid-go` module. Its Go import path is unchanged, but existing
consumers must remove the standalone module requirement before upgrading. Otherwise, both modules
provide the same package and Go reports an ambiguous import.

```sh
go mod edit -droprequire=github.com/dnsid-ai/dnsid-go/log/c2sptlog
go get github.com/dnsid-ai/dnsid-go@v0.18.0
go mod tidy
```

The standalone module's v0.17 release remains available for consumers that have not migrated, but
it will not receive releases after the package moves into the root module.

### Migrating custom `LogReader` implementations to v0.17.0+

v0.17.0 replaces `LogReader.VerifyIssuance` with two required methods so issuance
binding and operational-key continuity have separate contracts:

- Implement `VerifyBilateralBinding(ctx, input) (BilateralBinding, error)`. Verify the ISSUANCE
  event's entity and operational signatures and its correspondence with `input.Domain`,
  `input.GovernanceID`, `input.EntityKey`, and `input.OperationalKey`. Return the verified initial
  entity and operational key thumbprints and the ISSUANCE timestamp.
- Implement `VerifyOperationalContinuity(ctx, domain, initialOperationalThumbprint,
  currentOperationalThumbprint) error`. Verify the rotation chain from the ISSUANCE operational
  key to the current operational key.
- Implement the optional `LifecycleBindingVerifier` interface when both checks can be performed
  atomically over one consistent log snapshot. `IdentityManager` prefers this method when present
  and otherwise calls the two required `LogReader` methods separately.

### Migrating custom `KeyProvider` implementations to v0.18.0+

v0.18.0 adds two methods required for safe operational-key rotation:

- Implement `SignKey(kid, payload)` so only the active or a pending key can sign. Retained keys
  must not sign.
- Implement `Supersede(kid)` to remove a retained key after its replacement is active and the
  rotation transaction has completed. Keep `Purge` for explicitly deleting pending or retained
  keys.

### Root module ([`go.mod`](go.mod))

| Dependency | Tested version | Role |
|---|---|---|
| `github.com/lestrrat-go/jwx/v3` | v3.2.0 | JOSE — JWK/JWKS, JWS/JWT signing and verification. Major `v3`. |
| `github.com/forcebit/http-message-signatures-rfc9421-go` | v0.0.20 | RFC 9421 HTTP Message Signatures (Web Bot Auth). |
| `golang.org/x/net` | v0.58.0 | `publicsuffix` and `idna` for FQDN handling. |
| `github.com/transparency-dev/formats` | v0.1.1 | Transparency-log checkpoint formats (`log/c2sptlog` only). |
| `golang.org/x/mod` | v0.41.0 | Module version parsing (`log/c2sptlog` only). |

### `key/aws` submodule ([`key/aws/go.mod`](key/aws/go.mod))

| Dependency | Tested version | Role |
|---|---|---|
| `github.com/aws/aws-sdk-go-v2` | v1.43.0 | AWS SDK v2 core. |
| `github.com/aws/aws-sdk-go-v2/service/kms` | v1.55.0 | KMS-backed key provider. |

### `key/gcp` submodule ([`key/gcp/go.mod`](key/gcp/go.mod))

This opt-in nested module does not add Google dependencies to core SDK consumers.
These are its direct requirement pins (module floors), not live-cloud service compatibility proof;
the root SDK requirement is locally replaced by `../..` in this repository.

| Dependency | Pinned version | Role |
|---|---|---|
| `cloud.google.com/go/kms` | v1.36.1 | Official Google Cloud KMS client. |
| `github.com/dnsid-ai/dnsid-go` | See [`key/gcp/go.mod`](key/gcp/go.mod) | Root SDK integration (local replacement above). |
| `github.com/googleapis/gax-go/v2` | v2.27.0 | Google API call options. |
| `github.com/lestrrat-go/jwx/v3` | v3.2.0 | JOSE key representation. |
| `google.golang.org/api` | v0.304.0 | Google client/authentication options and transport. |
| `google.golang.org/grpc` | v1.84.0 | gRPC transport. |
| `google.golang.org/protobuf` | v1.36.12 | Protocol buffer messages and wrappers. |

## Platform compatibility matrix

The SDK is pure Go with no build tags gating OS/arch, so it builds and runs anywhere the Go
toolchain targets. Tested and support tiers:

| OS / arch | Status | Notes |
|---|---|---|
| linux/amd64 | **Tested in CI** | `ubuntu-latest` GitHub runner. Primary support target. |
| linux/arm64 | Supported | Not in CI; no platform-specific code, expected to work. |
| darwin/amd64, darwin/arm64 | Supported | Primary development platform (arm64); scoped GCP fixtures on `macos-latest`, not the full suite or both architectures. |
| windows/amd64 | Supported | No platform-specific code; DNS/system-resolver behavior differs (see below). |
| wasm, other GOOS/GOARCH | Not supported | Untested; the OS stub-resolver dependency (below) makes `js/wasm` in particular unreliable. |

Full-suite CI exercises **linux/amd64**; the separate macOS job covers only the GCP fixtures
described above. Other platform support is by construction (no platform-specific code),
not full-suite continuous testing.

File-backed `LocalKeyProvider` writes additionally require working file and parent-directory
`os.File.Sync` support. Filesystems/platforms that reject directory sync (including Windows)
return `ErrKeyStoreDurability` after publication rather than acknowledging durable storage.
Use a suitable external key provider on those platforms; in-memory keys and verification
are unaffected. See [local key-store operations](OPERATIONS.md#local-key-store-durability-and-ownership).

## Enterprise deployment notes

### cgo

No cgo is required. The SDK builds with `CGO_ENABLED=0` and produces static binaries. One caveat:
the default DNS resolver uses the OS stub resolver via `net.Resolver`, whose behavior depends on
Go's netgo/netcgo resolver selection (see DNSSEC below). Set `GODEBUG=netdns=go` for deterministic
pure-Go resolution across platforms.

### DNSSEC

The built-in resolver (`net.Resolver`) performs **no DNSSEC validation** and always reports
`DNSSECStateUnknown` — the Go standard library does not expose the AD/CD bits, so an in-transit
DNSSEC failure is invisible. The default `DNSSECModeAuto` accepts `VALID`, `UNSIGNED`, and `UNKNOWN`
but rejects `FAILED`. `DNSSECModeValidated` additionally rejects `UNKNOWN`, while
`DNSSECModeRequired` accepts only `VALID`. Integrators using either stricter mode **must** supply a
DNSSEC-aware `DNSResolver` via `WithDNSResolver` — e.g.
one backed by `miekg/dns` against a trusted validating server, or a local `unbound`. This is a
protocol/deployment requirement, not a per-platform one, but the resolver you plug in may carry its
own platform constraints.

### FIPS

The SDK uses `crypto/*` from the standard library and does not bundle its own crypto. For
FIPS 140-3 validated operation, build with the Go native FIPS mode (`GOFIPS140=v1.0.0` /
`GODEBUG=fips140=on`, Go 1.24+) or a FIPS-certified toolchain. Cryptographic algorithm choices for
DNSid JWTs/JWS are governed by the protocol profile, not by this SDK's build configuration.
