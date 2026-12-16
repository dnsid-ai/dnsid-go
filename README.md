# dnsid-go

**[Upgrade to 0.52.0](UPGRADING-0.52.0.md)** — Check AWS key IDs and finish pending rotations before upgrading.

**The Go SDK for DNSid — verify who an agent is, who governs it, and whether it's still live,
straight from DNS.**

DNSid binds an agent to a domain: a signed `_dnsid` TXT record names the agent's governing
organization (`gi`), accountable-entity record-signing key set (`ek`), and agent runtime key set
(`ku`); a status endpoint reports whether the agent is `ACTIVE` or `REVOKED`. This SDK resolves and
verifies that chain, and signs on the agent's behalf — DNSid JWTs (JOSE profile), OIDC tokens, and
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/) HTTP
Message Signatures (RFC 9421).

## Install

```sh
go get github.com/dnsid-ai/dnsid-go
```

Requires Go 1.26.10 or newer (matches the `go` directive in `go.mod`). See
[Compatibility](#compatibility).

## Verify a domain

```go
package main

import (
	"context"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Set DNSID_LOG_TRUST_PROFILE_FILE to an independently trusted profile first.
	idm, err := config.IdentityManagerFromEnvironment(ctx, nil, dnsid.Config{}, config.Dependencies{})
	if err != nil {
		panic(err)
	}

	verified, err := idm.VerifyDomain(ctx, "your-agent.example")
	if err != nil {
		panic(err)
	}

	fmt.Println("domain:", verified.Domain())
	fmt.Println("governance:", verified.Record().GovernanceID)
	fmt.Println("status:", verified.Status().State)
}
```

Replace the placeholder `your-agent.example` with a published DNSid-enabled domain. `VerifyDomain` resolves its `_dnsid`
record, verifies the record-signing and runtime JWKS selected by its profile, and queries the status
endpoint—all over SSRF-safe, DNS-rebinding-resistant transport. The default `auto` DNSSEC policy
accepts the built-in resolver's `UNKNOWN` validation state, while still rejecting a resolver-reported
`FAILED` state. Applications that require a definitive validation result must inject a DNSSEC-aware
resolver and select `validated` or `required` mode.

## TXT record versions

The `_dnsid` record's `v` tag selects its signed behavior profile; it is not the SDK release
version. This SDK:

- publishes new records with `v=dnsid-draft-01`
- verifies both `v=dnsid-draft-01` and `v=DNSid1`
- preserves the exact parsed `v` value when canonicalizing and verifying a signature
- rejects dated draft identifiers, legacy aliases, and unknown future selectors

While DNSid version 1 remains an Internet-Draft, `dnsid-draft-01` is the immutable submitted-draft
selector and the only publishable profile. Pre-RFC `DNSid1` is verification-only and selects the
latest submitted draft fully supported by that SDK release; it must not be rewritten to the
numbered selector because `v` is part of the signed content. When version 1 becomes an RFC,
`DNSid1` freezes to that RFC behavior and becomes the version 1 publish selector.

In Go, `dnsid.DefaultPublishProfile` reports the current publish selector. `dnsid.Version` reports
the Go module release; the two versions are intentionally separate.

## Entity keys: master key and signing-key chain

Draft 01 gives the accountable entity a two-tier key hierarchy. An offline **master key**
(`dnsid.WithMasterKeyProvider`) certifies the root of a **signing-key chain** of record-signing
keys (`dnsid.WithEntityKeyProvider`); each later signing key is certified by its predecessor.
The current signing key signs the `_dnsid` record (`sg=` now carries
`<signature>:<signing-key-thumbprint>`) and lifecycle events. The `ek` JWKS serves the master key,
the current key, and every superseded key of the chain, marked with the `dnsid_role` JWK member and
carrying certificates in `dnsid_cert`; `GetEntityKeySet` produces exactly that set.

Rotate the record-signing key without touching DNS or the master key:

```go
rot, err := idm.RotateEntityKey()                 // pending successor + signed ENTITY_KEY_ROTATION
// record rot.Event in the lifecycle log of every affected DNSid first, then:
err = idm.CommitEntityKeyRotation(rot)            // activate; republish GetEntityKeySet()
```

After a compromise, `ResetEntityKeyChain(reason)` / `CommitEntityKeyReset` replace the whole chain
under a master-signed `ENTITY_KEY_RESET`. Verifiers classify every verified record through
`VerifiedDomain.EntityKeyChainStatus` (current, superseded, or replaced-chain, with the reset's
reason and time) and fail closed when a signing key's chain status cannot be established.

## Packages

| Import | What it does |
|---|---|
| `github.com/dnsid-ai/dnsid-go` | Core SDK: `IdentityManager`, domain verification, TXT record parse/create, JWKS/JWK, key providers, typed errors. |
| `.../dnsid-go/jose` | Create and verify DNSid JWTs, compact JWS, and RFC 9449 DPoP proofs. |
| `.../dnsid-go/oidc` | Exchange assertions for Bearer or DPoP tokens and verify Bearer tokens. |
| `.../dnsid-go/httpsig` · `.../webbotauth` | RFC 9421 HTTP Message Signatures and the Web Bot Auth profile. |

## DPoP (RFC 9449)

Use a dedicated, persistent Ed25519 or P-256 key for DPoP. The OIDC profile
still signs the grant assertion with the agent's operational key. Exchange
requires Bearer unless you supply `DPoP`:

```go
signer := jose.DPoPSigner{KeyProvider: proofKey}
token, err := profile.GetOIDCToken(ctx, oidc.OIDCTokenExchangeOptions{
    Issuer: issuer, Audience: audience,
    DPoP: &oidc.OIDCDPoPOptions{Signer: signer},
})
if err != nil {
    return err
}
signer.ExpectedJKT = token.DPoPJKT
signed, err := jose.AttachDPoPProof(req, signer, token.AccessToken, resourceState)
if err != nil {
    return err
}
```

Keep the thumbprint with the credentials across restarts. Key rotation does
not rebind them. Send `signed` once over HTTPS with redirects and retries
disabled. Call `jose.ReadDPoPResourceResponse` even on success and keep the
returned state per resource server (initially nil). Pass issuer nonces from
`TokenExchangeError` or `OIDCTokenResponse` only to that issuer. For a
`use_dpop_nonce` challenge, check that the request is safe to repeat and
create a new proof within the original deadline.

On the server, call `jose.VerifyDPoPProof` with the configured purpose, the
original headers and the actual path under a trusted external HTTPS origin.
Do not take the origin from untrusted forwarding headers. Supply an atomic
replay store shared by all replicas and require the nonce once issued. For
resource requests, validate the exact access token and its permissions in
`ValidateToken`. Return its authenticated `cnf.jkt` and expiry. The Bearer
verifier rejects tokens with `cnf`. A standalone proof establishes key
possession only. DPoP does not cover the query, body, or other headers.

## Negotiated signed responses

Request signing alone does not authenticate the responder. Opt in through the
HTTP-signature profile:

```go
client := profile.CreateSignedHTTPClient(baseClient, httpsig.SigningOptions{
    ResponseSignature: &httpsig.ResponseSignatureOptions{
        ExpectedDomain: "service.example",
        AdditionalComponents: []httpsig.ComponentIdentifier{{Name: "content-type"}},
    },
})
response, err := client.Do(request)
```

The client requires HTTPS and verifies every response, including HTTP errors,
before returning its content. It uses a fresh challenge per send, rejects
automatic redirects, and does not cache responses. A standard `*http.Transport`
is cloned with transparent decompression disabled; connection reuse and HTTP/2
remain enabled. See [OPERATIONS.md](OPERATIONS.md#negotiated-response-authentication)
for bounds and hosting requirements.

Servers wrap handlers with `profile.ResponseSigningMiddleware(handler)`, or
explicitly call `profile.SignRequestedHTTPResponse(request, response)` before
sending a finalized response. Servers must still verify and authorize
requests; response signing does neither.

Standalone request helpers only prepare negotiation. Retain an unmodified prepared
request and an independent original response-policy snapshot, then call
`VerifySignedHTTPResponse` with the current server connection's trusted peer
evidence. The expected domain is local policy, may differ from the endpoint host,
and does not replace configured entity acceptance.

Only covered metadata is authenticated. `Content-Type`, `Content-Encoding`, and
`Location` are not covered by default; request them through `AdditionalComponents`
when needed. Response authentication occurs after request data is sent and does
not replace TLS confidentiality.

## Registry selection

Management calls default to the original `/api/v1` contract. For the alternate
server, use `dnsid.WithRegistryAPI(dnsid.RegistryAPIV2)` or
`DNSID_REGISTRY_API=v2`. Public document/log URLs and verification trust are
independent. Alternate creation replay and lifecycle guarantees differ; see
[registry contracts and recovery](OPERATIONS.md#registry-contracts-and-recovery).
For local registration through verified log issuance with either API, see
[`examples/registry-issuance`](examples/registry-issuance/), including
[v1-to-v2 migration points](examples/registry-issuance/README.md#migration-points).

## Next steps

- **[QUICKSTART.md](QUICKSTART.md)** — sign as an agent, mint a JWT, and sign an HTTP request.
- **[Trust policy example](examples/trust-policy/)** — status interval, entity-key pins, and log/bundle trust. [Full guide](https://docs.dnsid.ai/sdk-trust-policy/).
- **[Multiple log providers](examples/multiple-log-providers/)** — configure an exact-log trust catalog, optionally alongside managed logs.
- **[Dynamic log trust](examples/dynamic-log-trust/)** — configure a verifier to trust advertised HTTPS log profiles, with separate entity acceptance.
- **[Key rotation example](examples/key-rotation/)** — local keys, testnet publication, and durable restart recovery.
- **[examples/](examples/)** — runnable programs for domain verification, key rotation, and Web Bot Auth.
- **[docs.dnsid.ai](https://docs.dnsid.ai)** — protocol docs and account setup.

## Compatibility

| | Supported |
|---|---|
| **Go** | 1.26.10 (minimum, per `go.mod`) through the latest stable release. CI tests `1.26.10` and `stable`. |
| **Platforms** | linux/amd64 tested in CI; scoped GCP fixtures also run on `macos-latest` (see [COMPATIBILITY.md](COMPATIBILITY.md)). linux/arm64, darwin, and windows/amd64 supported (pure Go, no platform-specific code). |
| **Crypto/cgo** | Pure Go, builds with `CGO_ENABLED=0`. Standard-library crypto; FIPS via Go's native FIPS mode. |
| **DNSSEC** | `auto` works with the built-in resolver and rejects known validation failures. `validated` and `required` need a DNSSEC-aware resolver supplied via `WithDNSResolver`. |

Full details, including tested dependency versions and enterprise deployment notes, are in
**[COMPATIBILITY.md](COMPATIBILITY.md)**. Production runtime behavior, key rotation, revocation,
transport, cache, and error guidance are in **[OPERATIONS.md](OPERATIONS.md)**.

## Security & trust

**Official sources.** Source: `github.com/dnsid-ai/dnsid-go`. Package: `github.com/dnsid-ai/dnsid-go` on the Go module proxy (`pkg.go.dev/github.com/dnsid-ai/dnsid-go`). Releases: GitHub Releases on
this repository, each with a CycloneDX SBOM attached. Forks, mirrors, and similarly named packages
are not maintained by us. Report vulnerabilities per [SECURITY.md](https://github.com/dnsid-ai/dnsid-go/security/policy); never in a public issue.

**Software is not identity.** This SDK ships no private keys or credentials; its optional embedded
log trust profiles do not grant an identity. A DNSid identity is proven by control of a DNS zone,
an agent private key, and the registry's published status. Possessing, forking,
or modifying this code grants none of those: an unofficial build cannot mint or inherit anyone's identity.

**What it does on the network.** Core verification contacts hosts selected by the domain being verified
and your resolver. Optional cloud providers also use provider defaults and credential discovery:

- DNS TXT lookup of `_dnsid.<domain>` through your system resolver (no hardcoded resolver)
- HTTPS GET to the JWKS and status URLs published in that TXT record
- Opt-in only, never contacted unless you configure them: `https://log.dnsid.ai` / `log.dev.dnsid.ai` / `log.partners.dnsid.ai` / `log.stg.dnsid.ai` / `log.knownsystems.ai` / `log.dev.knownsystems.ai` / `log.stg.knownsystems.ai` (C2SP transparency log via `log/c2sptlog`, bundled public trust roots), cloud KMS endpoints via `key/aws` or `key/gcp`
- `key/gcp` uses the official Google KMS client over gRPC/TLS (default `cloudkms.googleapis.com:443`). Opening fetches the public key; signing sends the raw payload to KMS, not just a digest. Application Default Credentials (ADC) discovery may probe metadata; token acquisition and refresh vary by environment and credential type (for example OAuth token service, STS federation, IAM Credentials impersonation, or configured external credential sources). Some flows use self-signed JWTs without token exchange. Endpoint/auth options and credential configuration can change destinations; this is not a fixed egress allowlist or a claim that every flow calls all these services. See [provider lifecycle](docs/reference/key-gcp.md) and [transport operations](OPERATIONS.md#proxy-and-tls-options).
- The DNSid SDK itself has no telemetry, usage reporting, update checks, or crash reporting; this does not describe every upstream cloud-client option or feature

**Logging.** The SDK has no logger; errors are returned to the caller. It warns on stderr if a
custom HTTP transport cannot be safely preserved.

**Hosted endpoints.** `api.dnsid.ai` and `log.dnsid.ai` are operated separately from this SDK under their
own terms. Nothing in this repository is an availability, uptime, or support commitment for them.

**For your privacy notice.** Using this SDK causes your system to make DNS and HTTPS requests to the domains
you verify and to the JWKS/status hosts they publish. It sends them nothing about your users. If you enable
the registry or transparency-log clients, requests also go to DNSid-operated endpoints; disclose that where
your notice requires it. Optional cloud key providers also contact their cloud and authentication/credential
sources; assess the configured destinations and data sent, including the raw signing payload sent by
`key/gcp`.

## License

Licensed under the [Apache License 2.0](LICENSE.txt).
