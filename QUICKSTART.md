# dnsid-go quick start

**Verify a DNSid domain, then act as an agent: mint a DNSid JWT and sign an HTTP request — all from
Go, in a few minutes.**

Step 1 needs explicit log trust, but no local signing key. Steps 2–4 sign on an agent's behalf,
so they need a DNSid identity, created with the DNSid CLI — locally with `dnsid local`, or
hosted with `dnsid init`.

## Prerequisites

| Tool | For |
|---|---|
| **Go 1.26.10+** — [go.dev/dl](https://go.dev/dl/) | building and running the SDK |
| **DNSid CLI** (`dnsid`) — [docs.dnsid.ai](https://docs.dnsid.ai) | Steps 2–4: `dnsid local up` (Docker) or `dnsid init` to create an agent identity |

```sh
go get github.com/dnsid-ai/dnsid-go
```

## Step 1 — Verify a domain (no identity required)

A verify-only `IdentityManager` needs no key, but does need log trust. Give it a DNSid-enabled
domain and it resolves the `_dnsid` record, verifies the profile-selected record-signing and runtime JWKS, and queries the
status endpoint. The current SDK accepts exact `v=dnsid-draft-01` and `v=DNSid1` records. It
preserves the selector as signed; `DNSid1` is verification-only until version 1 becomes an RFC.
The default `auto` DNSSEC policy works with the built-in resolver: it preserves an `UNKNOWN`
validation state but rejects any resolver-reported validation failure. Use a DNSSEC-aware resolver
with `validated` or `required` mode when the application needs stronger DNSSEC assurance.

```go
ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
defer cancel()

// Set DNSID_LOG_TRUST_PROFILE_FILE to an independently trusted profile first.
idm, err := config.IdentityManagerFromEnvironment(ctx, nil, dnsid.Config{}, config.Dependencies{})
if err != nil {
	log.Fatal(err)
}
verified, err := idm.VerifyDomain(ctx, "your-agent.example")
if err != nil {
	log.Fatalf("invalid: %v", err)
}
fmt.Printf("%s  governance=%s  status=%s\n",
	verified.Domain(), verified.Record().GovernanceID, verified.Status().State)
```

Runnable version: [`examples/validate-domain`](examples/validate-domain).

```sh
DNSID_LOG_TRUST_PROFILE_FILE=/path/to/trusted-profile.json \
  go run ./examples/validate-domain your-agent.example
```

Replace the placeholder `your-agent.example` with a published DNSid-enabled domain. Choose log trust based on the
log you expect to verify:

- **DNSid-managed development, production, or partner logs:** the SDK includes reviewed trust profiles.
  Opt in from Go code (instead of the environment loader above):

  ```go
  idm, err := config.Construct(ctx, config.Loaded{
      LogTrust: config.LogTrust{Managed: true},
  }, config.Dependencies{})
  ```

  This is not an environment-variable default and does not trust local or third-party logs.
- **Local CLI registry:** provision `bob.test`, then `eval "$(dnsid local env bob)"`
  supplies its identity/key paths, `DNSID_LOG_POLICY_URL`, and local DNS/CA settings.
  With that identity and configured key loaded, startup requires bob's own fresh,
  verified publication to match the key and its required DNS/HTTPS/log paths to be
  reachable, even when verifying another target. A manager without identity/key
  selection skips that own-key check, not log trust or network requirements;
  see the [example README](examples/validate-domain/README.md).
- **Other logs or independently pinned policy:** set `DNSID_LOG_TRUST_PROFILE_FILE` (preferred
  for stream-bundle verification), `DNSID_LOG_POLICY_FILE`, or an independently trusted
  `DNSID_LOG_POLICY_URL`. Do not derive trust from the unverified `DNSID_LOG_REF`.

See [config.LogTrust](docs/reference/config.md#LogTrust) and
[C2SP verification](docs/reference/log-c2sptlog.md#NewDnsidManagedVerificationRegistry)
for the API details.

## Step 2 — Load your agent identity

**Local (default).** Start the local registry and run your program as an agent under it:

```sh
dnsid local up --zone test              # local registry, DNS, and CA in Docker
dnsid local run my-agent -- go run .    # registers my-agent if needed, runs with DNSID_* set
```

`dnsid local run` exports `DNSID_CONFIG_DIR` (the agent's identity) plus `DNSID_REGISTRY_URL` and
`DNSID_API_KEY` for the local registry. To export the same variables into your shell instead:
`eval "$(dnsid local env my-agent)"`. Nothing talks to a hosted service; the SDK's registry client
defaults to `http://127.0.0.1:7755` and `config.RegistryClientFromEnvironment(nil)` picks up the
exported URL and key.

**Hosted.** Log in and create an identity once, then set `DNSID_REGISTRY_URL` and `DNSID_API_KEY`
from the console for any registry calls:

```sh
dnsid auth login                                   # one-time org login -> ~/.dnsid/auth.json
dnsid init --env production --domain <your-fqdn>   # agent identity     -> ~/.dnsid/<your-fqdn>/
```

For the alternate server, set `DNSID_REGISTRY_API=v2` with its registry URL.
Keep the default for the original registry. The alternate requires a separate
issuance step before publication; it has no creation replay, Foundry/Live, or
OIDC issuer. See [supported operations and recovery](OPERATIONS.md#registry-contracts-and-recovery)
before creating an identity. Public document and log URLs do not change.

Under `dnsid local run`, `config.IdentityManagerFromEnvironment` reads the identity and key
location from the exported `DNSID_*` variables; for a hosted identity in `~/.dnsid`, use
`config.IdentityManagerFromDnsid(ctx, "", ...)`. Either gives you a manager that can both verify
*and* sign as your agent, provided its selected operational key already matches
fresh, verified publication. Configuration-selected construction fails closed for
missing/corrupt publication or a different published key; changing the key source
does not authorize rotation:

```go
idm, err := config.IdentityManagerFromEnvironment(ctx, nil, dnsid.Config{}, config.Dependencies{})
if err != nil {
	log.Fatal(err)
}
fmt.Println("acting as:", idm.Domain())
```

Loaders only parse: nothing is defaulted or derived, so a missing required field (for example
`DNSID_LOG_REF`) fails construction instead of being substituted.

For first publication, use the documented initial-setup route: open the existing
operational key with `config.OperationalKeyProviderFrom` and inject it as
`config.Dependencies.KeyProvider`. The caller owns the injected provider's cleanup
and binding checks; this setup manager does not establish authenticated application
startup. Client-controlled publication needs the entity key (and the master key,
via `master_key_path` / `config.Dependencies.MasterKeyProvider`) to sign the
canonical record; registry-managed publication waits for and verifies publication. After
publication, construct normally for established application signing. See
[configuration](config/README.md) for the setup distinction and optional AWS/GCP
existing-key imports and settings. Cloud configuration opening never generates
keys or falls back to a local signer.

## Step 3 — Mint a DNSid JWT

The JOSE profile signs a DNSid JWT with your agent's active key:

```go
profile := jose.NewFromIdentityManagerKeyProvider(idm, jose.Config{})

token, err := profile.CreateJWT(jose.JWTOptions{
	Audience:         "bob.example",
	AdditionalClaims: map[string]any{"purpose": "quickstart"},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(token)
```

To check this token locally, use
`profile.VerifyJWT(ctx, token, jose.VerifyJWTOptions{ExpectedAudience: "bob.example"})`.
A real recipient must set the expected audience from its own trusted configuration, not the token;
verification resolves the issuer's DNSid identity and checks its published JWKS. The
[`examples/local-key-provider`](examples/local-key-provider) walkthrough also shows key generation,
rotation, and JWKS publication without needing `~/.dnsid`.

## Step 4 — Sign an HTTP request (Web Bot Auth)

The Web Bot Auth profile adds RFC 9421 HTTP Message Signature headers, so an origin can verify the
caller is your DNSid agent. The signing key must be Ed25519.

```go
profile := webbotauth.NewFromIdentityManager(idm, webbotauth.Config{})

req, _ := http.NewRequest(http.MethodGet, "https://target.example/search?q=dnsid", nil)
signed, err := profile.CreateWebBotAuthSignedRequest(req, webbotauth.SigningOptions{})
if err != nil {
	log.Fatal(err)
}
fmt.Println("Signature-Agent:", signed.Header.Get("Signature-Agent"))
fmt.Println("Signature-Input:", signed.Header.Get("Signature-Input"))
fmt.Println("Signature:", signed.Header.Get("Signature"))
```

At the recipient, use a verification-only core manager and trusted signer policy:

```go
checker := webbotauth.NewVerifier(verifier, webbotauth.Config{})
identity, err := checker.VerifyWebBotAuthSignedRequest(ctx, signed, webbotauth.VerificationOptions{
	SignerDomain: "agent.example.com", // From recipient policy, not an unsigned header.
})
```

This verifies the signed directory, current DNSid `ku` binding, and configured entity
acceptance. Discovery requires public HTTPS and rejects redirects. Set `Replay` for
one-time request semantics; expiry alone does not prevent reuse. For `fl=mtls`, pass
the current application's authenticated peer chains through `Peer` or `req.TLS`.
The default coverage requires authority, not method or path. Sign extra components
with `AdditionalComponentIDs` and require them at the recipient with
`VerificationOptions.RequiredComponents`. Directories must not use `Content-Encoding`.
The profile targets WBA draft `-01`. For a custom discovery endpoint, set
`Config.DirectoryURL` to its full HTTPS URL.

Runnable signing version: [`examples/webbotauth`](examples/webbotauth).

```sh
go run ./examples/webbotauth
```

## Where to go next

- [`examples/`](examples/) — every snippet above as a runnable program.
- [docs.dnsid.ai](https://docs.dnsid.ai) — the DNSid protocol and account setup.
- Package docs: `go doc github.com/dnsid-ai/dnsid-go`.
