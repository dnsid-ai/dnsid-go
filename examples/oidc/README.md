# DNSid OIDC example

Signs a short-lived JWT assertion and exchanges it for an access token.
The example prints the assertion and tokens. Keep the output private.

Replace `https://issuer.example` with an HTTPS issuer URL without a trailing
slash. The issuer must accept the `urn:ietf:params:oauth:grant-type:jwt-bearer`
grant for your agent. Use the audience required by your service.

```sh
go run ./examples/oidc https://issuer.example my-audience
```

The [shared loader](../internal/identity/identity.go) reads the current CLI
identity from `DNSID_CONFIG_DIR` (default `~/.dnsid`) and applies the environment
settings. It uses the SDK's managed log catalog unless the environment supplies
a policy or trust profile. `config.Construct` verifies that the published
operational key matches the selected key before signing.

To sign with a READY DNSid Local agent (see [local issuance](../registry-publish/#local)),
run:

```sh
dnsid local run my-agent -- go run ./examples/oidc https://issuer.example my-audience
```

DNSid Local supplies DNS, CA, and log policy settings for identity verification.
Token exchange still requires an HTTPS issuer that trusts the local identity.
The placeholder above fails at issuer discovery after signing.
