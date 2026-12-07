# Registration smoke test against a real registry

Run from the SDK checkout:

```sh
DNSID_SMOKE_ALLOW_CREATE=1 ./scripts/test-registration.sh \
  /absolute/path/to/deployment.json \
  /absolute/path/to/private-smoke-state \
  go-proof-retirement-unique-name
```

Set `DNSID_API_KEY` in the environment for an organization credential; never put
it in the deployment file, command arguments, or committed files. Local registries
that do not require authentication can leave it unset.

**This creates a Live identity and a sandbox identity. Live registration may
incur charges.** The script only permits `https://api.dev.dnsid.ai` or a loopback
registry URL. It never cancels, revokes, deletes, or replaces identities. Retain
the state directory and the Live operational key after both success and failure.
Use the same deployment, state directory and name when retrying. Do not run two
copies against the same state directory concurrently.

## Prerequisites

- Go as specified by this repository.
- A running registry implementing the v1 named-Live contract without a separate
  registration proof step. The script does not start a registry or configure it.
- An onboarded organization with verified governance and entity-key delegation,
  and permission to create Live and sandbox identities and submit issuance.
- A deployment file suitable for `foundry.New`: an **existing Ed25519 operational
  key**, independently configured log trust, and no `dnsid.identity` member.
  This runner links the file key provider; KMS providers are not linked.
- Working DNS, HTTPS certificates and log evidence for the Live domain. Local
  deployments must configure their resolver, CA and private-address hosts in the
  deployment file. The registry connection itself permits its chosen loopback host.

Example shape (replace all paths and bindings with the test environment's values):

```json
{
  "registry": {"registryUrl": "https://api.dev.dnsid.ai", "api": "v1"},
  "keySource": {"provider": "file", "keyRef": "/absolute/path/to/live-private.jwk"},
  "logTrust": {"policyUrl": "https://trusted-log.example/dnsid-policy"},
  "foundry": {"organizationId": "test-organization", "governanceId": "test-governance.example"}
}
```

Use an independently trusted log policy URL or trust profile from your environment;
do not derive trust from an unauthenticated registry response. The example URL
and governance identifier are placeholders. See `foundry/README.md` and
`config/README.md` for deployment and trust configuration.

## Assertions

1. **Live create:** save the assigned identity, domain, request ID and initial
   public key. No legacy `/proof`, `/proof/reissue` or ordinary `/challenge`
   request is allowed. A successful create alone does **not** mean ACTIVE.
2. **Live recovery:** a second process reopens the saved operation using the same
   name and key, then calls `Active`. Require the same identity, domain, request
   ID and initial public key, a complete recovery document, and protocol ACTIVE
   verified by the SDK's normal DNS/HTTPS/lifecycle-log checks. Registry READY
   alone cannot pass. Each process has a ten-minute deadline.
3. **Ordinary non-Live challenge:** create/replay a sandbox registration using a
   separately persisted Ed25519 key, read its challenge, sign its decoded nonce,
   submit through `HTTPRegistryClient.SubmitChallenge`, and require success plus
   unchanged identity/domain on a fresh detail read. The HTTP guard requires
   exactly one ordinary challenge request and zero retired proof requests.

The current server's ordinary challenge endpoint is a compatibility route.
Its acceptance does **not** prove that the server verified the signature, DNS
control, or completed non-Live publication. Missing or expired challenges fail
rather than silently skipping this case. A nonzero exit means the test did not
pass; the sandbox case still runs if the Live case fails.

The runner does not modify recovery JSON to simulate old `proof-pending` state;
that load-time migration remains covered by the focused SDK tests. This test
covers process restart after create, not a crash during an HTTP write.

## Runner self-checks (no external service)

```sh
go test -race -tags dnsid_foundry ./scripts/registration-smoke
go vet -tags dnsid_foundry ./scripts/registration-smoke
bash -n scripts/test-registration.sh
```

These check target restrictions and the HTTP guard, not deployed registration.
The smoke script is opt-in and is not run by the default SDK test suite.
