# Registry issuance with v1 and v2

One program registers an operational Ed25519 key, countersigns ISSUANCE, submits
it through the registry, and verifies log inclusion and both lifecycle signatures.
The registration remains on the server. Use an unused FQDN for each new run.

All example-owned API differences are in the `switch` in [main.go](main.go):

```go
switch *api {
case "v1":
    kid, _ := provider.JWK().KeyID()
    request.Managed = true
    issuanceKey = "issuance-" + kid
    agent, err = client.CreateAgentWithIdempotencyKey(ctx, request, "create-"+kid)
case "v2":
    agent, err = client.CreateAgent(ctx, request)
}
```

The example validates and countersigns the exact bytes in `agent.IssuanceEntry`.
On v1 it uses the returned `IssuanceIdempotencyKey` when present and calls
`PrepareIssuance` if creation omitted the entry. Never use the creation key for
submission. On v2, creation includes the entry and submission uses no key.
Submit during `PROVISIONING`; DNS publication follows submission.
Hosted v1 Live instead waits for authenticated `VERIFIED` and recovers the
accepted entry at `READY`.

## Run v2

Start the new server in a separate terminal:

```sh
cd ~/server
go run ./cmd/dnsid-server serve --listen 127.0.0.1:8080
```

From the SDK repository:

```sh
go run ./examples/registry-issuance \
  -api v2 -registry http://127.0.0.1:8080 -domain example.test
```

The server's no-file profile manages `test`, accepts anonymous loopback requests,
and keeps state in memory. Its DNS records do not resolve on the public Internet.

## Run v1

Start the original local registry with the DNSid CLI:

```sh
dnsid local up
```

From the SDK repository:

```sh
go run ./examples/registry-issuance \
  -api v1 -registry http://127.0.0.1:7755 -domain example.dev.dnsid.test
```

Change the FQDN if your local registry manages a different zone. For either API,
set `DNSID_API_KEY` if the local server requires a bearer token.

A successful run prints the saved-files directory, domain, registration ID, and:

```text
issuance inclusion and both signatures verified: c2sp-tlog:...@...
```

## Migration points

| Area | V1 | V2 |
|---|---|---|
| Client selection | `WithRegistryAPI(RegistryAPIV1)`; SDK default | Explicit `WithRegistryAPI(RegistryAPIV2)` |
| API prefix | `/api/v1` | `/v2` |
| Creation fields | `domain`, `public_key`, optional selectors; this example sets `Managed: true` | Explicit `fqdn` and `public_key`; optional display name and capabilities URL; always registry-managed |
| Creation replay | Optional `Idempotency-Key` | No creation key; matching requests replay only before issuance is submitted, while no chain head or entries are pending |
| Prepare | Keyed `GET /agent/{fqdn}/tlog/issuance/prepare` | Unkeyed `GET /agent/{fqdn}/prepare/issuance` |
| Submit | Keyed `POST /agent/{fqdn}/tlog/events` | Unkeyed `POST /agent/{fqdn}/events`; exact-byte deduplication |
| Uncertain submission | Reconcile using the original bytes and key | SDK reads status first; recovery can require verified history of the saved stream |
| Completed registry status | `READY` | `ACTIVE` |
| Registration identity | Save the returned ID and publication configuration | `ID` maps to immutable `stream_id`; the FQDN can be reused by a different registration |

V2 rejects v1 governance/root/zone/tier/environment selectors, metadata, and
creation idempotency keys. The SDK omits `Managed` on the v2 wire. Outside
explicit loopback configurations, v2 requires a bearer token.

For v2 cancel, revoke, and retire, pass the saved immutable registration ID so
that a replacement registration is not affected. Never reuse recovery files
with a different API, registry URL, or registration ID. Changing `-api` does
not transfer an identity to another server.

V2 does not support client-controlled signature publication
(`PublishClientControlledRecord` or `SubmitSignature`), unregister, Live,
onboarding, remote domain verification, or Foundry provisioning. It supplies
no OIDC issuer. Existing applications that use those features need more than
an API flag change. Listing fields and pagination also differ; use the SDK's
common fields and treat cursors as opaque.

See [registry contracts and recovery](../../OPERATIONS.md#registry-contracts-and-recovery)
for the complete SDK contract.

## Saved files and limits

By default, the program creates and retains a private temporary directory.
Use `-state /path/to/new-directory` to choose a location that the OS will not
remove as temporary data. Its parent must exist; the directory itself must not.
The program refuses to reuse an existing directory.

Files include `keys.json` (private key), `registration.json` (registry target,
registration ID, publication configuration, and issuance key), the exact
countersigned `issuance.json`, and, after acceptance, `submission.json`.
The signed entry is saved before submission. Keep these files private.

This is a single-run example. It follows known queued submissions for up to two
minutes but implements no restart or uncertain-outcome recovery. After an error,
retain the files and reconcile the existing registration before retrying. Do not
start another run with a new key or re-prepare an uncertain issuance. For a
production recovery flow, use `BeginManagedIssuance` and `ResumeManagedIssuance`
with a durable store and a proof-verifying saved-stream client.

[local.go](local.go) routes public-document and log GET requests to the selected
HTTP loopback listener while preserving the advertised Host. It does not forward
credentials or follow redirects. This development-only transport avoids local
DNS/TLS setup; do not use it in production. The selected local server supplies
the initial entity key and log policy. Checkpoint trust lasts only for this run.
Production needs independently trusted keys/policy and durable checkpoint storage.

The example verifies issuance, not application readiness. It does not check
public DNS or public JWKS/status publication, enable application signing, or
call `CompleteManagedIssuance`.
