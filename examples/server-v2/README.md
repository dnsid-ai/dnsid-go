# Registry issuance: v1 to v2

The [v2 program](main.go) uses [dnsid-ai/server](https://github.com/dnsid-ai/server).
The [v1 program](../server-v1/main.go) uses the original local registry.
Both call the [same issuance flow](../internal/registrydemo/demo.go):

1. Save an operational Ed25519 key and register its public key.
2. Check the registration's immutable ID and log reference.
3. Read and retain the local server's entity public key and log policy.
4. Prepare ISSUANCE, validate the entity signature and expected identity/key
   bindings, and add the operational countersignature.
5. Save the exact completed entry before submitting it to the registry.
6. Resume queued submissions until the registry accepts them.
7. Read the entry from the log and verify its exact bytes, inclusion proof,
   checkpoint, and both lifecycle signatures.

The agent remains registered. Rerun with the same state directory to resume or
verify the existing issuance; the example does not cancel or retire it.

## Run v2

In one terminal:

```sh
cd ~/server
go run ./cmd/dnsid-server serve --listen 127.0.0.1:8080
```

From this SDK repository in another terminal:

```sh
go run ./examples/server-v2 -state /tmp/dnsid-example-v2
```

The no-file server profile manages `test`, accepts anonymous requests, and keeps
its state only until it stops. The default example name is `example.test`.
A successful run prints:

```text
agent: example.test
stream ID: ...
issuance accepted: c2sp-tlog:public:https://test/tlog#...@0
issuance inclusion and both signatures verified
registry state: ACTIVE
DNS published (registry report): true
saved state: /tmp/dnsid-example-v2
```

The log index need not be zero when the server already holds other entries.
If you restart this in-memory server, use a new example name and state directory;
old recovery state must not bind to a replacement registration.

## Run v1

Start the original local registry with the DNSid CLI, then run:

```sh
dnsid local up
go run ./examples/server-v1 -state /tmp/dnsid-example-v1
```

Its defaults are `http://127.0.0.1:7755` and
`example.dev.dnsid.test`. Set `-domain` if your local zone differs. A completed
registration reports registry state `READY`, rather than v2's `ACTIVE`.

Both programs accept `-registry`, `-domain`, and `-state`. Set
`DNSID_API_KEY` if your local server requires a bearer token. Neither program
loads the CLI identity directory or `DNSID_REGISTRY_API`.

## Code migration

For registry-managed split issuance with an explicit FQDN and public key,
the client setup changes as follows:

```diff
-client, err := dnsid.NewRegistryClientWithOptions("http://127.0.0.1:7755",
-    dnsid.WithRegistryAPI(dnsid.RegistryAPIV1),
+client, err := dnsid.NewRegistryClientWithOptions("http://127.0.0.1:8080",
+    dnsid.WithRegistryAPI(dnsid.RegistryAPIV2),
     dnsid.WithAuthToken(token),
 )
```

V1 can send a creation idempotency key. V2 rejects it, so creation changes to:

```diff
-agent, err := client.CreateAgentWithIdempotencyKey(ctx, request, creationKey)
+agent, err := client.CreateAgent(ctx, request)
```

The shared example expresses this with an empty creation key for v2.
For v1 it sets `Managed: true`; v2's adapter omits this field because v2
registrations are always registry-managed. V2 also rejects v1 governance,
root-domain, zone, tier, environment, and metadata selectors. Choose the FQDN
under a zone the new server manages instead.

The issuance calls do not change:

```go
state, err := c2sptlog.BeginManagedIssuance(ctx, options)
// Later, using the same saved operation:
state, err = c2sptlog.ResumeManagedIssuance(ctx, resumeOptions)
```

The coordinator calls `PrepareIssuance`, validates and countersigns the entry,
persists it, and calls `SubmitPreparedEvent`. Its operation key remains in
saved state for both APIs. Only v1 sends it as an `Idempotency-Key` header.

| SDK operation | V1 wire contract | V2 wire contract |
|---|---|---|
| Create | `POST /api/v1/agent`, `domain`, `public_key` | `POST /v2/agent`, `fqdn`, `public_key` |
| Status | `GET /api/v1/agent/{fqdn}/status` | `GET /v2/agent/{fqdn}/status` |
| Prepare | `GET .../tlog/issuance/prepare`, keyed | `GET .../prepare/issuance`, unkeyed |
| Submit | `POST .../tlog/events`, keyed | `POST .../events`, exact-byte deduplication |
| Resume | Replay saved bytes with the same key | Read status first; use saved-stream verified history if needed |

Do not change the API or URL inside an existing recovery directory. These
examples compare equivalent flows on different registries; they do not transfer
an existing identity or its lifecycle stream to a new server.

If old code uses `PublishClientControlledRecord` or `SubmitSignature`, selecting
v2 is insufficient: those operations are unsupported. V2 uses the bilateral
ISSUANCE flow above. See [registry contracts and recovery](../../OPERATIONS.md#registry-contracts-and-recovery)
for other API differences.

## Development limits

These examples require an HTTP loopback IP address. Public-document reads use
a development-only transport that preserves the advertised Host but routes
the request to that local listener. This avoids configuring DNS and TLS for
the servers' advertised HTTPS test URLs. It never sends those public reads
to another destination, forwards credentials, or follows redirects. Do not
copy this transport into production code.

The explicitly selected local server supplies the initial entity key and log
policy. The example retains both in the state directory; it does not establish
independent production trust. Checkpoint rollback protection lasts for one
process; production needs a durable trusted-checkpoint store.

The recovery directory contains a private key. Keep it private, use only one
process per directory, and retain it after errors. Once submission starts, do
not replace the signed bytes or start another issuance to resolve an unknown
outcome.

This completes and verifies log issuance, not application readiness. The
example reports the registry's DNS publication flag but does not query DNS
or verify the public JWKS/status services. It therefore does not call
`CompleteManagedIssuance` or enable application signing. In the v2 no-file
profile, the DNS provider keeps records in memory; they do not resolve on
the public Internet.
