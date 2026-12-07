# Registry compatibility checks

Run from the SDK checkout:

```sh
scripts/test-registry-v1.sh ~/dnsid
scripts/test-server.sh ~/server
```

Both scripts use temporary server state and local keys. They do not use existing
identities. The server checkouts must already be available and their Go
requirements installed. The v1 script also needs the SDK baseline commit in
local Git history; a shallow checkout may need more history.

## Revisions tested

- Pre-merge SDK: `8e2402ade4dd4b707c212bb93bbabccef8c8209c`.
- Current SDK: this checkout, based on `f329b31`.
- V1 server: `Identity-Digital/dnsid` at `721b7a796c43ff55caf050c9c7f55c356db84cc0`.
- V2 server: `dnsid-ai/server` at `ccc35be53e8caf2dd1bc1a835b758e5b3331ad24`,
  contract `0.3.0`.

The SDK baseline is pinned in the v1 script. The scripts build the supplied
server checkouts; they do not select or reset server revisions.

## Coverage and results

The commands above passed locally, as did `go test ./...` and
`go test -race -tags dnsid_foundry ./...`.

V1 runs the same lifecycle check with the pre-merge SDK, then the current SDK
with API selection omitted and explicit v1. It covers creation replay, managed
issuance, READY completion, verified publication, JWS signing, rotation, and
lost-submission-response recovery. Current-SDK runs also verify retirement log
evidence and reject v2 selection without fallback. The upgrade check reopens
the baseline server state and resumes the old SDK's unresolved issuance and
rotation records without changing their bytes or adding log entries.

The v1 script also generates pending and complete Foundry documents with the old
SDK and tests their recovery with the current SDK's existing Foundry fixtures.
The checked-in copies in `../foundry-upgrade/fixtures/` came from that generator.
Their private keys are disposable test keys, not deployment credentials.

The existing v2 checks cover both embedded handlers and a separate server
process. Added checks cover creation replay/conflicts, pagination and field
mapping, JWS signing before and after rotation, and verified terminal log events.
Unit tests cover unresolved/proxy/error responses and saved-target validation.

## Limits

V1 substitutes DNS lookup with the server's publication projection and routes
public HTTPS URLs over loopback HTTP. V2 uses test TLS and DNS adapters. Foundry
upgrade tests use fake registry/log/publication dependencies. These checks do
not establish production DNS/TLS, authentication, persistence, or installed-module
compatibility. Existing unit tests retain v1-only operation coverage; this change
does not establish real-server Live/proof, client-controlled publication, OIDC
exchange, or full v1 lifecycle/pagination compatibility.

Server checks are not wired into CI: both server repositories are private and
need cross-repository checkout credentials. Existing SDK CI runs the new unit
and checked-in Foundry fixture tests. Caller migrations remain documented in
`../../COMPATIBILITY.md`; rotation recovery also needs
`ResumeManagedKeyRotationOptions.Client` for verified-history recovery.
