# Registry API validation

The v2 adapter targets Open DNSid Server contract **0.4.0**, the version in
`/openapi.json`'s `info.version`. Validation used server PR #247 at `ef58e02`
and SDK design branch `feat/v2-api` at `9bdf62c`.

PR #247 is now merged, but server main at `e40d406` reports `info.version`
`0.3.0`; its OpenAPI version differs from the PR head by that field alone.
The process test deliberately checks `0.4.0` and fails against that main commit.
The checks below therefore use the retained local PR head `ef58e02`, rather
than ignoring the reported version or changing the server.

Run:

```sh
go test ./...
go test -race ./...
go test -tags dnsid_foundry ./foundry ./config
bash scripts/test-server.sh ~/server
```

The interoperability script uses a temporary module with local replacements.
It builds the server binary, starts it with a temporary SQLite store and Tessera
log behind a local TLS proxy, and exercises registration, issuance, key rotation,
revocation, retirement, cancellation, and assigned-name creation through the SDK.
It checks contract 0.4.0 and verifies the process's rotation entry through the log
binding.

A second fixture runs the server's real HTTP handlers, SQLite store, signer,
DNS provider, journal, and Tessera log. It checks managed issuance and publication,
a lost rotation response, durable resume without another POST, exact-byte
recovery after a later entry and after name reuse, old-ID lifecycle refusal,
cancellation without protocol status, and bearer authentication. Public DNS delegation and production certificates are not tested.
The local fixtures explicitly select their own log trust and transports.

## Contract choices

- The design specifies missing saved APIs as v1. This applies to registrations,
  managed operations, and Foundry recovery documents. Older managed records can
  also lack a registry URL; the design does not supply a way to establish that
  missing binding. Resume refuses them rather than taking a URL from current
  deployment settings. An operator must establish the original target.
- V2 cancellation reports registry state `REVOKED` with no reason. The SDK keeps
  that registry state and omits `ProtocolStatus`, as the design requires. It
  retains the separate cancellation flag for submission reconciliation.
- Existing Go revocation reason constants retain their v1 values. The v2 adapter
  maps them to `cessationOfOperation`, `keyCompromise`, and `policyViolation` on
  the wire. The new `RegistryRevocationReasonSuperseded` is v2-only.
- The common Go creation input now uses `*bool` for `Managed`, so omission and
  explicit false remain distinguishable. V1 preserves its wire behavior; v2
  rejects explicit false before a request.
- A 422 submission answer cannot establish rejection without the saved instance.
  The low-level result retains this conditional rejection; reconciliation reads
  the registration before making it terminal. A replacement instead requires
  verified saved-stream recovery.
- The low-level product-specific list, administration, Live/proof, and publication
  methods remain v1-only. The v2 adapter implements the common operations listed
  in the SDK design; it does not expose the server's separate listing contract.

No server changes or route fallbacks were needed. V2 ordinary queued work now
uses registration reads, without the earlier branch's mandatory proof polling,
confirmation mode, scan caching, or aggregate polling budget. Verified history
is used only when the registration cannot locate the saved bytes.
