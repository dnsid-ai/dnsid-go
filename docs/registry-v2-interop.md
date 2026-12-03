# Registry API validation

The v2 adapter targets Open DNSid Server contract **0.3.0**, the version in
`/openapi.json`'s `info.version`. Validation used server `main` at `7984177`
and SDK design branch `feat/v2-api` at `c3d19cb`. The server changes
`info.version` with every contract change from 0.3.0 on.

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
It checks contract 0.3.0 and verifies the process's rotation entry through the log
binding.

A second fixture runs the server's real HTTP handlers, SQLite store, signer,
DNS provider, journal, and Tessera log. It checks managed issuance and publication,
a lost rotation response, durable resume without another POST, exact-byte
recovery after a later entry and after name reuse, old-ID lifecycle refusal,
cancellation that deletes the registration, and bearer authentication. Public DNS delegation and production certificates are not tested.
The local fixtures explicitly select their own log trust and transports.

## Contract behavior

- Saved registrations, managed operations, and Foundry recovery documents
  require an explicit registry URL and API. Resume refuses missing or changed
  bindings; it does not infer them from the current client.
- A v2 cancel deletes the registration (server #250). A retried cancel of the
  saved stream answers 404, which the SDK treats as done. A submission whose
  status read is 404 is rejected with code `not_found`.
- Existing Go revocation reason constants retain their v1 values. The v2 adapter
  maps them to `cessationOfOperation`, `keyCompromise`, and `policyViolation` on
  the wire. The new `RegistryRevocationReasonSuperseded` is v2-only.
- V2 sends no `Managed`; every v2 registration is registry-managed.
- `UnsupportedRegistry` carries the selected API and operation name and reports
  `Transient() == false`, including Foundry onboarding failures.
- V2 `SubmitPreparedEvent` reads the registration before it sends, takes the
  saved stream from the entry's `lr`, and treats a 422 as a rejection only while
  the name still holds that stream. Its `SubmissionSearch` argument searches
  verified saved-stream history; managed issuance and rotation supply it from
  their log client on every call. Recovery verifies the history before matching
  bytes; read or verification failures remain indeterminate with the cause
  preserved. A different `stream_id` requires history recovery even if
  the response still reports the saved `lr`. Without a search or matching bytes,
  the result remains indeterminate and signing stays paused; recovery requires
  an application or operator decision.
- The low-level product-specific list, administration, Live/proof, and publication
  methods remain v1-only. The v2 adapter implements the common operations listed
  in the SDK design; it does not expose the server's separate listing contract.

No server changes or route fallbacks were needed. V2 ordinary queued work now
uses registration reads, without the earlier branch's mandatory proof polling,
confirmation mode, scan caching, or aggregate polling budget. Verified history
is used only when the registration cannot locate the saved bytes.
