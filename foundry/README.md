# Known Foundry creation

This subpackage implements Known Foundry named caller-key Live creation, not
generic DNSid registration. It remains gated until the server's named-Live
requirements are released. There is no sandbox fallback, replacement flow, or
extra capability probe. Foundry requires the `v1` management contract, including
for injected clients. Injected clients must retain `RegistryTarget()` through
wrappers. Recovery documents save and validate `registryApi: "v1"` alongside
the registry URL and account binding. A missing API field means v1. A missing
saved URL or a changed registry binding is rejected; current configuration does
not fill a missing URL.

Contract source: `dnsid-sdk-compliance` commit `56d0e77`.

The package is excluded from default builds until those requirements are released.
Developers and the CLI must explicitly opt in with `-tags dnsid_foundry`:

```sh
go build -tags dnsid_foundry ./...
go test -tags dnsid_foundry ./...
```

The tag enables development builds; it does not certify a deployed server.

For an opt-in test against dev or a running local registry, see the
[registration smoke test](../scripts/registration-smoke/README.md). It checks
Live creation and recovery, and sandbox identity checks.
It creates identities and retains their keys and recovery state.

`Create(ctx, name)` loads SDK environment configuration and the separate
`DNSID_API_KEY` credential. File and code configuration use `New(loaded, deps)`
and its `Create` method. Both use the same workflow. Injected providers and log
registries displace loaded selection and must be supplied again on recovery.
When neither `LogTrust` nor an injected `LogRegistry` is supplied to `New`
(including through `Create`), Foundry defaults to DNSid-managed log trust
(`LogTrust.Managed = true`) and persists `{"managed":true}` in recovery state.
Explicit valid `LogTrust` selections are preserved; explicit empty or invalid
`LogTrust` values fail with `ArgumentError` without falling back to the default.
Neither core nor configuration loading imports this package.

Foundry create rejects configuration with ordinary identity fields, including
those set by `DNSID_DOMAIN` and `DNSID_GOVERNANCE_ID`. Foundry's expected GI is
`foundry.governanceId`, set through the deployment file or code.

Create requires an existing signing key. An empty `ListKeyIds()` returns
`KEY_MISSING`; create the key first, for example through explicit KMS-first
creation. Create never generates, provisions, or selects a key. Foundry account
and governance expectations come only from file or code, not environment variables.
A CLI directory key source requires a root `private.jwk`; Foundry cannot use a
per-domain subdirectory before the registry assigns the domain. Use `keyRef` to
open an existing key at another path.

Foundry saves the registration key before sending the request. HTTP 201 and
202 must echo it. HTTP 200 can identify an existing agent without an echo if
the exact name and operational key match and the domain is valid. Foundry
keeps its own registration key and derives its issuance key from that key.
It does not use preparation data returned by creation.

Create stops after the identity ID and domain are saved, without waiting for
public readiness.
`Active(ctx)` continues from the assigned identity and completes issuance, then freshly verifies DNS, signed
HTTPS resources, the current provider key, protocol ACTIVE, and lifecycle-log
evidence. Registry READY alone is insufficient. Each call uses the caller's
deadline, or a default of 30 seconds for Create and 10 minutes for Active.
Polling starts at one second and doubles to a maximum of 15 seconds. Non-cancellable provider
calls are checked before and after; the provider's own timeout bounds those calls.
Cancellation preserves progress and does not cancel the server identity.
Live registration has no separate nonce/proof exchange. If the operational key is
unavailable, `Active` returns an error and keeps the assigned identity; call it
again when the key can sign. Recovery documents saved in the retired
`proof-pending` phase resume as `identity-known`.
A refresh deadline preserves the previous signing state; it does not create a
terminal or integrity pause. Saving a confirmed terminal or binding-mismatch pause
uses a separate five-second cleanup budget, detached from caller cancellation.

`IdentityManager()` returns `(*dnsid.IdentityManager, error)`. It returns
`*SigningPaused` until publication configuration has been saved, then returns the
same manager instance. Policy-URL resolution is deferred until evidence is
requested; the manager still uses the configured trust for verification. Its signing provider and the handle's raw-byte `Sign`
method share a pause controller. A completed operation can reopen and sign using
its saved current binding without public network checks, unless a terminal state
or signing pause was saved. Only a successful `Active` clears a mismatch pause;
terminal states remain terminal. `Active` refreshes the observation. Direct access to the original provider bypasses this controller;
the pause is an application safety boundary, not a security boundary. The handle
and its manager do not expose an application unpause method.

Foundry reads authenticated status before issuance. At VERIFIED it prepares
and submits ISSUANCE without waiting for DNS publication. At READY it resumes
saved work or recovers the accepted entry. History recovery runs after a documented server rejection or when
READY has no saved ISSUANCE. A replica using the current key after rotation
recovers the earlier ISSUANCE through verified key continuity and signed `ku`;
its frozen creation input and replay key still use the creation key. Saved
acceptance is verified again. Empty history after rejection is a resumable
error, not evidence that another issuance is safe. A recovered winner never
acknowledges the losing local bytes. Only documented issuance rejection codes enter that
recovery path; HTTP 401, 403, and 404 remain admission errors and never poison
saved issuance state. Preparations with unresolved outcomes are
not regenerated. `TLOG_INVALID_ENTRY` remains resumable with its registry code
when no accepted ISSUANCE is visible. Without durable server reclaim permission, the SDK retains the
original preparation and issuance key for recovery after server reconciliation.

## Recovery storage

`NewFileFoundryStore("")` selects `~/.dnsid/foundry/`. Named documents and lock
paths are digests of registry URL, account ID, and the exact Unicode name. The
store holds an exclusive OS lock for each workflow call, including writes, and
retains historical documents by identity ID. A competing call waits until its
deadline and receives a structured busy error.

Use a private directory. Existing paths with broader permissions are rejected;
new directories and files are owner-only (native ACLs on Windows). Writes sync
the file before atomic replacement and durable filesystem commit. This requires
a filesystem with working locking and durable rename semantics. Container-local
storage does not coordinate other containers or survive their replacement.

Back up recovery state and the provider's own key state separately. Recovery JSON
contains only public keys and non-secret provider references, never private keys
or registry credentials. `RecoveryDocument.Export` produces canonical UTF-8 JSON;
`ParseRecoveryDocument` and store `Import` reject invalid Unicode, duplicates,
unknown phases or versions, and inconsistent bindings. Unknown extension members
survive rewriting. Reopen the same provider key or a verified successor at the
destination. Checkpoint-store initialization and recovery remain application-owned.

CLI integration, hosted cross-SDK scenarios, key-provisioning internals, rotation
orchestration, and retire/revoke operations are outside this subpackage's create
workflow.

If the saved record for a name is revoked or retired, `Create` with a new
operational key starts a new creation and keeps the old record in the new
document's `replaced` list. `Create` with the old key returns `Terminal` and
asks for a new key. A handle to the old identity returns `Integrity` and does
not change the new record.
