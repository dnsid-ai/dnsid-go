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
transcript-free Live create/recovery and ordinary non-Live challenge submission.
It creates identities and retains their keys and recovery state.

`Create(ctx, name)` loads SDK environment configuration and the separate
`DNSID_API_KEY` credential. File and code configuration use `New(loaded, deps)`
and its `Create` method. Both use the same workflow. Injected providers and log
registries displace loaded selection and must be supplied again on recovery.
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

The existing managed issuance coordinator owns preparation and exact-byte
submission. History recovery runs after a documented server rejection or when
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

## Operational key rotation

After `Active`, call `result, err := id.Rotate(ctx)`. It generates a pending key in
this handle's configured provider and uses the existing dual-signed KEY_ROTATION
transaction. Success requires fresh signed `ku` publication and verified inclusion
of the exact accepted rotation, not merely registry acceptance. The configured log
registry must supply a trusted `*c2sptlog.Client`.

Config-loaded cloud rotation is not supported until the loader can restore pending
and retained provider state. `Rotate` returns `UnsupportedContract` before pausing
or generating a key, so the existing identity remains usable. Use a file provider
with persistent storage, or inject a cloud provider whose lifecycle state is saved
and reopened by the operator. An immutable `keyRef` alone is not rotation recovery.

`result.Success`, `result.NewKid`, and `result.OldKid` are returned only after
confirmation. The old key is retained; operator tooling can disable it using
`OldKid` after success. No cloud key is disabled or destroyed by this method.

The default deadline is ten minutes; a caller-supplied context deadline replaces it.
Pending submission and visibility checks retry from one second up to fifteen
seconds. Cancellation preserves the pending key, exact signed bytes, and
idempotency key in the existing recovery store. Signing stays paused until
confirmation. Reopen with `Create` and call `Rotate` again to resume; `Active`
refuses to bypass a pending rotation. Preserve the provider's key state too.

Definitively rejected or never-submitted invalid rotations can restore the old
signer only after fresh signed publication and ACTIVE log evidence confirm its
binding. Failed state is archived in `FailedRotation`/`LastRotationIntent`, without
replacing the last completed `LastRotation`. Accepted or uncertain submissions are never
abandoned. If restoration evidence is unavailable, the error remains resumable
and signing stays paused. Local activation/binding failures surface immediately;
visibility timeouts retain their underlying cause.

`Rotate` cannot clear a saved non-rotation signing pause: call `Active` first.
The guard covers this handle and its manager, not other handles or processes.
Operators must quiesce other signers and reopen them after confirmation.
Rotation and archived rotation bytes export as unpadded base64url, like issuance;
legacy Go padded-base64 rotation records remain readable.

CLI integration, hosted cross-SDK scenarios, key-provisioning internals, and
retire/revoke operations are outside this subpackage. Same-name terminal
replacement is disabled.

If the saved record for a name is revoked or retired, `Create` with a new
operational key starts a new creation and keeps the old record in the new
document's `replaced` list. `Create` with the old key returns `Terminal` and
asks for a new key. A handle to the old identity returns `Integrity` and does
not change the new record.
