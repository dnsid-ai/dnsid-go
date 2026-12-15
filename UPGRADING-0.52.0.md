# Upgrade the Go SDK from 0.51.0 to 0.52.0

Check AWS key IDs and finish pending rotations before upgrading.
Do not create a new identity or signing key to clear an upgrade error.

## Before changing the dependency

1. Record the identity ID, domain, registry URL, current verified public JWK
   and its RFC 7638 SHA-256 thumbprint. Record the entity and operational
   keys separately. Confirm that the current deployment can sign and verify.
2. Stop new registrations and rotations. Finish pending work with 0.51.0.
   If the outcome is unknown, reconcile authenticated registry status and
   verified log history first. Do not start another operation.
3. Stop writers. Keep the previous build, configuration and dependency pins.
   Back up the private key store using its protected backup mechanism, the
   provider's active, pending and retained references, recovery documents,
   signed request bytes, idempotency keys and trusted checkpoints together.
   A public JWK or KMS reference cannot restore a deleted private key.
   Keep KMS keys accessible and check permissions for the rollout identity.

## AWS KMS: check identifiers before switching signers

The public JWK and signature `kid` now use the RFC 7638 SHA-256 thumbprint.
`GenerateKey` returns a thumbprint. Keep the KMS references in `State()`.
Do not substitute thumbprints in KMS calls or change the provider snapshot.
Regional replicas can have the same thumbprint but different resource IDs.

Compare the signing key from the saved KMS reference with the verified
publication and saved operations. Check both the public key material and
the exact `kid`.

- **Both match:** reuse the existing provider state. Check any application
  lookup tables that used a KMS ID as a public key identifier.
- **Same key, old ID or ARN as `kid`:** the new signer can fail publication
  or recovery checks. Keep 0.51.0 in service. Arrange an authorized publication
  update with the registry operator and coordinate the signer switch. Verify
  the new binding before serving traffic. Changing the publication alone does
  not migrate saved operations. There is no automatic conversion of signed
  bytes or old key bindings. If the registry or recovery workflow cannot
  support the transition, stay on 0.51.0.
- **Different key material or missing reference:** stop. Check the account,
  region, key reference and last confirmed rotation. Do not generate a
  replacement, edit a signed entry, purge a retained key or schedule deletion.

See [AWS provider operations](OPERATIONS.md).

## Update configuration and callers

### Log trust

In deployment JSON, replace the single `logTrust.profile` member with
`logTrust.profiles`, a nonempty array containing the same complete document.
`DNSID_LOG_TRUST_PROFILE_FILE` still points to one document.
Change `config.LogTrust.Profile` to `Profiles` and `VerificationRegistryConfig.TrustProfile` to `TrustProfiles`. Wrap the original value in a one-element slice. Use `AdditionalProfiles` for additions to managed trust.

Validate the catalog before deployment. Each selector and checkpoint origin
must be unique. Use witness cosignature keys (type `0x04`) from a trusted
source, distinct from log keys. Do not weaken the quorum to make a policy load.

Keep pinned or managed trust in its existing checkpoint namespace. Discovery
is opt-in and lets the advertised endpoint choose trust roots. Do not enable
it to bypass a configuration error. If you use discovery, isolate its store,
persist `TrustedC2spCheckpoint.DiscoveryScope`, and enforce a finite origin limit atomically.
For a store migration, stop all writers and copy every checkpoint, scope and
admission count. Recover missing discovery scope only from independent prior
configuration. If unavailable, stop. Never clear checkpoints to make verification
pass. See [checkpoint recovery](CHECKPOINT_RECOVERY.md).

### Registry and issuance

Remove uses of `ChallengeRequest`, `SubmitChallenge` and the challenge response fields.
An existing registered identity does not need another create call.

- For new Live registrations, call `CreateLiveAgent` with a public Ed25519
  JWK (`alg: EdDSA`, thumbprint `kid`). Save the exact name, complete input
  and registration idempotency key before sending. A keyed 201/202 must
  echo the key. A named 200 can identify an existing agent without an echo.
  Check the name, key, ID and domain against local records. Never retry an
  uncertain unkeyed creation automatically.
- Read authenticated status. On hosted v1 Live, countersign ISSUANCE at
  `VERIFIED`; at `READY`, recover the accepted entry. On v2, countersign
  during `PROVISIONING`, before DNS publication.
- A creation response can include prepared bytes. Validate the entry,
  log reference and key bindings before signing. Keep the issuance
  idempotency key separate from the creation key. Retry only the same
  signed bytes with their original key. Confirm public DNS, HTTPS and
  logged `ACTIVE` state before signing application traffic.

### OIDC

`VerifyOIDCToken` now rejects tokens with any `cnf` claim. For unbound
tokens, keep the Bearer flow. For DPoP-bound access tokens, opt in at the
HTTPS token endpoint and use a resource verifier that authenticates the
access token, checks the proof against `cnf.jkt` and rejects replay.
Do not strip `cnf` or accept a bound token as Bearer.

### Foundry

[Foundry](foundry/README.md) remains gated. With a new operational key,
`Create` can replace a revoked or retired identity under the same name.
Check the saved status before calling it. For a revoked or retired identity,
the old key returns `Terminal`. Do not treat that as a missing key. The
`replaced` history is not a private key backup.
Foundry defaults to managed trust when neither a trust
selection nor a log registry is supplied. Keep the original explicit trust
or injected registry. Reopen with the same account, exact name, key source
and store. Old `proof-pending` operations continue without a nonce exchange.
Keep the singleton profile in the recovery document. Only change the profile
in deployment configuration and application code.

## Install and verify

After release, update a staging build first:

```sh
go get github.com/dnsid-ai/dnsid-go@v0.52.0
```

Upgrade `key/aws` and `key/gcp` to `v0.52.0` with `go get` if your application imports those modules. Review `go.mod` and `go.sum`, rebuild, and run `go test ./...`.

Reopen an existing identity without registering or rotating. Check the ID,
domain, public key, `kid` and checkpoint continuity. Sign a test message
and verify it against the published key. Restart and repeat before rolling
out to the remaining signers.

If checks fail, stop the rollout. If no remote or durable state changed,
restore the previous build and matching configuration. If a publication,
rotation or checkpoint advanced, preserve the newest state and reconcile it
before resuming. Do not overwrite it with a stale backup or run old and new
writers together.
