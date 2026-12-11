# Dynamic log trust for a verifier

Run from the repository root with a published DNSid domain and an accountable
entity's governance ID that your application accepts:

```sh
go run ./examples/dynamic-log-trust agent.example acme.example
```

`Discovery: true` explicitly trusts the current HTTPS endpoint named by the
record's `lr` for log keys, witness policy, and bundle-signing keys. The manager
verifies the record signature before it fetches exactly
`<log-prefix>/dnsid-trust-profile`. The prefix's path and port are preserved.
Each uncached operation obtains a new profile snapshot. A profile with bundle
keys selects verified bundles; an empty key array selects the bounded scanner.
Set `RequireStreamBundle: true` if raw scanning is too expensive for your use.

This trust choice does not prove that witnesses have independent operators.
An attacker who controls the advertised HTTPS endpoint can replace its roots
and misrepresent history completeness. Lifecycle signatures, checkpoint
continuity, and identity/status checks still apply. `TrustedEntities` remains
a separate acceptance rule; this example accepts only the supplied governance
ID. Use independently supplied `TrustProfiles` or the managed factory if you
need independently accepted log roots.

The example sets 10-minute checkpoint-age and bundle-lifetime limits and uses
the default DNSSEC policy. It keeps checkpoint state in memory. Inject a durable
`TrustedCheckpointStore` for rollback protection across restarts, reuse the
registry, and do not share its store with pinned or managed trust for the same
origins. Stores must retain `DiscoveryScope` with each checkpoint and enforce a
finite origin-admission limit across reopening. The memory store permits 4,096
discovery origins; existing origins remain usable at capacity. Failed reads that
install no checkpoint consume no slot. Constrain or rate-limit verification
targets: valid histories from many origins can still fill finite storage. Raise
the store's limit or migrate retained state to recover capacity; do not discard
checkpoints. Later uncached operations do not reuse discovered roots or readers.
Older discovery stores without scope metadata need the explicit adapter migration
described in [compatibility](../../COMPATIBILITY.md#c2sp-trust-catalogs-and-advertised-log-trust).

The configuration loader also supports this mode, with 10-minute freshness
limits:

```json
{ "logTrust": { "discovery": true } }
```

Load it with `config.LoadDeploymentFile` and `config.Construct`. There is no
`DNSID_*` switch for discovery. Discovery cannot be combined with managed trust,
profiles, a policy document/URL, or direct bundle keys. HTTP log prefixes fail
in every scope. A missing or invalid profile never triggers another discovery
URL or a fallback trust mode.

This implements the draft advertised-log amendment in
[compliance PR #84](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/84),
built on the trust catalogs in [PR #72](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/72).
It changes trust bootstrap, not record, entry, or bundle formats. The method
amendment still requires upstream agreement before release.
