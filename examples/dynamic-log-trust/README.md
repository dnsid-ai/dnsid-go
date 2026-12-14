# Dynamic log trust for a verifier

Run from the repository root with a published DNSid domain:

```sh
go run ./examples/dynamic-log-trust agent.example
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
continuity, and identity/status checks still apply. This example does not set
`TrustedEntities`: discovery admits verified logs without an entity allowlist.
If configured, `TrustedEntities` restricts entity acceptance; an empty list denies
all. Neither log admission nor protocol verification authorizes application actions.
Use independently supplied `TrustProfiles` or the managed factory if you need
independently accepted log roots.

The example sets 10-minute checkpoint-age and bundle-lifetime limits and uses
the default DNSSEC policy. It keeps checkpoint state in memory. Inject a durable
`TrustedCheckpointStore` for rollback protection across restarts, reuse the
registry, and do not share its store with pinned or managed trust for the same
origins. Stores must retain `DiscoveryScope` with each checkpoint and enforce a
finite origin-admission limit across reopening. The memory store permits 4,096
discovery origins; existing origins remain usable at capacity. New origins,
including migration predecessors, are staged until protocol, status, current-peer,
freshness, and any configured entity acceptance checks pass. Denial or failure
before publication consumes no slot and caches no provisional evidence. Direct
reader verification also waits for the complete requested operation and migration
chain before publishing. Profile retrieval or preloading alone does not admit logs.

Without an allowlist, any counterparty that passes verification can consume
capacity. Bound verification targets where feasible; rate limits alone do not
prevent eventual exhaustion. Raise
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
URL or a fallback trust mode. Private-host transport allowances also permit
counterparty-selected HTTPS paths and ports on matching hosts before entity
acceptance; use narrow allowances.

This implements the draft advertised-log amendment in
[compliance PR #84](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/84),
built on the trust catalogs in [PR #72](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/72).
It changes trust bootstrap, not record, entry, or bundle formats. The method
amendment still requires upstream agreement before release.
