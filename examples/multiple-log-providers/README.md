# Multiple trusted log providers

Trust two independently supplied log profiles in one verification-only manager.
Each profile binds an exact scope and log prefix to its log/witness policy and
bundle-signing keys. Obtain both files through a trusted channel, not from the
identity being verified. Use profiles for two different logs.

From the repository root, with real profiles and published DNSid domains:

```sh
go run ./examples/multiple-log-providers \
  /trusted/provider-a.json /trusted/provider-b.json \
  agent-a.example agent-b.example
```

`config.LogTrust.Profiles` accepts both profiles. `config.Construct` builds one
catalog with exact scope/prefix dispatch, a shared fetcher, and a shared
checkpoint store. Unknown logs fail verification. Duplicate selectors and
checkpoint origins fail at construction; profiles cannot replace each other.
Set `settings.LogTrust.Managed = true` to add the managed catalog without
replacing any managed selector or origin.

Both providers are trusted at once; a domain uses the provider named in its
`lr`. Verification does not require approval from both providers. Add ordinary
SDK settings to `settings.Dnsid`; the same transport settings reach both log
readers and the identity manager. The example does not load environment
variables or select local signing keys.

This example panics on errors, keeps checkpoints in memory, and does not configure
cross-log migration verification. It uses the config helper's 10-minute
checkpoint-age and bundle-lifetime defaults.
