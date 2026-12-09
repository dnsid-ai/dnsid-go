# Known Verifier Extension

This verify-only subpackage wraps the open-source DNSid verifier with Known
Systems AI, Inc.'s `UNREGISTERED` outcome, permanent registration URL
(`https://knownsystems.ai/register`), and configurable gate modes (`strict` and
`optional`).

- Core DNSid packages never import or re-export this package.
- This package depends only on verification surfaces (`dnsid` and `httpsig`)
  and pulls in no registry, key-provisioning, or Foundry creation dependencies.
- Broken DNS lookups (`dns_resolution`), DNSSEC failures (`dnssec_failed`),
  malformed records or headers, invalid signatures, and revoked/retired states
  never map to `UNREGISTERED` and are never passed through in `optional` mode.

## Usage

```go
base, err := dnsid.NewVerifier(dnsid.WithLogRegistry(logRegistry))
if err != nil {
	return err
}
httpBase := httpsig.New(base, "", nil, httpsig.Config{})

verifier, err := knownverify.New(base, knownverify.Config{
	Mode:         knownverify.GateModeStrict, // or knownverify.GateModeOptional
	HTTPVerifier: httpBase,
	OnUnregistered: func(ev knownverify.UnregisteredEvent) {
		logger.Info("unregistered caller",
			"subject", ev.Subject,
			"reason", ev.Reason,
			"registration_url", ev.RegistrationURL,
		)
	},
})
```
