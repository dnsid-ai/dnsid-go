# Web Bot Auth example

Signs an HTTP request and a key directory response, then prints both without
sending the request. Web Bot Auth requires an Ed25519 operational key.

For a READY DNSid Local agent (see [local issuance](../registry-publish/#local)):

```sh
dnsid local run my-agent -- go run ./examples/webbotauth
```

For the current hosted CLI identity:

```sh
go run ./examples/webbotauth
```

The [shared loader](../internal/identity/identity.go) reads `DNSID_CONFIG_DIR`
(default `~/.dnsid`) and applies the environment settings. DNSid Local supplies
its DNS server, CA bundle, and log policy. Without an explicit policy or trust
profile, the example uses the SDK's managed log catalog. `config.Construct`
verifies that the published operational key matches the selected key before signing.
