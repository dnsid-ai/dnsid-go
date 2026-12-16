# DNSid registry-publish example

Publishes an agent's `_dnsid` identity record through the DNSid registry. It loads the current
identity with `config.LoadCliDirectory` (`$DNSID_CONFIG_DIR` under `dnsid local run`, otherwise
`~/.dnsid`) merged with `config.LoadEnvironment`, reads the agent's registration, then either
signs the registry-prepared canonical identity record with the local entity key (client publication
authority) or waits for registry-managed DNS publication and verifies the published record.

The registry client comes from `config.RegistryClientFromEnvironment(nil)`: `DNSID_REGISTRY_URL` and
`DNSID_API_KEY`, and `DNSID_REGISTRY_API`, defaulting to the original local registry at
`http://127.0.0.1:7755`. Set `DNSID_REGISTRY_API=v2` for the alternate server.
This example does not create an identity or countersign its ISSUANCE. Complete
alternate issuance first; its client-controlled signature publication is unsupported.

## Local

For a new agent, run the first command once to countersign ISSUANCE. If the
agent is already READY, run only the second command.

```sh
dnsid local run my-agent -- dnsid log issue --domain my-agent.test
dnsid local run my-agent -- go run ./examples/registry-publish
```

For registry-managed publication, if neither `ek_url` nor `DNSID_EK_URL` is set,
the example expects `https://dnsid.<governance_id>/.well-known/dnsid-ek.json`.
DNSid Local omits this URL. The SDK checks the expected configuration against
both the registration and the verified DNS record. For a different entity key
URL, set `DNSID_EK_URL` from the original registration.

The example uses the SDK's managed log catalog unless the environment supplies
a policy or trust profile. `dnsid local run` supplies the local policy, DNS
server, and CA bundle.

## Hosted

Create the identity once with `dnsid auth login` + `dnsid init --env production --domain <fqdn>`
(see [QUICKSTART.md](../../QUICKSTART.md)), then point the example at the hosted registry with a
console-issued key:

```sh
export DNSID_REGISTRY_URL=https://api.dnsid.ai
export DNSID_API_KEY=...   # from the console
go run ./examples/registry-publish
```

Client-controlled publication also needs the entity key on disk (`entity_key_path` in `config.json`).

## Initial publication versus application signing

This example is publication setup: it explicitly opens the existing operational
key and injects it into `config.Construct`, so an unpublished identity can reach
the registry. The caller owns binding checks and the injected provider's lifetime;
cleanup runs before the process exits, including on failure. This manager is not
evidence of an authenticated established application signer. For subsequent
application signing, use ordinary configuration-selected `Construct`, which
requires fresh verified publication matching the selected key. Changing key
configuration does not authorize rotation.

Client-controlled publication validates and signs the registry-prepared canonical
record and returns the registry result; it does not independently verify DNS after
submission. The registry-managed branch waits for and verifies DNS publication.
