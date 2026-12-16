# Registration smoke test against a real registry

Run from the SDK checkout:

```sh
DNSID_SMOKE_ALLOW_CREATE=1 ./scripts/test-registration.sh \
  /absolute/path/to/deployment.json \
  /absolute/path/to/private-smoke-state \
  go-registration-unique-name
```

Set `DNSID_API_KEY` in the environment for an organization credential; never put
it in the deployment file, command arguments, or committed files. Local registries
that do not require authentication can leave it unset.

**This creates a sandbox identity.** Use a v1 registry on loopback or
`https://api.dev.dnsid.ai` and an account with sandbox registration permission.
For example, use this deployment file:

```json
{"registry":{"registryUrl":"https://api.dev.dnsid.ai","api":"v1"}}
```

The script saves the operational key in `sandbox-key.json` in the private state
directory and checks the returned identity against registry status. It does not
delete the identity. Keep the key after success or failure. To retry the same
creation, reuse the deployment, state directory and name. The name contributes
to the replay key; it is not sent as a sandbox selector. Do not run concurrent
copies against the same state directory.
