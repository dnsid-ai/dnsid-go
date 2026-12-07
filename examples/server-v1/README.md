# Original registry (v1) issuance example

Runs the same registration and bilateral log-issuance flow as
[`examples/server-v2`](../server-v2/), using the original `/api/v1` contract.

```sh
dnsid local up
go run ./examples/server-v1 -state /tmp/dnsid-example-v1
```

Defaults: `http://127.0.0.1:7755`, agent `example.dev.dnsid.test`.
Use `-registry` and `-domain` for a different local listener or zone.
Set `DNSID_API_KEY` if the local server requires authentication.

The example saves its key and signed ISSUANCE, submits through the registry,
then verifies log inclusion and both signatures. Rerun with the same state
directory to resume; do not run two processes against that directory.

See the [v1-to-v2 code migration](../server-v2/README.md#code-migration)
for the code diff, wire routes, replay differences, and development limits.
These examples use local-only transport and do not verify public DNS or
enable application signing.
