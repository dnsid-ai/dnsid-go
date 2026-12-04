#!/usr/bin/env bash
# Run SDK interoperability checks against a local alternate-registry checkout.
set -euo pipefail
sdk_dir="$(cd "$(dirname "$0")/.." && pwd)"
server_dir="${1:-$HOME/server}"
server_dir="$(cd "$server_dir" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$sdk_dir"/testdata/server-interop/*_test.go "$work/"
export GOWORK=off
export DNSID_SERVER_BINARY="$work/dnsid-server"
go -C "$server_dir" build -o "$DNSID_SERVER_BINARY" ./cmd/dnsid-server
go -C "$work" mod init dnsid-server-interop
go -C "$work" mod edit \
  -require=github.com/dnsid-ai/dnsid-go@v0.0.0 \
  -require=github.com/dnsid-ai/server@v0.0.0 \
  "-replace=github.com/dnsid-ai/dnsid-go=$sdk_dir" \
  "-replace=github.com/dnsid-ai/server=$server_dir"
go -C "$work" mod tidy
go -C "$work" test -race -count=1 -v -timeout=2m ./...
