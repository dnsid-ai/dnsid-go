#!/usr/bin/env bash
# Compare pre-merge and current SDKs against the same isolated v1 server state.
set -euo pipefail
sdk_dir="$(cd "$(dirname "$0")/.." && pwd)"
server_dir="$(cd "${1:-$HOME/dnsid}" && pwd)"
baseline=8e2402ade4dd4b707c212bb93bbabccef8c8209c
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GOWORK=off
export DNSID_V1_BINARY="$work/local-registry"
export DNSID_V1_UPGRADE="$work/upgrade"
export DNSID_LEGACY_FOUNDRY_DIR="$work/foundry"
mkdir -p "$work/baseline" "$work/check"
git -C "$sdk_dir" archive "$baseline" | tar -x -C "$work/baseline"
cp "$sdk_dir/testdata/foundry-upgrade/generate_test.go" "$work/baseline/foundry/legacy_export_test.go"
go -C "$work/baseline" test -tags dnsid_foundry -count=1 -run '^TestExportLegacyRegistryRecovery$' ./foundry
go -C "$server_dir" build -o "$DNSID_V1_BINARY" ./cmd/local-registry
cp "$sdk_dir"/testdata/registry-v1-interop/*_test.go "$work/check/"
go -C "$work/check" mod init dnsid-v1-interop
for source in "$work/baseline" "$sdk_dir"; do
  echo "Testing SDK: $source (baseline: $baseline)"
  go -C "$work/check" mod edit -require=github.com/dnsid-ai/dnsid-go@v0.0.0 \
    "-replace=github.com/dnsid-ai/dnsid-go=$source"
  go -C "$work/check" mod tidy
  if [[ "$source" == "$work/baseline" ]]; then
    go -C "$work/check" test -race -tags legacy -count=1 -v -timeout=3m ./...
  else
    go -C "$work/check" test -race -count=1 -v -timeout=3m ./...
  fi
done
go -C "$sdk_dir" test -race -tags dnsid_foundry -count=1 -run '^TestFoundryLegacyRegistryRecovery$' -v ./foundry
