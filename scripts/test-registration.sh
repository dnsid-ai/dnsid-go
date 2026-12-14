#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <deployment.json> <private-state-dir> <unique-live-name>" >&2
  echo "Creates a Live identity and a sandbox identity. Keys and recovery state are retained." >&2
  exit 2
fi
if [[ ${DNSID_SMOKE_ALLOW_CREATE:-} != 1 ]]; then
  echo "Set DNSID_SMOKE_ALLOW_CREATE=1 to allow identity creation on dev or loopback." >&2
  exit 2
fi

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
(cd "$repo_dir" && go build -tags dnsid_foundry -o "$build_dir/registration-smoke" ./scripts/registration-smoke)

result=0
# Separate processes exercise persisted recovery, not a reused in-memory handle.
if "$build_dir/registration-smoke" create "$@"; then
  "$build_dir/registration-smoke" resume "$@" || result=1
else
  echo "FAIL Live create; skipping resume to avoid creating a replacement." >&2
  result=1
fi
# Exercise sandbox registration even if Live creation/readiness failed.
"$build_dir/registration-smoke" sandbox "$@" || result=1
exit "$result"
