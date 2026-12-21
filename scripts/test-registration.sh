#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <deployment.json> <private-state-dir> <unique-name>" >&2
  echo "Creates a sandbox identity and retains its key." >&2
  exit 2
fi
if [[ ${DNSID_SMOKE_ALLOW_CREATE:-} != 1 ]]; then
  echo "Set DNSID_SMOKE_ALLOW_CREATE=1 to allow identity creation on dev or loopback." >&2
  exit 2
fi

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
(cd "$repo_dir" && go build -o "$build_dir/registration-smoke" ./scripts/registration-smoke)

"${build_dir}/registration-smoke" "$@"
