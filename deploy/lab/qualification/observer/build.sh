#!/bin/bash
set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$dir/../../../.." && pwd)"
export MISE_TRUSTED_CONFIG_PATHS="$root/.mise.toml"

mkdir -p "$dir/bin"
cd "$root"
CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
  -ldflags="-s -w" \
  -o "$dir/bin/esf-lab-observer" \
  ./deploy/lab/qualification/observer
chmod 0755 "$dir/bin/esf-lab-observer"
