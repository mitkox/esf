#!/usr/bin/env bash
# Build the pinned ESF V2 lab qualification guest programs as static
# linux/amd64 binaries under deploy/lab/qualification/programs/bin/.
set -Eeuo pipefail
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
root=$(CDPATH= cd -- "$here/../../../.." && pwd -P)
cd "$root"
export MISE_TRUSTED_CONFIG_PATHS="$root/.mise.toml${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
mkdir -p "$here/bin"
programs=(planning feedback builder installer verifier observer sanitizer trial_client trial_browser agent candidate_server)
for name in "${programs[@]}"; do
  go build -trimpath -buildvcs=false -o "$here/bin/$name" "./deploy/lab/qualification/programs/$name"
  chmod 0755 "$here/bin/$name"
done
sha256sum "$here"/bin/*
