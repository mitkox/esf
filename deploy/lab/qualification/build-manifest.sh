#!/usr/bin/env bash
# Build the pinned V2 lab program binaries from source and check or update
# their committed digest manifest. Binaries under */bin/ are generated outputs
# and are intentionally not tracked.
set -Eeuo pipefail

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
root=$(CDPATH= cd -- "$here/../../.." && pwd -P)
manifest="$here/binaries.sha256"
mode="${1:---check}"

case "$mode" in
  --check|--write) ;;
  *)
    echo "usage: $0 [--check|--write]" >&2
    exit 2
    ;;
esac

"$here/programs/build.sh" >/dev/null
"$here/observer/build.sh" >/dev/null

files=(
  deploy/lab/qualification/observer/bin/esf-lab-observer
  deploy/lab/qualification/programs/bin/agent
  deploy/lab/qualification/programs/bin/builder
  deploy/lab/qualification/programs/bin/candidate_server
  deploy/lab/qualification/programs/bin/feedback
  deploy/lab/qualification/programs/bin/installer
  deploy/lab/qualification/programs/bin/observer
  deploy/lab/qualification/programs/bin/planning
  deploy/lab/qualification/programs/bin/sanitizer
  deploy/lab/qualification/programs/bin/trial_browser
  deploy/lab/qualification/programs/bin/trial_client
  deploy/lab/qualification/programs/bin/verifier
)

tmp=$(mktemp "${TMPDIR:-/tmp}/esf-lab-binary-manifest.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT

(
  cd "$root"
  sha256sum -- "${files[@]}"
) | LC_ALL=C sort -k2 >"$tmp"

if [ "$mode" = "--write" ]; then
  install -m 0644 "$tmp" "$manifest"
  echo "wrote $manifest"
  exit 0
fi

if [ ! -f "$manifest" ]; then
  echo "binary manifest is missing: $manifest" >&2
  exit 1
fi
if ! diff -u "$manifest" "$tmp"; then
  echo "source-built lab program digests differ from $manifest; run $0 --write" >&2
  exit 1
fi
echo "lab program digests match source-built binaries"
