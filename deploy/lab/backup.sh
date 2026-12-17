#!/usr/bin/env bash
# Bounded, owner-only backup snapshot for the dedicated ESF V2 lab host.
#
# Snapshots the ESF data and audit volumes, operator-exported Temporal state,
# factory/config files, trusted public keys and host service configuration into
# a new directory with a SHA-256 manifest and a small snapshot descriptor.
# It logs only counts and paths; file contents and credential bytes are never
# printed. Real lab backup/rehearsal is U11; this script is exercised with
# synthetic fixtures.
set -Eeuo pipefail
umask 077

SCHEMA="esf/order/lab-backup/v1"
MAX_FILES="${ESF_BACKUP_MAX_FILES:-200000}"
MAX_BYTES="${ESF_BACKUP_MAX_BYTES:-107374182400}"

die() {
  printf 'backup: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: backup.sh --output DIR --data DIR --audit DIR --temporal DIR
                 --config FILE... --public-key FILE... --host-config FILE...

  --output DIR       New archive directory (must not exist; created 0700).
  --data DIR         ESF order data root/volume snapshot source.
  --audit DIR        ESF independent audit/checkpoint volume source.
  --temporal DIR     Operator-exported Temporal durable-state snapshot source.
  --config FILE      Factory/order configuration file (repeatable, at least 1).
  --public-key FILE  Trusted public key file (repeatable, at least 1).
  --host-config FILE Host service config/registry/bearer file (repeatable, at least 1).

Limits: ESF_BACKUP_MAX_FILES (default 200000), ESF_BACKUP_MAX_BYTES (default 107374182400).
USAGE
}

[ "$#" -gt 0 ] || { usage >&2; exit 2; }

out=""
data=""
audit=""
temporal=""
configs=()
public_keys=()
host_configs=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) [ "$#" -ge 2 ] || die "--output needs a value"; out=$2; shift 2 ;;
    --data) [ "$#" -ge 2 ] || die "--data needs a value"; data=$2; shift 2 ;;
    --audit) [ "$#" -ge 2 ] || die "--audit needs a value"; audit=$2; shift 2 ;;
    --temporal) [ "$#" -ge 2 ] || die "--temporal needs a value"; temporal=$2; shift 2 ;;
    --config) [ "$#" -ge 2 ] || die "--config needs a value"; configs+=("$2"); shift 2 ;;
    --public-key) [ "$#" -ge 2 ] || die "--public-key needs a value"; public_keys+=("$2"); shift 2 ;;
    --host-config) [ "$#" -ge 2 ] || die "--host-config needs a value"; host_configs+=("$2"); shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$MAX_FILES" =~ ^[0-9]+$ && "$MAX_FILES" -gt 0 ]] || die "ESF_BACKUP_MAX_FILES must be a positive integer"
[[ "$MAX_BYTES" =~ ^[0-9]+$ && "$MAX_BYTES" -gt 0 ]] || die "ESF_BACKUP_MAX_BYTES must be a positive integer"

canon_dir() {
  local label=$1 dir=$2 real
  [ -n "$dir" ] || die "$label is required"
  [[ "$dir" = /* ]] || die "$label must be an absolute path"
  [ -d "$dir" ] || die "$label is missing"
  [ ! -L "$dir" ] || die "$label must not be a symlink"
  real=$(cd "$dir" && pwd -P)
  [ "$real" = "$dir" ] || die "$label must be a canonical path"
  printf '%s\n' "$real"
}

data=$(canon_dir "--data" "$data")
audit=$(canon_dir "--audit" "$audit")
temporal=$(canon_dir "--temporal" "$temporal")

[ -n "$out" ] || die "--output is required"
[[ "$out" = /* ]] || die "--output must be an absolute path"
out_parent=$(dirname "$out")
out_base=$(basename "$out")
[ "$out_base" != "/" ] && [ "$out_base" != "." ] && [ "$out_base" != ".." ] || die "invalid --output path"
[ -d "$out_parent" ] || die "--output parent directory is missing"
out_parent=$(cd "$out_parent" && pwd -P)
out="$out_parent/$out_base"
[ ! -e "$out" ] && [ ! -L "$out" ] || die "--output already exists"
for src in "$data" "$audit" "$temporal"; do
  case "$out/" in
    "$src/"*) die "--output must be outside the snapshot source $src" ;;
  esac
done

[ "${#configs[@]}" -gt 0 ] || die "at least one --config FILE is required"
[ "${#public_keys[@]}" -gt 0 ] || die "at least one --public-key FILE is required"
[ "${#host_configs[@]}" -gt 0 ] || die "at least one --host-config FILE is required"

canon_file() {
  local label=$1 file=$2
  [ -n "$file" ] || die "$label is required"
  [[ "$file" = /* ]] || die "$label must be an absolute path"
  [ -f "$file" ] && [ ! -L "$file" ] || die "$label must be a regular non-symlink file"
}

total_files=0
total_bytes=0
add_limits() {
  local files=$1 bytes=$2
  total_files=$((total_files + files))
  total_bytes=$((total_bytes + bytes))
  [ "$total_files" -le "$MAX_FILES" ] || die "snapshot exceeds file limit ($MAX_FILES)"
  [ "$total_bytes" -le "$MAX_BYTES" ] || die "snapshot exceeds byte limit ($MAX_BYTES)"
}

# Reject symlinks and special files before copying, and enforce the bounds.
account_tree() {
  local label=$1 dir=$2 bad files bytes
  bad=$(find "$dir" \( ! -type f ! -type d \) -print -quit)
  [ -z "$bad" ] || die "$label contains a symlink or special file"
  files=$(find "$dir" -type f -printf '.' | wc -c | tr -d ' ')
  bytes=$(find "$dir" -type f -printf '%s\n' | awk '{s+=$1} END {print s+0}')
  add_limits "$files" "$bytes"
}

account_tree "--data" "$data"
account_tree "--audit" "$audit"
account_tree "--temporal" "$temporal"

declare -A seen_config=() seen_public=() seen_host=()
for file in "${configs[@]}"; do
  canon_file "--config" "$file"
  base=$(basename "$file")
  [ -z "${seen_config[$base]+x}" ] || die "duplicate --config basename: $base"
  seen_config[$base]=1
  add_limits 1 "$(stat -c %s -- "$file")"
done
for file in "${public_keys[@]}"; do
  canon_file "--public-key" "$file"
  base=$(basename "$file")
  [ -z "${seen_public[$base]+x}" ] || die "duplicate --public-key basename: $base"
  seen_public[$base]=1
  add_limits 1 "$(stat -c %s -- "$file")"
done
for file in "${host_configs[@]}"; do
  canon_file "--host-config" "$file"
  base=$(basename "$file")
  [ -z "${seen_host[$base]+x}" ] || die "duplicate --host-config basename: $base"
  seen_host[$base]=1
  add_limits 1 "$(stat -c %s -- "$file")"
done

tmp=$(mktemp -d "$out_parent/.${out_base}.partial.XXXXXX")
manifest_stage="$out_parent/.${out_base}.manifest.$$"
chmod 0700 "$tmp"
cleanup() {
  rm -f -- "${manifest_stage:-}"
  if [ -n "${tmp:-}" ] && [ -d "$tmp" ]; then
    rm -rf -- "$tmp"
  fi
}
trap cleanup EXIT

copy_dir() {
  local src=$1 dst=$2
  mkdir -p "$dst"
  cp -a -- "$src/." "$dst/"
}

copy_dir "$data" "$tmp/data"
copy_dir "$audit" "$tmp/audit"
copy_dir "$temporal" "$tmp/temporal"
mkdir -p "$tmp/config" "$tmp/public-keys" "$tmp/host-config"
for file in "${configs[@]}"; do
  cp -- "$file" "$tmp/config/$(basename "$file")"
done
for file in "${public_keys[@]}"; do
  cp -- "$file" "$tmp/public-keys/$(basename "$file")"
done
for file in "${host_configs[@]}"; do
  cp -- "$file" "$tmp/host-config/$(basename "$file")"
done

# The archive is owner-only at every level.
find "$tmp" -type d -exec chmod 0700 {} +
find "$tmp" -type f -exec chmod 0600 {} +

payload_files=$(find "$tmp" -type f -printf '.' | wc -c | tr -d ' ')
payload_bytes=$(find "$tmp" -type f -printf '%s\n' | awk '{s+=$1} END {print s+0}')
created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cat >"$tmp/snapshot.json" <<JSON
{"schema":"$SCHEMA","created_at":"$created_at","files":$payload_files,"bytes":$payload_bytes,"snapshot":"data,audit,temporal,config,public-keys,host-config"}
JSON
chmod 0600 "$tmp/snapshot.json"

(
  cd "$tmp"
  find . -type f ! -name manifest.sha256 -printf '%P\0' | LC_ALL=C sort -z | xargs -0 -r sha256sum --
) >"$manifest_stage"
chmod 0600 "$manifest_stage"
mv -- "$manifest_stage" "$tmp/manifest.sha256"

mv -- "$tmp" "$out"
tmp=""
manifest_stage=""
chmod 0700 "$out"
printf 'backup: snapshot %s files=%s bytes=%s manifest=%s/manifest.sha256\n' "$out" "$payload_files" "$payload_bytes" "$out"
