#!/usr/bin/env bash
# Bounded, owner-only dry-run restore check for the dedicated ESF V2 lab host.
#
# Validates a backup.sh archive and its SHA-256 manifest, checks expected
# public keys/config files, requires the admission gate to be closed, copies
# the archived data/audit/Temporal/config trees into a private restore root,
# re-verifies the copy, renders a read-only reader configuration from a
# template and runs only the offline `order v2 restore check` command for the
# copied data. It never starts a worker or service and logs no file contents or
# credential bytes. Real lab restore/rehearsal is U11.
set -Eeuo pipefail
umask 077

SCHEMA="esf/order/lab-backup/v1"
MAX_FILES="${ESF_RESTORE_MAX_FILES:-200000}"
MAX_BYTES="${ESF_RESTORE_MAX_BYTES:-107374182400}"
MAX_MANIFEST_BYTES="${ESF_RESTORE_MAX_MANIFEST_BYTES:-20971520}"

die() {
  printf 'restore-check: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: restore-check.sh --archive DIR --admission-gate FILE
                        --reader-config-template FILE --baseline FILE
                        [--restore-root DIR] [--guests FILE]
                        [--expected-public-key FILE]... [--expected-config FILE]...
                        [--factory-bin PATH]

  --archive DIR                 Archive produced by backup.sh.
  --admission-gate FILE         Owner-only file containing exactly `closed`.
  --reader-config-template FILE Read-only reader TOML containing @RESTORE_ROOT@.
  --baseline FILE               Owner-only V2 restore baseline JSON.
  --restore-root DIR            Optional empty/new private directory for the copy.
  --guests FILE                 Optional owner-only provider guest inventory JSON.
  --expected-public-key FILE    Compare this key with public-keys/<basename>.
  --expected-config FILE        Compare with config/<basename> or host-config/<basename>.
  --factory-bin PATH            Factory executable for `order v2 restore check` (default: factory).

Limits: ESF_RESTORE_MAX_FILES, ESF_RESTORE_MAX_BYTES, ESF_RESTORE_MAX_MANIFEST_BYTES.
USAGE
}

[ "$#" -gt 0 ] || { usage >&2; exit 2; }

archive=""
gate=""
restore_root_arg=""
template=""
baseline=""
guests=""
factory_bin="factory"
expected_public=()
expected_config=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --archive) [ "$#" -ge 2 ] || die "--archive needs a value"; archive=$2; shift 2 ;;
    --admission-gate) [ "$#" -ge 2 ] || die "--admission-gate needs a value"; gate=$2; shift 2 ;;
    --restore-root) [ "$#" -ge 2 ] || die "--restore-root needs a value"; restore_root_arg=$2; shift 2 ;;
    --reader-config-template) [ "$#" -ge 2 ] || die "--reader-config-template needs a value"; template=$2; shift 2 ;;
    --baseline) [ "$#" -ge 2 ] || die "--baseline needs a value"; baseline=$2; shift 2 ;;
    --guests) [ "$#" -ge 2 ] || die "--guests needs a value"; guests=$2; shift 2 ;;
    --factory-bin) [ "$#" -ge 2 ] || die "--factory-bin needs a value"; factory_bin=$2; shift 2 ;;
    --expected-public-key) [ "$#" -ge 2 ] || die "--expected-public-key needs a value"; expected_public+=("$2"); shift 2 ;;
    --expected-config) [ "$#" -ge 2 ] || die "--expected-config needs a value"; expected_config+=("$2"); shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$MAX_FILES" =~ ^[0-9]+$ && "$MAX_FILES" -gt 0 ]] || die "ESF_RESTORE_MAX_FILES must be a positive integer"
[[ "$MAX_BYTES" =~ ^[0-9]+$ && "$MAX_BYTES" -gt 0 ]] || die "ESF_RESTORE_MAX_BYTES must be a positive integer"
[[ "$MAX_MANIFEST_BYTES" =~ ^[0-9]+$ && "$MAX_MANIFEST_BYTES" -gt 0 ]] || die "ESF_RESTORE_MAX_MANIFEST_BYTES must be a positive integer"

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

require_path() {
  local label=$1 path=$2
  [ -n "$path" ] || die "$label is required"
  [[ "$path" = /* ]] || die "$label must be an absolute path"
  [ -e "$path" ] || die "$label is missing"
  [ ! -L "$path" ] || die "$label must not be a symlink"
}

require_owner_private() {
  local label=$1 path=$2
  require_path "$label" "$path"
  if [ -n "$(find "$path" -maxdepth 0 \( -perm /077 \) -print 2>/dev/null)" ]; then
    die "$label must be owner-only (no group or other permissions)"
  fi
}

require_owner_file() {
  local label=$1 path=$2
  require_owner_private "$label" "$path"
  [ -f "$path" ] || die "$label must be a regular file"
}

require_owner_dir() {
  local label=$1 path=$2
  require_owner_private "$label" "$path"
  [ -d "$path" ] || die "$label must be a directory"
}

require_regular_readable() {
  local label=$1 path=$2
  require_path "$label" "$path"
  [ -f "$path" ] && [ -r "$path" ] || die "$label must be a readable regular file"
}

sha_of() {
  sha256sum -- "$1" | awk '{print $1}'
}

archive=$(canon_dir "--archive" "$archive")
require_owner_dir "archive" "$archive"
if [ -n "$(find "$archive" \( ! -type f ! -type d \) -print -quit)" ]; then
  die "archive contains a symlink or special file"
fi
if [ -n "$(find "$archive" \( -perm /077 \) -print -quit)" ]; then
  die "archive must be owner-only at every level"
fi

# The admission gate must prove protected admission is closed before restore.
require_owner_file "admission gate" "$gate"
gate_bytes=$(stat -c %s -- "$gate")
[ "$gate_bytes" -le 64 ] || die "admission gate is too large"
gate_state=$(tr -d '[:space:]' < "$gate")
[ "$gate_state" = "closed" ] || die "admission is not closed; refusing restore"

manifest_file="$archive/manifest.sha256"
require_owner_file "archive manifest" "$manifest_file"
manifest_size=$(stat -c %s -- "$manifest_file")
[ "$manifest_size" -gt 0 ] || die "archive manifest is empty"
[ "$manifest_size" -le "$MAX_MANIFEST_BYTES" ] || die "archive manifest exceeds size limit"
snapshot_file="$archive/snapshot.json"
require_owner_file "archive snapshot descriptor" "$snapshot_file"
if ! grep -Fq "\"schema\":\"$SCHEMA\"" "$snapshot_file"; then
  die "archive snapshot descriptor has an unknown schema"
fi

declare -A manifest_hashes=()
entry_count=0
entry_bytes=0
while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || die "archive manifest contains an empty line"
  sha=${line:0:64}
  sep=${line:64:2}
  path=${line:66}
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "archive manifest has a malformed digest"
  [ "$sep" = "  " ] || die "archive manifest has a malformed entry"
  [ -n "$path" ] || die "archive manifest entry has no path"
  [ "$path" != "manifest.sha256" ] || die "archive manifest lists itself"
  [[ "$path" != /* ]] || die "archive manifest path must be relative"
  [[ "$path" != *\\* ]] || die "archive manifest path is not canonical"
  [[ "$path" != *$'\r'* && "$path" != *$'\n'* ]] || die "archive manifest path has control characters"
  case "/$path/" in
    */../*|*/./*|*//*) die "archive manifest path is not canonical" ;;
  esac
  [ -z "${manifest_hashes[$path]+x}" ] || die "archive manifest has a duplicate path"
  full="$archive/$path"
  [ -f "$full" ] && [ ! -L "$full" ] || die "archive manifest names a missing or non-regular file"
  size=$(stat -c %s -- "$full")
  entry_count=$((entry_count + 1))
  entry_bytes=$((entry_bytes + size))
  [ "$entry_count" -le "$MAX_FILES" ] || die "archive exceeds file limit ($MAX_FILES)"
  [ "$entry_bytes" -le "$MAX_BYTES" ] || die "archive exceeds byte limit ($MAX_BYTES)"
  manifest_hashes[$path]=$sha
done <"$manifest_file"
[ "$entry_count" -gt 0 ] || die "archive manifest is empty"

while IFS= read -r -d '' rel; do
  [ "$rel" = "manifest.sha256" ] && continue
  [ -n "${manifest_hashes[$rel]+x}" ] || die "archive contains an unlisted file: $rel"
done < <(find "$archive" -type f -printf '%P\0')

if ! (cd "$archive" && sha256sum -c --strict --quiet manifest.sha256 >/dev/null 2>&1); then
  die "archive manifest mismatch or missing file"
fi
if [ -z "${manifest_hashes[snapshot.json]+x}" ]; then
  die "archive snapshot descriptor is not covered by the manifest"
fi

# Compare supplied trusted keys/config against the archived copies.
for f in "${expected_public[@]}"; do
  require_regular_readable "expected public key" "$f"
  base=$(basename "$f")
  rel="public-keys/$base"
  [ -n "${manifest_hashes[$rel]+x}" ] || die "expected public key is missing from archive: $base"
  [ "$(sha_of "$f")" = "${manifest_hashes[$rel]}" ] || die "expected public key does not match archive: $base"
done
for f in "${expected_config[@]}"; do
  require_regular_readable "expected config" "$f"
  base=$(basename "$f")
  match=""
  if [ -n "${manifest_hashes[config/$base]+x}" ]; then
    match="config/$base"
  elif [ -n "${manifest_hashes[host-config/$base]+x}" ]; then
    match="host-config/$base"
  fi
  [ -n "$match" ] || die "expected config is missing from archive: $base"
  [ "$(sha_of "$f")" = "${manifest_hashes[$match]}" ] || die "expected config does not match archive: $base"
done

require_owner_file "reader config template" "$template"
template_size=$(stat -c %s -- "$template")
[ "$template_size" -gt 0 ] && [ "$template_size" -le 65536 ] || die "reader config template has an invalid size"
if grep -Eq '^[[:space:]]*(key_file|permission_token_file)[[:space:]]*=' "$template"; then
  die "reader config template must be read-only (no key_file or permission_token_file)"
fi
if ! grep -Fq '@RESTORE_ROOT@' "$template"; then
  die "reader config template must reference @RESTORE_ROOT@"
fi
require_owner_file "restore baseline" "$baseline"
baseline_size=$(stat -c %s -- "$baseline")
[ "$baseline_size" -gt 0 ] && [ "$baseline_size" -le 8388608 ] || die "restore baseline has an invalid size"
if [ -n "$guests" ]; then
  require_owner_file "guest inventory" "$guests"
  guests_size=$(stat -c %s -- "$guests")
  [ "$guests_size" -le 8388608 ] || die "guest inventory exceeds size limit"
fi

scratch=""
restore_root=""
keep_restore=0
cleanup() {
  if [ -n "${scratch:-}" ] && [ -d "$scratch" ]; then
    rm -rf -- "$scratch"
  fi
  if [ "${keep_restore:-0}" = 0 ] && [ -n "${restore_root:-}" ] && [ -d "$restore_root" ]; then
    rm -rf -- "$restore_root"
  fi
}
trap cleanup EXIT

if [ -n "$restore_root_arg" ]; then
  [[ "$restore_root_arg" = /* ]] || die "--restore-root must be an absolute path"
  if [ -e "$restore_root_arg" ] || [ -L "$restore_root_arg" ]; then
    restore_root=$(canon_dir "--restore-root" "$restore_root_arg")
    require_owner_dir "--restore-root" "$restore_root"
    [ -z "$(find "$restore_root" -mindepth 1 -maxdepth 1 -print -quit)" ] || die "--restore-root must be empty"
  else
    rr_parent=$(dirname "$restore_root_arg")
    rr_base=$(basename "$restore_root_arg")
    [ "$rr_base" != "/" ] && [ "$rr_base" != "." ] && [ "$rr_base" != ".." ] || die "invalid --restore-root path"
    [ -d "$rr_parent" ] || die "--restore-root parent directory is missing"
    rr_parent=$(cd "$rr_parent" && pwd -P)
    restore_root="$rr_parent/$rr_base"
    mkdir -m 0700 -- "$restore_root"
  fi
  keep_restore=1
else
  restore_root=$(mktemp -d "${TMPDIR:-/tmp}/esf-restore-check.XXXXXX")
  chmod 0700 "$restore_root"
fi
[ "$restore_root" != "$archive" ] || die "--restore-root must differ from --archive"
case "$restore_root/" in
  "$archive/"*) die "--restore-root must be outside --archive" ;;
esac
case "$archive/" in
  "$restore_root/"*) die "--archive must be outside --restore-root" ;;
esac
scratch=$(mktemp -d "${TMPDIR:-/tmp}/esf-restore-scratch.XXXXXX")
chmod 0700 "$scratch"

# Copy the archived data set into the fresh private restore root and re-verify
# the copied bytes against the manifest.
for dir in data audit temporal config public-keys host-config; do
  [ -d "$archive/$dir" ] || die "archive is missing $dir/"
  cp -a -- "$archive/$dir" "$restore_root/$dir"
done
cp -a -- "$snapshot_file" "$restore_root/snapshot.json"
find "$restore_root" -type d -exec chmod 0700 {} +
find "$restore_root" -type f -exec chmod 0600 {} +
cp -- "$manifest_file" "$scratch/manifest.sha256"
if ! (cd "$restore_root" && sha256sum -c --strict --quiet "$scratch/manifest.sha256" >/dev/null 2>&1); then
  die "copied restore data failed manifest verification"
fi

# Render a read-only reader configuration for the copied data set.
template_body=$(cat -- "$template")
reader_cfg="$scratch/reader.toml"
printf '%s\n' "${template_body//@RESTORE_ROOT@/$restore_root}" >"$reader_cfg"
chmod 0600 "$reader_cfg"
if grep -Fq '@RESTORE_ROOT@' "$reader_cfg"; then
  die "rendered reader config still contains @RESTORE_ROOT@"
fi
if grep -Eq '^[[:space:]]*(key_file|permission_token_file)[[:space:]]*=' "$reader_cfg"; then
  die "rendered reader config is not read-only"
fi

if [[ "$factory_bin" == */* ]]; then
  require_path "factory binary" "$factory_bin"
  [ -x "$factory_bin" ] && [ -f "$factory_bin" ] || die "factory binary is not executable"
  factory_path=$factory_bin
else
  factory_path=$(command -v -- "$factory_bin" 2>/dev/null || true)
  [ -n "$factory_path" ] || die "factory binary was not found on PATH"
fi

check_args=(--config "$reader_cfg" order v2 restore check "$baseline")
if [ -n "$guests" ]; then
  check_args+=(--guests "$guests")
fi
set +e
"$factory_path" "${check_args[@]}" >"$scratch/restore-check.out" 2>"$scratch/restore-check.err"
factory_status=$?
set -e
if [ "$factory_status" -ne 0 ]; then
  die "dry-run read-only restore check failed (exit $factory_status); admission remains closed"
fi
if grep -Eq '^[[:space:]]*(key_file|permission_token_file)' "$reader_cfg"; then
  die "reader config gained a writer field during dry run"
fi

result_summary="files=$entry_count bytes=$entry_bytes admission=closed factory=restore-check-passed"
if [ "$keep_restore" = 1 ]; then
  result_summary="$result_summary restore_root=$restore_root"
fi
printf 'restore-check: dry-run restore check passed (%s)\n' "$result_summary"
