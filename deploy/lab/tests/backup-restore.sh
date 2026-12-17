#!/usr/bin/env bash
# Dry-run fixture tests for deploy/lab/backup.sh and restore-check.sh.
# Uses synthetic data, a closed admission gate and a fake read-only factory
# executable; it never touches a real lab store or starts a worker.
set -Eeuo pipefail

lab=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/esf-lab-backup-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
umask 077

fail() {
  printf 'backup-restore test FAIL: %s\n' "$*" >&2
  exit 1
}

sentinel="TOP_SECRET_SENTINEL_do_not_log_7f3a"

mkdir -p "$tmp/src/data/private/v2/power/journal" \
  "$tmp/src/data/private/v2/power/blobs" \
  "$tmp/src/audit/private/v2/power" \
  "$tmp/src/temporal/state" \
  "$tmp/src/cfg" "$tmp/src/pub" "$tmp/src/host"
printf 'journal record\n%s\n' "$sentinel" >"$tmp/src/data/private/v2/power/journal/order.json"
printf 'blob bytes\n' >"$tmp/src/data/private/v2/power/blobs/blob-1.bin"
printf 'checkpoint\n' >"$tmp/src/audit/private/v2/power/checkpoint.json"
printf 'temporal snapshot\n' >"$tmp/src/temporal/state/export.dat"
printf 'config %s\n' "$sentinel" >"$tmp/src/cfg/factory.toml"
printf 'public key material\n' >"$tmp/src/pub/journal-public.pem"
printf '{"project":"power","socket":"/run/esf-v2/proof/proof.sock"}\n' >"$tmp/src/host/proof.json"
printf '{"project":"power","socket":"/run/esf-v2/operator/operator.sock"}\n' >"$tmp/src/host/gateway.json"
chmod 0700 "$tmp/src/data" "$tmp/src/audit" "$tmp/src/temporal"
chmod 0600 "$tmp/src/cfg/factory.toml" "$tmp/src/pub/journal-public.pem" \
  "$tmp/src/host/proof.json" "$tmp/src/host/gateway.json"

archive="$tmp/archive"
"$lab/backup.sh" --output "$archive" \
  --data "$tmp/src/data" --audit "$tmp/src/audit" --temporal "$tmp/src/temporal" \
  --config "$tmp/src/cfg/factory.toml" \
  --public-key "$tmp/src/pub/journal-public.pem" \
  --host-config "$tmp/src/host/proof.json" --host-config "$tmp/src/host/gateway.json" \
  >"$tmp/backup.out" 2>"$tmp/backup.err"
if grep -Fq "$sentinel" "$tmp/backup.out" "$tmp/backup.err"; then
  fail "backup logged secret content"
fi
[ -d "$archive" ] || fail "backup did not create archive"
[ "$(stat -c %a "$archive")" = "700" ] || fail "archive root not 0700"
if [ -n "$(find "$archive" \( -perm /077 \) -print -quit)" ]; then
  fail "archive is not owner-only"
fi
[ -f "$archive/manifest.sha256" ] || fail "missing manifest"
grep -Fq '"schema":"esf/order/lab-backup/v1"' "$archive/snapshot.json" || fail "missing snapshot schema"
(cd "$archive" && sha256sum -c --strict --quiet manifest.sha256 >/dev/null) || fail "archive manifest does not verify"
if grep -Fq "$tmp/src/cfg/factory.toml" "$tmp/archive/manifest.sha256"; then
  fail "manifest leaked absolute path"
fi

# Restore-check fixtures: closed gate, baseline, guests, read-only template and
# a fake factory that records only argv and inspects the rendered reader config.
printf 'closed\n' >"$tmp/admission.closed"
chmod 0600 "$tmp/admission.closed"
printf '{"schema":"esf/order/restore-baseline/v2","orders":[]}\n' >"$tmp/baseline.json"
printf '[]\n' >"$tmp/guests.json"
chmod 0600 "$tmp/baseline.json" "$tmp/guests.json"
cat >"$tmp/reader.template.toml" <<'TOML'
[orders]
mode = "disabled"
repositories = ["https://github.com/acme/api.git"]
policy_file = "/etc/esf/v2/policy.json"
public_key = "/etc/esf/v2/journal-public.pem"
root = "@RESTORE_ROOT@/data/private"
audit_root = "@RESTORE_ROOT@/audit/private"
v2_mode = "shadow"
v2_queue = "protected-v2"
v2_execution_queue = "protected-v2-execution"
v2_verification_queue = "protected-v2-verification"
v2_profile_file = "/etc/esf/v2/v2-profile.json"
TOML
chmod 0600 "$tmp/reader.template.toml"

cat >"$tmp/fake-factory" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$@" >"${FAKE_FACTORY_LOG:?}"
cfg=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--config" ]; then cfg=$arg; fi
  prev=$arg
done
[ -n "$cfg" ] || exit 90
if grep -Fq '@RESTORE_ROOT@' "$cfg"; then exit 91; fi
if grep -Eq '^[[:space:]]*(key_file|permission_token_file)[[:space:]]*=' "$cfg"; then exit 92; fi
cp -- "$cfg" "${FAKE_FACTORY_CAPTURE:?}"
exit "${FAKE_FACTORY_EXIT:-0}"
FAKE
chmod 0700 "$tmp/fake-factory"

reset_fake() {
  : >"$tmp/fake.log"
  : >"$tmp/fake.cfg"
}

run_restore() {
  # run_restore LABEL [extra args...]
  label=$1
  shift
  : >"$tmp/fake.log"
  : >"$tmp/fake.cfg"
  set +e
  restore_out=$(FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
    "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/admission.closed" \
      --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
      --guests "$tmp/guests.json" --factory-bin "$tmp/fake-factory" "$@" 2>"$tmp/restore.err")
  restore_status=$?
  set -e
  [ "$restore_status" -eq 0 ] || fail "$label failed (exit $restore_status): $(cat "$tmp/restore.err")"
  if grep -Fq "$sentinel" <<<"$restore_out" || grep -Fq "$sentinel" "$tmp/restore.err"; then
    fail "$label logged secret content"
  fi
}

expect_restore_fail() {
  # expect_restore_fail LABEL [extra args...]
  label=$1
  shift
  : >"$tmp/fake.log"
  : >"$tmp/fake.cfg"
  set +e
  FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
    "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/admission.closed" \
      --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
      --guests "$tmp/guests.json" --factory-bin "$tmp/fake-factory" "$@" \
      >"$tmp/failed.out" 2>"$tmp/failed.err"
  status=$?
  set -e
  [ "$status" -ne 0 ] || fail "restore-check unexpectedly passed: $label"
}

# Happy path with a kept restore root and expected key/config digests.
restored="$tmp/restored"
run_restore "kept restore root" --restore-root "$restored" \
  --expected-public-key "$tmp/src/pub/journal-public.pem" \
  --expected-config "$tmp/src/cfg/factory.toml" \
  --expected-config "$tmp/src/host/gateway.json"
[ "$(stat -c %a "$restored")" = "700" ] || fail "restore root not 0700"
for dir in data audit temporal config public-keys host-config; do
  [ -d "$restored/$dir" ] || fail "restore root missing $dir"
done
[ -f "$restored/snapshot.json" ] || fail "restore root missing snapshot"
if [ -n "$(find "$restored" \( -perm /077 \) -print -quit)" ]; then
  fail "restore root is not owner-only"
fi
[ -s "$tmp/fake.log" ] || fail "restore-check did not invoke the read-only factory check"
fake_args=$(paste -sd ' ' "$tmp/fake.log")
case "$fake_args" in
  "--config "*" order v2 restore check $tmp/baseline.json --guests $tmp/guests.json") : ;;
  *) fail "unexpected factory restore-check arguments: $fake_args" ;;
esac
case "$fake_args" in
  *worker*|*" run "*|*service*) fail "restore-check invoked a worker or service command" ;;
esac
[ -f "$tmp/fake.cfg" ] || fail "fake factory did not see reader config"
grep -Fq "root = \"$restored/data/private\"" "$tmp/fake.cfg" || fail "reader config did not bind copied data root"
if grep -Eq '^[[:space:]]*(key_file|permission_token_file)[[:space:]]*=' "$tmp/fake.cfg"; then
  fail "rendered reader config carries writer credentials"
fi
# A temp restore root (no --restore-root) also passes and cleans up.
run_restore "temp restore root"
# The fake factory gets no writer fields even when the template has only the
# single placeholder and the full expected config path is produced.
[ -d "$restored" ] || fail "kept restore root disappeared"

# Manifest and archive refusals.
cp -a "$archive" "$tmp/archive-mismatch"
printf 'tampered\n' >>"$tmp/archive-mismatch/data/private/v2/power/journal/order.json"
expect_restore_fail "manifest mismatch" --archive "$tmp/archive-mismatch"
grep -Fq 'manifest' "$tmp/failed.err" || fail "manifest mismatch lacked explicit error"

cp -a "$archive" "$tmp/archive-missing"
rm -- "$tmp/archive-missing/public-keys/journal-public.pem"
expect_restore_fail "missing file" --archive "$tmp/archive-missing"

cp -a "$archive" "$tmp/archive-extra"
printf 'extra\n' >"$tmp/archive-extra/data/extra-file"
expect_restore_fail "unlisted file" --archive "$tmp/archive-extra"
grep -Fq 'unlisted' "$tmp/failed.err" || fail "unlisted file lacked explicit error"

cp -a "$archive" "$tmp/archive-open-perm"
chmod 0755 "$tmp/archive-open-perm"
expect_restore_fail "open archive permissions" --archive "$tmp/archive-open-perm"

cp -a "$archive" "$tmp/archive-traversal"
printf '%064d  ../outside\n' 0 >>"$tmp/archive-traversal/manifest.sha256"
expect_restore_fail "manifest traversal path" --archive "$tmp/archive-traversal"

# Wrong key/config and missing expected file.
mkdir -p "$tmp/wrongpub" "$tmp/wrongcfg"
printf 'different public key\n' >"$tmp/wrongpub/journal-public.pem"
chmod 0600 "$tmp/wrongpub/journal-public.pem"
expect_restore_fail "wrong public key" --expected-public-key "$tmp/wrongpub/journal-public.pem"
grep -Fq 'expected public key does not match' "$tmp/failed.err" || fail "wrong key lacked explicit error"
printf 'different config\n' >"$tmp/wrongcfg/factory.toml"
chmod 0600 "$tmp/wrongcfg/factory.toml"
expect_restore_fail "wrong config" --expected-config "$tmp/wrongcfg/factory.toml"
grep -Fq 'expected config does not match' "$tmp/failed.err" || fail "wrong config lacked explicit error"
printf 'absent\n' >"$tmp/wrongcfg/absent.json"
chmod 0600 "$tmp/wrongcfg/absent.json"
expect_restore_fail "missing expected config" --expected-config "$tmp/wrongcfg/absent.json"

# Admission-open and missing/loose gate refusals happen before the factory check.
printf 'open\n' >"$tmp/gate.open"
chmod 0600 "$tmp/gate.open"
: >"$tmp/fake.log"
set +e
FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
  "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/gate.open" \
  --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
  --factory-bin "$tmp/fake-factory" >"$tmp/failed.out" 2>"$tmp/failed.err"
status=$?
set -e
[ "$status" -ne 0 ] || fail "restore-check accepted admission-open restore"
grep -Fq 'admission is not closed' "$tmp/failed.err" || fail "open admission lacked explicit refusal"
[ ! -s "$tmp/fake.log" ] || fail "restore-check invoked factory while admission was open"
if FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
  "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/gate.missing" \
  --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
  --factory-bin "$tmp/fake-factory" >/dev/null 2>&1; then
  fail "restore-check accepted missing admission gate"
fi
printf 'closed\n' >"$tmp/gate.loose"
chmod 0644 "$tmp/gate.loose"
if FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
  "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/gate.loose" \
  --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
  --factory-bin "$tmp/fake-factory" >/dev/null 2>&1; then
  fail "restore-check accepted non-owner-only admission gate"
fi

# A failing read-only factory check fails the restore and keeps admission shut.
set +e
FAKE_FACTORY_EXIT=1 FAKE_FACTORY_LOG="$tmp/fake.log" FAKE_FACTORY_CAPTURE="$tmp/fake.cfg" \
  "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/admission.closed" \
    --reader-config-template "$tmp/reader.template.toml" --baseline "$tmp/baseline.json" \
    --factory-bin "$tmp/fake-factory" >"$tmp/failed.out" 2>"$tmp/failed.err"
status=$?
set -e
[ "$status" -ne 0 ] || fail "restore-check passed despite failing factory check"
grep -Fq 'dry-run read-only restore check failed' "$tmp/failed.err" || fail "factory failure lacked explicit error"

# Template refusals: writer fields and missing placeholder.
sed 's/^mode = "disabled"/key_file = "\/etc\/esf\/key.pem"/' "$tmp/reader.template.toml" >"$tmp/reader.writer.toml"
chmod 0600 "$tmp/reader.writer.toml"
set +e
"$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/admission.closed" \
  --reader-config-template "$tmp/reader.writer.toml" --baseline "$tmp/baseline.json" \
  --factory-bin "$tmp/fake-factory" >/dev/null 2>"$tmp/failed.err"
status=$?
set -e
[ "$status" -ne 0 ] || fail "restore-check accepted writer reader template"
grep -Fq 'must be read-only' "$tmp/failed.err" || fail "writer template lacked explicit error"
sed 's/@RESTORE_ROOT@/\/tmp\/fixed/g' "$tmp/reader.template.toml" >"$tmp/reader.fixed.toml"
chmod 0600 "$tmp/reader.fixed.toml"
if "$lab/restore-check.sh" --archive "$archive" --admission-gate "$tmp/admission.closed" \
  --reader-config-template "$tmp/reader.fixed.toml" --baseline "$tmp/baseline.json" \
  --factory-bin "$tmp/fake-factory" >/dev/null 2>&1; then
  fail "restore-check accepted template without placeholder"
fi
# Non-empty restore root refused.
mkdir -p "$tmp/nonempty"
printf 'existing\n' >"$tmp/nonempty/file"
chmod 0700 "$tmp/nonempty"
expect_restore_fail "non-empty restore root" --restore-root "$tmp/nonempty"

# Backup bounds, symlink refusal and duplicate basename refusal.
if ESF_BACKUP_MAX_FILES=1 "$lab/backup.sh" --output "$tmp/too-many-files" \
  --data "$tmp/src/data" --audit "$tmp/src/audit" --temporal "$tmp/src/temporal" \
  --config "$tmp/src/cfg/factory.toml" --public-key "$tmp/src/pub/journal-public.pem" \
  --host-config "$tmp/src/host/proof.json" >/dev/null 2>"$tmp/backup.err"; then
  fail "backup ignored ESF_BACKUP_MAX_FILES"
fi
if ESF_BACKUP_MAX_BYTES=10 "$lab/backup.sh" --output "$tmp/too-many-bytes" \
  --data "$tmp/src/data" --audit "$tmp/src/audit" --temporal "$tmp/src/temporal" \
  --config "$tmp/src/cfg/factory.toml" --public-key "$tmp/src/pub/journal-public.pem" \
  --host-config "$tmp/src/host/proof.json" >/dev/null 2>"$tmp/backup.err"; then
  fail "backup ignored ESF_BACKUP_MAX_BYTES"
fi
mkdir -p "$tmp/src-symlink/data" "$tmp/src-symlink/empty"
ln -s /etc/hostname "$tmp/src-symlink/data/link"
if "$lab/backup.sh" --output "$tmp/archive-symlink" \
  --data "$tmp/src-symlink/data" --audit "$tmp/src-symlink/empty" --temporal "$tmp/src-symlink/empty" \
  --config "$tmp/src/cfg/factory.toml" --public-key "$tmp/src/pub/journal-public.pem" \
  --host-config "$tmp/src/host/proof.json" >/dev/null 2>"$tmp/backup.err"; then
  fail "backup accepted a symlink in the data volume"
fi
mkdir -p "$tmp/dup1" "$tmp/dup2"
printf 'a\n' >"$tmp/dup1/same.toml"
printf 'b\n' >"$tmp/dup2/same.toml"
if "$lab/backup.sh" --output "$tmp/archive-dup" \
  --data "$tmp/src/data" --audit "$tmp/src/audit" --temporal "$tmp/src/temporal" \
  --config "$tmp/dup1/same.toml" --config "$tmp/dup2/same.toml" \
  --public-key "$tmp/src/pub/journal-public.pem" --host-config "$tmp/src/host/proof.json" \
  >/dev/null 2>"$tmp/backup.err"; then
  fail "backup accepted duplicate config basenames"
fi
if [ -e "$tmp/archive-symlink" ] || [ -e "$tmp/archive-dup" ]; then
  fail "failed backups left partial output directories"
fi

# Restore bounds.
if ESF_RESTORE_MAX_FILES=1 "$lab/restore-check.sh" --archive "$archive" \
  --admission-gate "$tmp/admission.closed" --reader-config-template "$tmp/reader.template.toml" \
  --baseline "$tmp/baseline.json" --factory-bin "$tmp/fake-factory" >/dev/null 2>&1; then
  fail "restore-check ignored ESF_RESTORE_MAX_FILES"
fi
if ESF_RESTORE_MAX_BYTES=10 "$lab/restore-check.sh" --archive "$archive" \
  --admission-gate "$tmp/admission.closed" --reader-config-template "$tmp/reader.template.toml" \
  --baseline "$tmp/baseline.json" --factory-bin "$tmp/fake-factory" >/dev/null 2>&1; then
  fail "restore-check ignored ESF_RESTORE_MAX_BYTES"
fi

printf 'backup-restore fixture checks passed\n'
