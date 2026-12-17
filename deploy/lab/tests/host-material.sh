#!/usr/bin/env bash
# Validate the deploy/lab host service unit examples, shell syntax and the
# deployment documentation claims without touching a real host or cluster.
set -Eeuo pipefail

lab=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$lab/../.." && pwd)
chart_test="$root/deploy/helm/esf/tests/order-workers.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/esf-lab-host-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

fail() {
  printf 'host-material test FAIL: %s\n' "$*" >&2
  exit 1
}

assert_has() {
  local file=$1 needle=$2 label=$3
  grep -Fq -- "$needle" "$file" || fail "$label (missing in $(basename "$file"): $needle)"
}

assert_lacks() {
  local file=$1 needle=$2 label=$3
  if grep -Fq -- "$needle" "$file"; then
    fail "$label (unexpected in $(basename "$file"): $needle)"
  fi
}

# ── Shell syntax ───────────────────────────────────────────────────────────

for script in "$lab/backup.sh" "$lab/restore-check.sh" "$lab/tests/backup-restore.sh"; do
  bash -n "$script" || fail "bash -n failed for $script"
done
sh -n "$chart_test" || fail "sh -n failed for $chart_test"

# ── Systemd unit contracts ─────────────────────────────────────────────────

units=(
  "$lab/esf-v2-console.service"
  "$lab/esf-v2-gateway.service"
  "$lab/esf-v2-proof.service"
  "$lab/esf-v2-relay.service"
)
for unit in "${units[@]}"; do
  [ -f "$unit" ] || fail "missing unit $(basename "$unit")"
  for section in '[Unit]' '[Service]' '[Install]' 'Type=simple' 'User=esf-v2' 'Group=esf-v2' \
    'NoNewPrivileges=true' 'ProtectSystem=strict' 'PrivateTmp=true' 'PrivateDevices=true' \
    'ProtectHome=true' 'UMask=0077' 'LimitCORE=0' 'CapabilityBoundingSet=' \
    'RestrictAddressFamilies=' 'ExecStart=/usr/local/bin/factory' 'WantedBy=multi-user.target'; do
    assert_has "$unit" "$section" "unit directive $section"
  done
  assert_has "$unit" 'ReadOnlyPaths=/etc/esf/v2' "unit owner-only config path"
  assert_lacks "$unit" 'User=root' "unit must not run as root"
  assert_lacks "$unit" 'NoNewPrivileges=false' "unit must keep NoNewPrivileges"
  assert_lacks "$unit" 'UMask=0000' "unit must not publish files"
  if grep -Eq '^ExecStart=.*(^|[[:space:]])--no-auth([[:space:]]|$)' "$unit"; then
    fail "$(basename "$unit") enables --no-auth"
  fi
done

console="$lab/esf-v2-console.service"
assert_has "$console" 'ExecStart=/usr/local/bin/factory --config /etc/esf/v2/console.toml console --listen 127.0.0.1:7331 --read-token-file /etc/esf/v2/console.token --tls-cert-file /etc/esf/v2/tls/console.crt --tls-key-file /etc/esf/v2/tls/console.key' "console loopback TLS command"
assert_has "$console" 'ReadOnlyPaths=/etc/esf/v2 /var/lib/esf/orders /var/lib/esf/order-audit' "console read-only roots"
assert_lacks "$console" 'ReadWritePaths=' "read-only console must not have a writable path"

gateway="$lab/esf-v2-gateway.service"
assert_has "$gateway" 'ExecStart=/usr/local/bin/factory order gateway serve /etc/esf/v2/gateway.json' "gateway command"
assert_has "$gateway" 'SupplementaryGroups=esf-operators' "gateway operator group"
assert_has "$gateway" 'ReadWritePaths=/run/esf-v2/operator' "gateway owns only operator socket dir"
assert_has "$gateway" 'ReadOnlyPaths=/etc/esf/v2 /run/esf-v2/command /run/esf-v2/trial' "gateway reads config, command and trial socket paths"
assert_has "$gateway" 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' "gateway address families"

proof="$lab/esf-v2-proof.service"
assert_has "$proof" 'ExecStart=/usr/local/bin/factory order gateway proof serve /etc/esf/v2/proof.json' "proof command"
assert_has "$proof" 'RestrictAddressFamilies=AF_UNIX' "proof Unix-only socket"
assert_has "$proof" 'ReadWritePaths=/run/esf-v2/proof' "proof socket dir only"
assert_has "$proof" 'ReadOnlyPaths=/etc/esf/v2 /var/lib/esf/orders /var/lib/esf/order-audit' "proof read-only journal"
assert_lacks "$proof" 'AF_INET' "proof must not open network listeners"

relay="$lab/esf-v2-relay.service"
assert_has "$relay" 'ExecStart=/usr/local/bin/factory order gateway trial relay /etc/esf/v2/relay.json' "trial relay command"
assert_has "$relay" 'ReadOnlyPaths=/etc/esf/v2 /run/esf-v2/trial' "trial relay control socket root"
assert_lacks "$relay" '/run/esf-v2/command' "trial relay must not mount command socket root"
assert_has "$relay" 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' "trial relay address families"
assert_lacks "$relay" 'ReadWritePaths=/run/esf-v2/operator' "trial relay must not own operator socket"

# All four units use the shared host socket root and the owner-only config dir.
for unit in "${units[@]}"; do
  assert_has "$unit" '/etc/esf/v2' "unit config root"
done
for unit in "$gateway" "$proof" "$relay"; do
  assert_has "$unit" '/run/esf-v2/' "unit shared socket root"
done

if command -v systemd-analyze >/dev/null 2>&1; then
  for unit in "${units[@]}"; do
    base=$(basename "$unit")
    # The host binary is not installed in this workspace; substitute an
    # existing executable for syntax verification so systemd still parses and
    # validates every directive, section and combined snippet.
    sed 's#ExecStart=/usr/local/bin/factory#ExecStart=/bin/true#' "$unit" >"$tmp/$base"
  done
  if ! systemd-analyze verify "$tmp"/*.service >"$tmp/verify.out" 2>"$tmp/verify.err"; then
    cat "$tmp/verify.out" "$tmp/verify.err" >&2
    fail "systemd-analyze verify rejected a unit"
  fi
  echo "host-material: systemd-analyze verify passed"
else
  # Fallback structural syntax check when systemd-analyze is unavailable.
  for unit in "${units[@]}"; do
    awk '
      /^\[[A-Za-z]+\]$/ { if (seen[$0]++) { bad=1 }; next }
      /^[A-Za-z][A-Za-z0-9]*=/ { next }
      /^#/ || /^$/ { next }
      { bad=1 }
      END { exit bad }
    ' "$unit" || fail "basic unit syntax check failed for $(basename "$unit")"
  done
  echo "host-material: systemd-analyze unavailable; basic unit syntax checked"
fi

# ── Documentation and values contract ──────────────────────────────────────

chart_readme="$root/deploy/helm/esf/README.md"
deployment_doc="$root/docs/order-deployment.md"
lab_readme="$lab/README.md"
values="$root/deploy/helm/esf/values.yaml"

for doc in "$chart_readme" "$deployment_doc" "$lab_readme"; do
  [ -f "$doc" ] || fail "missing documentation file $doc"
done

for doc in "$chart_readme" "$deployment_doc"; do
  assert_has "$doc" 'shadow' "activation documentation"
  assert_has "$doc" 'protected' "activation documentation"
  assert_has "$doc" 'drain' "activation documentation"
  assert_has "$doc" 'verification' "verification role documentation"
  assert_has "$doc" 'v2-profile.json' "profile documentation"
  assert_has "$doc" 'hostSocketRoot' "socket root documentation"
  assert_has "$doc" 'proofKeyMode' "proof key mode documentation"
  assert_has "$doc" 'dedicated' "dedicated proof mode documentation"
  assert_has "$doc" 'backup.sh' "backup documentation"
  assert_has "$doc" 'restore-check.sh' "restore-check documentation"
  assert_has "$doc" 'U11' "U11 qualification boundary"
  assert_has "$doc" 'mandatory' "mandatory gates documentation"
  assert_has "$doc" 'not passed' "lab pass rule documentation"
  assert_has "$doc" 'hostPath' "same-node hostPath documentation"
  assert_has "$doc" 'deploy/lab' "host material documentation"
done

for doc in "$chart_readme" "$deployment_doc" "$lab_readme"; do
  if grep -Eqi 'V2 is a library preview|chart refuses every V2|refuses every non-disabled orders\.v2Mode|no verification role|does not yet start V2|no chart pod yet|renders only the V1|fails closed before a poller until its credential-free' "$doc"; then
    fail "stale V2 preview/refusal/no-verification claim remains in $(basename "$doc")"
  fi
done

for needle in '10001' 'esf-operators' '2000' 'operator.sock' '0660' '0700' \
  'command.sock' 'proof.sock' 'admission.sock' 'trial_client' 'trial_browser' \
  'template' 'backup.sh' 'restore-check.sh' 'closed' 'U11' 'not passed' 'TLS' \
  'systemd-analyze verify'; do
  assert_has "$lab_readme" "$needle" "lab README coverage"
done
assert_has "$lab_readme" 'User=esf-v2' "lab README service account"
assert_has "$lab_readme" 'operator_gid' "lab README operator group"
assert_has "$deployment_doc" 'trial_client' "deployment doc trial guest pin"
assert_has "$deployment_doc" 'trial_browser' "deployment doc trial guest pin"
assert_has "$deployment_doc" 'template contract' "deployment doc guest template contract"
assert_has "$deployment_doc" 'esf/order/profile/v2' "deployment doc profile schema"
assert_has "$deployment_doc" 'esf/order/verification/config/v2' "deployment doc verification schema"
assert_has "$deployment_doc" 'v2-verification.json' "deployment doc verification role config"
assert_has "$deployment_doc" 'programs.trial_client' "deployment doc trial client pin path"
assert_has "$deployment_doc" 'programs.trial_browser' "deployment doc trial browser pin path"
assert_has "$deployment_doc" 'trial.template' "deployment doc trial template contract"
assert_has "$lab_readme" 'esf/order/verification/config/v2' "lab README verification schema"
assert_has "$lab_readme" 'esf/order/profile/v2' "lab README profile schema"
assert_has "$lab_readme" 'programs.trial_client' "lab README trial client pin path"
assert_has "$lab_readme" 'programs.trial_browser' "lab README trial browser pin path"
assert_has "$lab_readme" 'trial.template' "lab README trial template contract"
assert_has "$lab_readme" 'no shared credential defaults' "lab README credential rules"
assert_has "$chart_readme" 'programs.trial_client' "chart README trial client pin path"
assert_has "$chart_readme" 'programs.trial_browser' "chart README trial browser pin path"
assert_has "$chart_readme" 'trial.template' "chart README trial template contract"

# U7 trial runtime contract: config fields, relay schema, gateway routes/CLI.
for doc in "$lab_readme" "$deployment_doc"; do
  for needle in 'v2_trial_socket' 'v2_trial_relay' 'trial_socket' \
    'coordinator_public_key_file' 'trial_relay_ca_file' 'allowed_relays' \
    'allowed_origins' 'coordinator_trial_socket' 'check_timeout_seconds' \
    'gateway/trial/viewer' 'gateway/trial/session' 'gateway/trial/stream' \
    'gateway/trial/input' 'gateway/trial/end' 'trial begin' 'trial end' \
    'trial.allow_out' 'ProofSocket' 'coordinator-public.pem'; do
    assert_has "$doc" "$needle" "U7 trial config documentation"
  done
  assert_lacks "$doc" 'supplied by the trial runtime unit' "stale trial schema placeholder"
  assert_lacks "$doc" 'or the configured command socket path' "stale relay command socket fallback"
  assert_lacks "$doc" 'approved.example' "stale placeholder trial relay"
done
assert_has "$lab_readme" 'max_frame_bytes' "lab README relay limits schema"
assert_has "$lab_readme" 'max_export_bytes' "lab README relay limits schema"
assert_has "$lab_readme" 'max_input_bytes' "lab README relay limits schema"
assert_has "$lab_readme" 'max_frames_per_second' "lab README relay limits schema"
assert_has "$lab_readme" 'max_bytes_per_second' "lab README relay limits schema"
assert_has "$lab_readme" 'max_width' "lab README relay limits schema"
assert_has "$lab_readme" 'max_height' "lab README relay limits schema"
assert_has "$lab_readme" 'max_sessions' "lab README relay limits schema"
assert_has "$lab_readme" 'allow_out' "lab README trial profile allowlist"
assert_has "$lab_readme" 'allowed_inputs' "lab README trial allowed inputs"

# U2 guest boundary: split guest-class allowlists, trial identity, environment
# manifests, planning grant and attempt environment contracts.
for needle in 'allow_out_qualification' 'fixture_allow_out' 'trial.identity' \
  'environment.manifest' '/run/esf/planning/grant.json' \
  '/run/esf/trial/identity.json' '/run/esf/attempt/environment.json' \
  'only exception'; do
  assert_has "$deployment_doc" "$needle" "U2 deployment guest boundary documentation"
done
for needle in 'allow_out_qualification' 'fixture_allow_out' 'trial.identity' \
  'environment.manifest' '/run/esf/planning/grant.json' \
  '/run/esf/trial/identity.json' '/run/esf/attempt/environment.json' \
  'only exception'; do
  assert_has "$lab_readme" "$needle" "U2 lab guest boundary documentation"
done
for needle in 'v2_trial_socket' 'v2_trial_relay' 'trial_socket' \
  'coordinator_public_key_file' 'trial_relay_ca_file' 'allowed_relays' \
  'allowed_origins' 'coordinator_trial_socket' 'check_timeout_seconds' \
  'gateway/trial/viewer' 'gateway/trial/session' 'trial begin'; do
  assert_has "$chart_readme" "$needle" "chart README U7 trial config"
done

assert_has "$values" 'v2ProfileSecret:' "chart value profile Secret"
assert_has "$values" 'hostSocketRoot:' "chart value host socket root"
assert_has "$values" 'proofKeyMode: dedicated' "chart value proof key mode"
assert_has "$values" 'verification:' "chart value verification role"

echo "host-material checks passed"
