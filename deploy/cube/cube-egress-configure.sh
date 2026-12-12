#!/usr/bin/env bash
# Configure and verify the host-side CubeEgress network setup.
#
# CubeSandbox's one-click upgrade rewrites /etc/cubeegress/l7-marks.conf from
# the merged .one-click.env and replaces the install prefix, which deletes any
# operator wrapper under scripts/cube-egress/. This script installs the scoped
# wrapper at a stable path outside that prefix, persists the marks and the
# wrapper path in .one-click.env, and restarts the host units.
#
# Usage:
#   cube-egress-configure.sh --check     read-only verification (default)
#   cube-egress-configure.sh --dry-run   print the apply plan without changes
#   cube-egress-configure.sh --apply     root-only repair
#
# Options:
#   --http 0xCE000000 --https 0xCF000000 --mask 0xFF000000
#
# Test/operator overrides (all optional):
#   ESF_EGRESS_INSTALL_ROOT, ESF_EGRESS_MARKS_FILE, ESF_EGRESS_ENV_FILE,
#   ESF_EGRESS_STABLE_WRAPPER, ESF_EGRESS_WRAPPER_SOURCE,
#   ESF_EGRESS_SYSTEMCTL, ESF_EGRESS_IP, ESF_EGRESS_NO_RESTART,
#   ESF_EGRESS_ALLOW_UNPRIVILEGED
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

install_root=${ESF_EGRESS_INSTALL_ROOT:-/usr/local/services/cubetoolbox}
marks_file=${ESF_EGRESS_MARKS_FILE:-/etc/cubeegress/l7-marks.conf}
env_file=${ESF_EGRESS_ENV_FILE:-${install_root}/.one-click.env}
stable_wrapper=${ESF_EGRESS_STABLE_WRAPPER:-/usr/local/lib/esf/cube-egress-net-init.sh}
legacy_wrapper=${install_root}/scripts/cube-egress/esf-net-init.sh
wrapper_source=${ESF_EGRESS_WRAPPER_SOURCE:-${script_dir}/cube-egress-net-init-scoped.sh}
systemctl_cmd=${ESF_EGRESS_SYSTEMCTL:-systemctl}
ip_cmd=${ESF_EGRESS_IP:-ip}
unit=cube-sandbox-cube-egress-net.service
egress_unit=cube-sandbox-cube-egress.service
cubelet_unit=cube-sandbox-cubelet.service

mode=check
mode_seen=0
explicit_marks=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --check|--apply|--dry-run)
      if [[ $mode_seen -eq 1 ]]; then
        echo "only one of --check, --dry-run or --apply may be given" >&2
        exit 2
      fi
      mode=${1#--}
      mode_seen=1 ;;
    --http) http_mark=$2; explicit_marks=1; shift ;;
    --https) https_mark=$2; explicit_marks=1; shift ;;
    --mask) mask=${2}; explicit_marks=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

fail() { echo "FAIL: $*" >&2; failed=1; }
warn() { echo "WARN: $*" >&2; }
note() { echo "note: $*"; }

read_marks() {
  local key=$1 default=$2
  local value=${!key:-}
  if [[ -z $value && -r $env_file ]]; then
    value=$(sed -n "s/^${key}=//p" "$env_file" 2>/dev/null | tail -1)
  fi
  if [[ -z $value && -r $marks_file ]]; then
    value=$(sed -n "s/^${key}=//p" "$marks_file" 2>/dev/null | tail -1)
  fi
  printf '%s' "${value:-$default}"
}

load_marks_set() {
  local file=$1 http https mark
  [[ -r $file ]] || return 1
  http=$(sed -n 's/^CUBE_L7_MARK_HTTP=//p' "$file" 2>/dev/null | tail -1)
  https=$(sed -n 's/^CUBE_L7_MARK_HTTPS=//p' "$file" 2>/dev/null | tail -1)
  mark=$(sed -n 's/^CUBE_L7_MARK_MASK=//p' "$file" 2>/dev/null | tail -1)
  [[ -n $http && -n $https && -n $mark ]] || return 1
  printf '%s %s %s' "$http" "$https" "$mark"
}

# Take the three marks as a set from the first complete source. Mixing keys
# from two files can produce a mark outside its mask after an upgrade resets
# one of them.
if [[ -z ${http_mark:-} && -z ${https_mark:-} && -z ${mask:-} ]]; then
  for candidate in "$env_file" "$marks_file"; do
    if marks_values=$(load_marks_set "$candidate"); then
      read -r http_mark https_mark mask <<<"$marks_values"
      break
    fi
  done
fi

http_mark=${http_mark:-$(read_marks CUBE_L7_MARK_HTTP 0xCE010000)}
https_mark=${https_mark:-$(read_marks CUBE_L7_MARK_HTTPS 0xCE020000)}
mask=${mask:-$(read_marks CUBE_L7_MARK_MASK 0xFFFF0000)}

validate_marks() {
  local fail=0
  for pair in "http:$http_mark" "https:$https_mark" "mask:$mask"; do
    local name=${pair%%:*} value=${pair#*:}
    if ! [[ $value =~ ^0[xX][0-9a-fA-F]+$|^[0-9]+$ ]]; then
      echo "invalid --${name} mark: $value" >&2
      fail=1
    fi
  done
  [[ $fail -eq 0 ]] || exit 2
  http_dec=$((http_mark)); https_dec=$((https_mark)); mask_dec=$((mask))
  if [[ $http_dec -eq $https_dec ]]; then
    echo "http and https marks must differ" >&2
    exit 2
  fi
  if (( (http_dec & ~mask_dec) != 0 || (https_dec & ~mask_dec) != 0 )); then
    echo "mark bits must stay inside the mask" >&2
    exit 2
  fi
}
validate_marks
http_hex=$(printf '0x%x' "$http_dec")
https_hex=$(printf '0x%x' "$https_dec")
mask_hex=$(printf '0x%x' "$mask_dec")

collision_warnings() {
  collision=0
  if (( (http_dec & 0x000F0000) != 0 || (https_dec & 0x000F0000) != 0 )); then
    collision=1
    warn "L7 marks overlap Calico's 0x000F0000 cleared bits; interception can fail on this host"
  fi
  if (( (http_dec & 0x00FF0000) != 0 || (https_dec & 0x00FF0000) != 0 )); then
    collision=1
    warn "L7 marks overlap Tailscale's 0x00FF0000 bits; interception can fail on this host"
  fi
}

scoped_rules() {
  "$ip_cmd" -4 rule show 2>/dev/null | grep -c "iif cube-dev.*lookup 100" || true
}

unit_state() {
  local state
  if ! command -v "$systemctl_cmd" >/dev/null 2>&1; then
    echo "unknown"
    return
  fi
  state=$("$systemctl_cmd" is-active "$unit" 2>/dev/null || true)
  echo "${state:-unknown}"
}

check() {
  failed=0
  echo "CubeEgress configuration:"
  echo "  marks file:      $marks_file"
  echo "  stable wrapper:  $stable_wrapper"
  echo "  unit:            $unit ($(unit_state))"
  echo "  marks:           http=$http_mark https=$https_mark mask=$mask"
  collision_warnings

  if [[ ! -f $marks_file ]]; then
    fail "mark file $marks_file is missing"
  fi

  if [[ -x $stable_wrapper ]]; then
    echo "  wrapper:         ok"
  elif [[ -x $legacy_wrapper ]]; then
    warn "wrapper is still at the upgrade-deleted path $legacy_wrapper; run --apply to move it"
  else
    fail "egress wrapper is missing at $stable_wrapper and $legacy_wrapper"
  fi

  local state
  state=$(unit_state)
  case $state in
    active) echo "  egress unit:     active" ;;
    unknown) note "systemctl unavailable; unit state not verified" ;;
    *) fail "egress network unit $unit is $state" ;;
  esac

  if "$ip_cmd" link show cube-dev >/dev/null 2>&1; then
    local count rules
    count=$(scoped_rules)
    if [[ $count -lt 2 ]]; then
      fail "expected two scoped 'iif cube-dev' rules, found $count"
    elif ! rules=$("$ip_cmd" -4 rule show) ||
         ! grep -Fq "fwmark ${https_hex}/${mask_hex} iif cube-dev" <<<"$rules" ||
         ! grep -Fq "fwmark ${http_hex}/${mask_hex} iif cube-dev" <<<"$rules"; then
      fail "installed scoped rules do not match http=$http_hex https=$https_hex mask=$mask_hex"
    else
      echo "  scoped rules:    ok (http=$http_mark https=$https_mark)"
    fi
  else
    note "cube-dev is absent; scoped rules install on the first sandbox"
  fi

  if [[ $failed -ne 0 ]]; then
    echo "CubeEgress check FAILED" >&2
    return 1
  fi
  echo "CubeEgress check PASSED"
  return 0
}

apply() {
  if [[ ${EUID:-$(id -u)} -ne 0 && ${ESF_EGRESS_ALLOW_UNPRIVILEGED:-0} != 1 ]]; then
    echo "--apply requires root (or ESF_EGRESS_ALLOW_UNPRIVILEGED=1 for a test root)" >&2
    exit 1
  fi
  [[ -f $wrapper_source ]] || { echo "wrapper source not found: $wrapper_source" >&2; exit 1; }

  local stamp
  stamp=$(date +%Y%m%d-%H%M%S)
  echo "Applying CubeEgress configuration:"
  echo "  install root:    $install_root"
  echo "  stable wrapper:  $stable_wrapper"
  echo "  marks:           http=$http_mark https=$https_mark mask=$mask"
  collision_warnings
  if [[ ${collision:-0} -eq 1 && $explicit_marks -ne 1 && ! -f $env_file && ! -f $marks_file ]]; then
    echo "refusing to persist colliding vendor-default marks; pass --http/--https/--mask" >&2
    exit 2
  fi

  if [[ ${ESF_EGRESS_NO_RESTART:-0} != 1 ]]; then
    echo "  stopping egress units"
    "$systemctl_cmd" stop "$unit" "$egress_unit" >/dev/null 2>&1 || true
  fi

  if [[ -f $marks_file ]]; then
    cp -a "$marks_file" "$marks_file.pre-esf-$stamp"
  fi
  if [[ -f $env_file ]]; then
    cp -a "$env_file" "$env_file.pre-esf-$stamp"
  fi

  install -d -m 0755 "$(dirname "$stable_wrapper")"
  install -m 0755 "$wrapper_source" "$stable_wrapper"
  echo "  installed wrapper"

  install -d -m 0755 "$(dirname "$marks_file")"
  cat >"$marks_file" <<EOF
# Operator override maintained by deploy/cube/cube-egress-configure.sh.
CUBE_L7_MARK_HTTP=$http_mark
CUBE_L7_MARK_HTTPS=$https_mark
CUBE_L7_MARK_MASK=$mask
EOF
  chmod 0644 "$marks_file"
  echo "  wrote marks"

  if [[ -f $env_file ]]; then
    sed -i -e '/^CUBE_L7_MARK_/d' -e '/^CUBE_EGRESS_NET_INIT=/d' "$env_file"
    printf '%s\n' \
      "CUBE_EGRESS_NET_INIT=$stable_wrapper" \
      "CUBE_L7_MARK_HTTP=$http_mark" \
      "CUBE_L7_MARK_HTTPS=$https_mark" \
      "CUBE_L7_MARK_MASK=$mask" >>"$env_file"
    echo "  persisted .one-click.env settings"
  else
    warn "$env_file is missing; the host unit will not select the wrapper"
  fi

  if [[ ${ESF_EGRESS_NO_RESTART:-0} != 1 ]]; then
    echo "  restarting Cubelet and egress units"
    "$systemctl_cmd" restart "$cubelet_unit"
    "$systemctl_cmd" start "$unit" "$egress_unit"
    check
  else
    echo "  restart skipped (ESF_EGRESS_NO_RESTART=1)"
  fi
}

dry_run() {
  echo "CubeEgress apply plan (no changes):"
  echo "  stop $unit and $egress_unit"
  echo "  back up $marks_file and $env_file"
  echo "  install $wrapper_source -> $stable_wrapper"
  echo "  write $marks_file (http=$http_mark https=$https_mark mask=$mask)"
  echo "  persist CUBE_EGRESS_NET_INIT and CUBE_L7_MARK_* in $env_file"
  echo "  restart $cubelet_unit, start $unit and $egress_unit"
  echo "  verify with --check"
}

case $mode in
  check) check ;;
  dry-run) dry_run ;;
  apply) apply ;;
esac
