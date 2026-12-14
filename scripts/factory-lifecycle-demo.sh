#!/usr/bin/env bash
# Lifecycle acceptance demo for the forge-native change factory.
#
# WHAT IT PROVES
#
# The script starts one `factory worker` per generated configuration against the
# operator-managed local CubeSandbox and Temporal stack, and drives the real CLI
# (`intake`, `ci ingest`, `teams decision`, `lifecycle`, `describe`, `evidence
# verify`) through the lifecycle acceptance matrix with local fake providers:
#
#   1. low-risk docs change: policy auto-approval -> verify-gated merge ->
#      deploy -> DEPLOYED, signed bundle verifies offline;
#   2. high-risk change: refused merge before approval, then a provider-verified
#      forge review moves it to MERGED and DEPLOYED;
#   3. Teams card: bare message, unlinked user and expired card are refused; a
#      signed card approves; the same card replayed is refused;
#   4. approval expiry: an unanswered review ends NEEDS_HUMAN with a dead-man
#      audit entry, never approval;
#   5. lost deploy response: the target applies the effect and drops the answer;
#      the lifecycle reconciles by operation id, applies exactly one effect and
#      still reaches DEPLOYED;
#   6. deploy failure: the factory rolls back, stays in rework until a linked
#      revert is recorded, then completes ROLLED_BACK with a verified bundle;
#   7. rollback failure: a failed rollback is a ROLLBACK_FAILED incident with an
#      alert audit entry and no completion;
#   8. forward-only migration: a failed deploy is never auto-restored; the
#      change ends NEEDS_HUMAN with the migration outcome;
#   9. no-deploy-step target: completes MERGED_NO_DEPLOY explicitly;
#  10. lifecycle disabled: direct `run`, `apply`, review approve, review timeout
#      and legacy `DONE` are unchanged, and lifecycle commands/intake refuse;
#  11. zero leaked factory sandboxes and every terminal bundle verified offline.
#
# WHAT IT DOES NOT PROVE
#
#  * no live GitHub/Teams/deploy credential is used: the forge, deploy target
#    and Teams connector are local fakes;
#  * no model-backed agent runs: the deterministic conformance harness is used;
#  * local conformance is not production qualification and the bundles are not
#    an independent attestation.
#
# PREREQUISITES (local CubeSandbox/Temporal development stack)
#
#  * a running Cube API (default http://127.0.0.1:4000) with a READY template;
#  * Temporal on 127.0.0.1:7233 (the generated config pins this);
#  * python3, git, curl, openssl; helm and shellcheck are used when present;
#  * a repository clone URL the *sandbox* can reach. The lifecycle requires the
#    forge API host and the clone-URL host to match, so the demo serves a TLS
#    forge API and a plaintext git:// endpoint on one host:port. The sandbox
#    cannot reach the host loopback; set FACTORY_DEMO_GIT_HOST to an address
#    the sandbox can reach (default: the host's tailscale IPv4, else the first
#    non-loopback IPv4). The address must be local to this host: the fake
#    provider server binds it and the factory worker trusts a demo CA only
#    inside its own environment.
#
# ENVIRONMENT OVERRIDES
#
#  FACTORY_DEMO_STATE_DIR       parent state directory (default .factory/lifecycle-demo)
#  FACTORY_DEMO_GIT_HOST        host address used by the fake provider and the sandbox
#  FACTORY_DEMO_APPROVAL_TIMEOUT  approval timeout for approval scenarios (default 45s)
#  FACTORY_DEMO_EXPIRY_TIMEOUT  approval timeout for the expiry scenario (default 15s)
#  FACTORY_DEMO_FACTORY_BINARY  existing factory binary (skips the build)
#  FACTORY_DEMO_NO_BUILD=1      do not build; require bin/factory or the override
#
# USAGE
#
#   ./scripts/factory-lifecycle-demo.sh --help
#   ./scripts/factory-lifecycle-demo.sh --self-check
#   ./scripts/factory-lifecycle-demo.sh
#
# The state directory is kept: it contains every change record, bundle, worker
# log and provider request log. The final summary prints the exact paths.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURES="${ROOT}/scripts/fixtures"
SELF="${ROOT}/scripts/factory-lifecycle-demo.sh"

RUN_TOKEN="$(date -u +%Y%m%dT%H%M%SZ)-$$"
PARENT_STATE="${FACTORY_DEMO_STATE_DIR:-${ROOT}/.factory/lifecycle-demo}"
STATE="${PARENT_STATE}/${RUN_TOKEN}"

GIT_HOST="${FACTORY_DEMO_GIT_HOST:-}"
APPROVAL_TIMEOUT="${FACTORY_DEMO_APPROVAL_TIMEOUT:-45s}"
EXPIRY_TIMEOUT="${FACTORY_DEMO_EXPIRY_TIMEOUT:-15s}"
NO_BUILD="${FACTORY_DEMO_NO_BUILD:-0}"

CUBE_API="${FACTORY_DEMO_CUBE_API:-}"
CUBE_TEMPLATE="${FACTORY_DEMO_CUBE_TEMPLATE:-}"
CUBE_PROXY_NODE_IP="${FACTORY_DEMO_CUBE_PROXY_NODE_IP:-}"
CUBE_PROXY_PORT="${FACTORY_DEMO_CUBE_PROXY_PORT:-443}"
CUBE_PROXY_SCHEME="${FACTORY_DEMO_CUBE_PROXY_SCHEME:-https}"
CUBE_VERSION="${FACTORY_DEMO_CUBE_VERSION:-0.9.0}"

BASE_SHA=""
GIT_URL=""
WORK_REPO=""
BASE_BRANCH="main"

FORGE_PORT=""
DEPLOY_PORT=""
TEAMS_PORT=""
WEBHOOK_PORT=""
FORGE_URL=""
DEPLOY_URL=""
TEAMS_URL=""

CA_PEM=""
CA_KEY=""
TLS_CERT=""
TLS_KEY=""
PUB_KEY=""

PROVIDERS_PID=""
WORKER_PID=""
WORKER_LOG=""
LAST_CONFIG=""
FACTORY_BIN=""

SCENARIOS=()

# ────────────────────────────────────────────────────────────────────────────
# Output and failure handling
# ────────────────────────────────────────────────────────────────────────────

log() { printf '[lifecycle-demo] %s\n' "$*"; }
section() { printf '\n===== %s =====\n' "$*"; }
note() { printf '  %s\n' "$*"; }

fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '2,/^set -euo pipefail$/p' "${SELF}" | sed '$d' | sed 's/^# \{0,1\}//'
}

# ────────────────────────────────────────────────────────────────────────────
# Small helpers
# ────────────────────────────────────────────────────────────────────────────

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool not found on PATH: $1"
}

jsonq() { # jsonq <file> <dotted.path>
  python3 - "$1" "$2" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        current = json.load(handle)
except (OSError, json.JSONDecodeError):
    sys.exit(3)

for part in sys.argv[2].split("."):
    while "[" in part:
        name, rest = part.split("[", 1)
        if name:
            try:
                current = current[name]
            except (KeyError, TypeError):
                sys.exit(4)
        index, part = rest.split("]", 1)
        try:
            current = current[int(index)]
        except (IndexError, KeyError, TypeError, ValueError):
            sys.exit(4)
    if part:
        try:
            current = current[part]
        except (KeyError, TypeError):
            sys.exit(4)

if current is None:
    print("")
elif isinstance(current, (dict, list)):
    print(json.dumps(current))
else:
    print(current)
PY
}

json_file_len() { # json_file_len <file> <dotted.path>
  python3 - "$1" "$2" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        current = json.load(handle)
except (OSError, json.JSONDecodeError):
    print(0)
    sys.exit(0)
for part in sys.argv[2].split("."):
    if not part:
        continue
    try:
        current = current[part]
    except (KeyError, TypeError):
        print(0)
        sys.exit(0)
try:
    print(len(current))
except TypeError:
    print(0)
PY
}

free_port() { # free_port <host>
  python3 - "$1" <<'PY'
import socket
import sys

sock = socket.socket()
try:
    sock.bind((sys.argv[1], 0))
    print(sock.getsockname()[1])
finally:
    sock.close()
PY
}

gen_secret() { # gen_secret <path>
  openssl rand -hex 32 >"$1"
  chmod 600 "$1"
}

wait_until() { # wait_until <timeout-seconds> <description> <command...>
  local timeout="$1"
  local description="$2"
  shift 2
  local deadline=$((SECONDS + timeout))
  while true; do
    if "$@"; then
      return 0
    fi
    if ((SECONDS >= deadline)); then
      fail "timed out after ${timeout}s waiting for ${description}"
    fi
    sleep 1
  done
}

expect_failure() { # expect_failure <description> <command...>
  local description="$1"
  shift
  local output
  if output="$("$@" 2>&1)"; then
    fail "expected failure but the command succeeded: ${description}"
  fi
  note "refused as expected: ${description}"
}

# ────────────────────────────────────────────────────────────────────────────
# State preparation
# ────────────────────────────────────────────────────────────────────────────

discover_cube_config() {
  # The demo runs against the operator-managed local Cube stack. Inherit the
  # local factory.toml when present so a template id or API port change does not
  # require editing this script; environment overrides win.
  if [[ -f "${ROOT}/factory.toml" ]]; then
    local file_api file_template file_node file_port file_scheme file_version
    read -r file_api file_template file_node file_port file_scheme file_version < <(
      python3 - "${ROOT}/factory.toml" <<'PYCUBE'
import sys
import tomllib

try:
    with open(sys.argv[1], "rb") as handle:
        cube = tomllib.load(handle).get("cube", {})
except (OSError, tomllib.TOMLDecodeError):
    cube = {}
print(cube.get("api_url", ""), cube.get("template_id", ""), cube.get("proxy_node_ip", ""),
      cube.get("proxy_port_http", 443), cube.get("proxy_scheme", "https"),
      cube.get("version", "0.9.0"), sep="\t")
PYCUBE
    )
    CUBE_API="${CUBE_API:-${file_api}}"
    CUBE_TEMPLATE="${CUBE_TEMPLATE:-${file_template}}"
    CUBE_PROXY_NODE_IP="${CUBE_PROXY_NODE_IP:-${file_node}}"
    CUBE_PROXY_PORT="${FACTORY_DEMO_CUBE_PROXY_PORT:-${file_port}}"
    CUBE_PROXY_SCHEME="${FACTORY_DEMO_CUBE_PROXY_SCHEME:-${file_scheme}}"
    CUBE_VERSION="${CUBE_VERSION:-${file_version}}"
  fi
  CUBE_API="${CUBE_API:-http://127.0.0.1:4000}"
  CUBE_PROXY_PORT="${CUBE_PROXY_PORT:-443}"
  CUBE_PROXY_SCHEME="${CUBE_PROXY_SCHEME:-https}"
  CUBE_VERSION="${CUBE_VERSION:-0.9.0}"
  [[ -n "${CUBE_TEMPLATE}" ]] \
    || fail "no Cube template: set FACTORY_DEMO_CUBE_TEMPLATE or configure [cube].template_id in factory.toml"
}

prepare_state() {
  mkdir -p "${STATE}"/{keys,logs,providers,git/acme,repo}
  CA_PEM="${STATE}/keys/demo-ca.pem"
  CA_KEY="${STATE}/keys/demo-ca.key"
  TLS_CERT="${STATE}/keys/provider.pem"
  TLS_KEY="${STATE}/keys/provider.key"
  PUB_KEY="${STATE}/keys/evidence-public-keys.pem"

  gen_secret "${STATE}/keys/forge-api.token"
  gen_secret "${STATE}/keys/forge-write.token"
  gen_secret "${STATE}/keys/webhook.secret"
  gen_secret "${STATE}/keys/ci-result.key"
  gen_secret "${STATE}/keys/teams-bot.token"
  gen_secret "${STATE}/keys/teams-inbound.token"
  gen_secret "${STATE}/keys/teams-card.key"
  gen_secret "${STATE}/keys/deploy.token"
  gen_secret "${STATE}/keys/admin.token"

  openssl genpkey -algorithm ed25519 -out "${STATE}/keys/evidence-signing-key.pem" 2>/dev/null
  chmod 600 "${STATE}/keys/evidence-signing-key.pem"
  openssl pkey -in "${STATE}/keys/evidence-signing-key.pem" -pubout \
    -out "${PUB_KEY}" 2>/dev/null
  chmod 644 "${PUB_KEY}"

  cat >"${STATE}/keys/teams-links.json" <<'JSON'
{
  "version": 1,
  "links": [
    {
      "tenant_id": "11111111-1111-1111-1111-111111111111",
      "user_id": "teams-alice",
      "user_principal_name": "alice@example.test",
      "github_login": "alice"
    }
  ]
}
JSON
  chmod 600 "${STATE}/keys/teams-links.json"

  # Durable Teams nonce store: a replayed card is refused across processes.
  mkdir -p "${STATE}/teams-nonces"
  chmod 700 "${STATE}/teams-nonces"

  # The sandbox reaches the host over an interface address, not loopback. The
  # forge API host and the clone-URL host must be identical for the factory's
  # own cross-check, so both surfaces share one TLS/git port on that address.
  if [[ -z "${GIT_HOST}" ]]; then
    if command -v tailscale >/dev/null 2>&1; then
      GIT_HOST="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -z "${GIT_HOST}" ]]; then
      GIT_HOST="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | head -n 1 || true)"
    fi
  fi
  [[ -n "${GIT_HOST}" ]] || fail "could not determine a host address; set FACTORY_DEMO_GIT_HOST"
  [[ "${GIT_HOST}" != "127.0.0.1" && "${GIT_HOST}" != "localhost" ]] \
    || fail "FACTORY_DEMO_GIT_HOST must be an address the Cube sandbox can reach, not loopback"

  local san
  if [[ "${GIT_HOST}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    san="subjectAltName=IP:${GIT_HOST},IP:127.0.0.1,DNS:localhost"
  else
    san="subjectAltName=DNS:${GIT_HOST},IP:127.0.0.1,DNS:localhost"
  fi
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "${CA_KEY}" -out "${CA_PEM}" \
    -days 2 -subj "/CN=esf-lifecycle-demo-ca" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "${TLS_KEY}" \
    -out "${STATE}/keys/provider.csr" -subj "/CN=esf-lifecycle-demo-provider" 2>/dev/null
  printf '%s\n' "${san}" >"${STATE}/keys/provider-san.cnf"
  openssl x509 -req -in "${STATE}/keys/provider.csr" -CA "${CA_PEM}" -CAkey "${CA_KEY}" \
    -CAcreateserial -out "${TLS_CERT}" -days 2 -extfile "${STATE}/keys/provider-san.cnf" 2>/dev/null
  chmod 600 "${CA_KEY}" "${TLS_KEY}"

  # The fake provider serves the git protocol on the same port; generate a
  # fresh demo fixture and a bare repository at the provider path acme/app.git.
  bash "${FIXTURES}/lifecycle_fixture_repo.sh" "${STATE}/repo/work" >/dev/null
  git -C "${STATE}/repo/work" init -q -b "${BASE_BRANCH}"
  git -C "${STATE}/repo/work" config user.email "factory@localhost"
  git -C "${STATE}/repo/work" config user.name "Lifecycle Fixture"
  git -C "${STATE}/repo/work" add -A
  git -C "${STATE}/repo/work" commit -qm "lifecycle fixture baseline"
  BASE_SHA="$(git -C "${STATE}/repo/work" rev-parse HEAD)"
  WORK_REPO="${STATE}/repo/work"
  git clone -q --bare "${WORK_REPO}" "${STATE}/git/acme/app.git"

  FORGE_PORT="$(free_port "${GIT_HOST}")"
  DEPLOY_PORT="$(free_port 127.0.0.1)"
  TEAMS_PORT="$(free_port 127.0.0.1)"
  WEBHOOK_PORT="$(free_port 127.0.0.1)"

  FORGE_URL="https://${GIT_HOST}:${FORGE_PORT}"
  GIT_URL="git://${GIT_HOST}:${FORGE_PORT}/acme/app.git"
  DEPLOY_URL="http://127.0.0.1:${DEPLOY_PORT}"
  TEAMS_URL="http://127.0.0.1:${TEAMS_PORT}"

  # The lifecycle worker and the operator CLI both talk to the fake forge and
  # deploy surfaces, so they trust the demo CA through Go's system-root hook.
  export SSL_CERT_FILE="${CA_PEM}"
  export FACTORY_DEMO_BASE_SHA="${BASE_SHA}"
}

# ────────────────────────────────────────────────────────────────────────────
# Fake providers
# ────────────────────────────────────────────────────────────────────────────

start_providers() {
  python3 "${FIXTURES}/lifecycle_fake_providers.py" serve \
    --state-dir "${STATE}/providers" --ports-file "${STATE}/ports.json" \
    --git-host "${GIT_HOST}" --git-port "${FORGE_PORT}" \
    --git-base "${STATE}/git" \
    --tls-cert "${TLS_CERT}" --tls-key "${TLS_KEY}" \
    --deploy-port "${DEPLOY_PORT}" \
    --teams-port "${TEAMS_PORT}" \
    --repo acme/app --base-sha "${BASE_SHA}" --base-branch "${BASE_BRANCH}" \
    --prior-revision "${BASE_SHA}" --prior-generation 41 \
    --github-token-file "${STATE}/keys/forge-write.token" \
    --deploy-token-file "${STATE}/keys/deploy.token" \
    --teams-bot-token-file "${STATE}/keys/teams-bot.token" \
    --admin-token-file "${STATE}/keys/admin.token" \
    >"${STATE}/logs/providers.log" 2>&1 &
  PROVIDERS_PID=$!
  wait_until 30 "fake providers to become ready" provider_ready
}

admin_curl() { # admin_curl <url> [curl options...]
  local url="$1"
  shift
  curl -sS --max-time 5 --cacert "${CA_PEM}" \
    -H "Authorization: Bearer $(cat "${STATE}/keys/admin.token")" "$@" "${url}"
}

provider_ready() {
  admin_curl "${FORGE_URL}/__admin/health" >/dev/null 2>&1
}

stop_providers() {
  if [[ -n "${PROVIDERS_PID}" ]] && kill -0 "${PROVIDERS_PID}" 2>/dev/null; then
    kill "${PROVIDERS_PID}" 2>/dev/null || true
    wait "${PROVIDERS_PID}" 2>/dev/null || true
  fi
  PROVIDERS_PID=""
}

provider_reset() { # provider_reset [keep-deploy]
  local keep_deploy="${1:-false}"
  admin_curl "${FORGE_URL}/__admin/reset" -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"keep_deploy\": ${keep_deploy}}" >/dev/null
  # The fake keeps one append-only request log across scenarios; start each
  # scenario's effect count from an empty log.
  : >"${STATE}/providers/providers-requests.jsonl"
}

provider_mode() { # provider_mode <deploy-mode> <rollback-mode>
  admin_curl "${DEPLOY_URL}/__admin/mode" -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"deploy\": \"$1\", \"rollback\": \"$2\"}" >/dev/null
}

provider_state() { # provider_state <file>
  admin_curl "${FORGE_URL}/__admin/state" >"$1"
}

provider_count_requests() { # provider_count_requests <surface> <path>
  python3 - "$1" "$2" "${STATE}/providers/providers-requests.jsonl" <<'PY'
import json
import sys

surface, path, log = sys.argv[1], sys.argv[2], sys.argv[3]
count = 0
try:
    with open(log, "r", encoding="utf-8") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("surface") == surface and record.get("path") == path:
                count += 1
except OSError:
    pass
print(count)
PY
}

# ────────────────────────────────────────────────────────────────────────────
# Configuration generation
# ────────────────────────────────────────────────────────────────────────────

config_header() { # config_header <file> <scenario> [local-paths-toml]
  local file="$1"
  local scenario="$2"
  local local_paths="${3:-}"
  local factory_queue="factory-lifecycle-demo-${RUN_TOKEN}-${scenario}"
  local lifecycle_queue="${factory_queue}-lifecycle"
  mkdir -p "$(dirname "${file}")"
  cat >"${file}" <<EOF
# Demo-generated factory configuration for scenario ${scenario}.
# Every endpoint below is local to this host and every credential is a
# throwaway value generated under ${STATE}/keys.
schema_version = 1

[cube]
version         = "${CUBE_VERSION}"
api_url         = "${CUBE_API}"
template_id     = "${CUBE_TEMPLATE}"
proxy_node_ip   = "${CUBE_PROXY_NODE_IP}"
proxy_port_http = ${CUBE_PROXY_PORT}
proxy_scheme    = "${CUBE_PROXY_SCHEME}"
idle_timeout    = "60m"
request_timeout = "60s"

[temporal]
host_port  = "127.0.0.1:7233"
namespace  = "default"
task_queue = "${factory_queue}"

[storage]
data_dir = "${STATE}"

[sandbox]
base_packages     = []
runtime_allow_out = []

[limits]
command_output_bytes = 4194304
artifact_bytes       = 33554432
worker_concurrency   = 4
worker_stop_timeout  = "15s"
agent_timeout        = "5m"
verification_timeout = "5m"
total_timeout        = "20m"
sandbox_idle_timeout = "60m"

[hardening]
acknowledge_open_egress = true
egress_probe            = false
behavior_monitor        = true
require_non_root        = false
alert_on_blocked        = true

[egress.demo]
allow_internet = true
allow_out      = []

[scopes.default]
egress = "demo"

[repositories]
allowed     = ["git://${GIT_HOST}:${FORGE_PORT}/"]
local_paths = [${local_paths}]

[harnesses.conformance]
type        = "generic"
executable  = "/bin/sh"
args        = ["/workspace/repository/.factory-agent.sh"]
timeout     = "5m"
prompt_mode = "stdin_file"

[[verification.default.steps]]
id        = "build"
argv      = ["./build.sh"]
mandatory = true
timeout   = "2m"

[[verification.default.steps]]
id        = "test"
argv      = ["./test.sh"]
mandatory = true
timeout   = "2m"
EOF
  log "wrote lifecycle config ${scenario} (factory queue ${factory_queue}, lifecycle queue ${lifecycle_queue})"
}

write_lifecycle_config() { # write_lifecycle_config <file> <scenario> <target> <completion> <rollback> <approval-timeout>
  local file="$1"
  local scenario="$2"
  local target="$3"
  local completion="$4"
  local rollback="$5"
  local approval_timeout="$6"
  config_header "${file}" "${scenario}"
  local lifecycle_queue="factory-lifecycle-demo-${RUN_TOKEN}-${scenario}-lifecycle"
  cat >>"${file}" <<EOF

[lifecycle]
enabled                = true
task_queue             = "${lifecycle_queue}"
approval_timeout       = "${approval_timeout}"
ci_timeout             = "60s"
decision_poll_interval = "1s"
deploy_timeout         = "60s"
max_rework_attempts    = 2
dry_run                = false

[evidence]
enabled               = true
signing_key_file      = "${STATE}/keys/evidence-signing-key.pem"
key_ref               = "lifecycle-demo"
public_key_files      = ["${STATE}/keys/evidence-public-keys.pem"]
verification_key_file = ""
retention_days        = 30

[policies.standard]
ceiling             = "low"
approvals           = { low = 0, human-approval = 1, high = 1 }
auto_merge          = ["low"]
auto_deploy         = ["low"]
docs_allowlist      = ["docs/", "*.md", "README.md"]
test_allowlist      = ["*_test.go", "tests/", "testdata/"]
always_human_paths  = []
required_permission = "write"
approval_lifetime   = "1h"

[policies.standard.work_types.docs]
tier = "low"

[policies.standard.work_types.feature]
tier          = "human-approval"
requires_spec = true

[policies.standard.work_types.high-risk]
tier          = "high"
requires_spec = true

[policies.standard.scopes.default]
ceiling = "low"

[forge]
enabled = true

[forge.webhook]
source                          = "github"
bind                            = "127.0.0.1:${WEBHOOK_PORT}"
secret_file                     = "${STATE}/keys/webhook.secret"
tls                             = false
replay_window                   = "5m"
max_body_bytes                  = 1048576
requests_per_minute             = 60
read_only_clone_credential_file = ""

[forge.mapping]
repository           = "${GIT_URL}"
base_branch          = "${BASE_BRANCH}"
revision             = "${BASE_SHA}"
harness              = "conformance"
verification_profile = "default"
scope                = "default"
deploy_target        = "${target}"
environment          = "demo"
risk_policy          = "standard"
sponsor              = "platform-owner"

[forge.sources.github]
kind         = "github"
api_key_file = "${STATE}/keys/forge-api.token"

[forge.github]
enabled               = true
api_base_url          = "${FORGE_URL}"
token_file            = "${STATE}/keys/forge-write.token"
repository_permission = "write"
status_context        = "esf/change-lifecycle"
request_timeout       = "10s"
max_attempts          = 2
retry_base_backoff    = "200ms"
retry_max_backoff     = "2s"
max_response_bytes    = 1048576

[forge.ci]
enabled          = true
provider         = "github-actions"
check_context    = "esf/verified"
signing_key_file = "${STATE}/keys/ci-result.key"
max_clock_skew   = "5m"

[forge.outbox]
enabled        = true
max_attempts   = 5
base_backoff   = "200ms"
max_backoff    = "2s"
drain_interval = "2s"

[chat.teams]
enabled                 = true
tenant_id               = "11111111-1111-1111-1111-111111111111"
app_id                  = "22222222-2222-2222-2222-222222222222"
endpoint                = "${TEAMS_URL}"
credential_file         = "${STATE}/keys/teams-bot.token"
inbound_credential_file = "${STATE}/keys/teams-inbound.token"
signing_key_file        = "${STATE}/keys/teams-card.key"
links_file              = "${STATE}/keys/teams-links.json"
replay_window           = "5m"
card_expiry             = "1h"
nonce_store_dir         = "${STATE}/teams-nonces"
conversation_id         = "19:demo-lifecycle@thread.tacv2"
EOF
  if [[ "${completion}" == "merged-with-no-deploy-step" ]]; then
    cat >>"${file}" <<EOF

[deploy.${target}]
enabled          = true
environment      = "demo"
completion_class = "merged-with-no-deploy-step"
EOF
    return
  fi
  cat >>"${file}" <<EOF

[deploy.${target}]
enabled            = true
environment        = "demo"
completion_class   = "${completion}"
rollback_class     = "${rollback}"
prior_revision     = "${BASE_SHA}"
prior_generation   = 41
endpoint           = "${DEPLOY_URL}"
deploy_path        = "/deploy"
status_path        = "/status"
rollback_path      = "/rollback"
token_file         = "${STATE}/keys/deploy.token"
request_timeout    = "10s"
max_attempts       = 2
retry_base_backoff = "200ms"
retry_max_backoff  = "2s"
max_response_bytes = 1048576
poll_interval      = "1s"
poll_timeout       = "30s"

[deploy.${target}.capabilities]
idempotency_key          = true
operation_status         = true
post_deploy_verification = true
rollback                 = true
EOF
}

write_disabled_config() { # write_disabled_config <file> <scenario> <review-timeout>
  local file="$1"
  local scenario="$2"
  local review_timeout="$3"
  config_header "${file}" "${scenario}" "\"${WORK_REPO}\""
  cat >>"${file}" <<EOF

[lifecycle]
enabled = false

[forge]
enabled = false
EOF
  if [[ -n "${review_timeout}" ]]; then
    cat >>"${file}" <<EOF

[review]
enabled = false
timeout = "${review_timeout}"
EOF
  fi
}

# ────────────────────────────────────────────────────────────────────────────
# Worker lifecycle
# ────────────────────────────────────────────────────────────────────────────

start_worker() { # start_worker <config> <label>
  local config="$1"
  local label="$2"
  stop_worker
  LAST_CONFIG="${config}"
  WORKER_LOG="${STATE}/logs/worker-${label}.log"
  : >"${WORKER_LOG}"
  "${FACTORY_BIN}" worker --config "${config}" >>"${WORKER_LOG}" 2>&1 &
  WORKER_PID=$!
  local deadline=$((SECONDS + 45))
  while true; do
    if grep -q 'factory worker starting' "${WORKER_LOG}" 2>/dev/null; then
      note "worker ready (${label})"
      return 0
    fi
    if ! kill -0 "${WORKER_PID}" 2>/dev/null; then
      tail -n 30 "${WORKER_LOG}" >&2 || true
      fail "worker exited during startup for ${label}"
    fi
    if ((SECONDS >= deadline)); then
      tail -n 30 "${WORKER_LOG}" >&2 || true
      fail "worker did not become ready for ${label}"
    fi
    sleep 1
  done
}

stop_worker() {
  if [[ -n "${WORKER_PID}" ]] && kill -0 "${WORKER_PID}" 2>/dev/null; then
    kill -TERM "${WORKER_PID}" 2>/dev/null || true
    local deadline=$((SECONDS + 25))
    while kill -0 "${WORKER_PID}" 2>/dev/null; do
      if ((SECONDS >= deadline)); then
        kill -KILL "${WORKER_PID}" 2>/dev/null || true
        break
      fi
      sleep 1
    done
    wait "${WORKER_PID}" 2>/dev/null || true
  fi
  WORKER_PID=""
}

# ────────────────────────────────────────────────────────────────────────────
# Change driving and assertions
# ────────────────────────────────────────────────────────────────────────────

change_json() { # change_json <change-id> -> prints path
  local change="$1"
  local file="${STATE}/logs/change-${change}.json"
  "${FACTORY_BIN}" describe changes "${change}" --config "${LAST_CONFIG}" --json >"${file}"
  printf '%s\n' "${file}"
}

wait_change_state() { # wait_change_state <change-id> <state> <timeout>
  local change="$1"
  local expected="$2"
  local timeout="$3"
  local deadline=$((SECONDS + timeout))
  local last="unreadable"
  while true; do
    local file
    if file="$(change_json "${change}" 2>/dev/null)"; then
      last="$(jsonq "${file}" lifecycle.state 2>/dev/null || true)"
      if [[ "${last}" == "${expected}" ]]; then
        note "change ${change} reached ${expected}"
        return 0
      fi
    fi
    if ((SECONDS >= deadline)); then
      fail "change ${change} is ${last}, expected ${expected} within ${timeout}s"
    fi
    sleep 1
  done
}

assert_state() { # assert_state <change-id> <state>
  local file
  file="$(change_json "$1")"
  local actual
  actual="$(jsonq "${file}" lifecycle.state)"
  [[ "${actual}" == "$2" ]] || fail "change $1 is ${actual}, expected $2"
  note "state ${actual} as expected"
}

intake_change() { # intake_change <work-item> <work-type> <title> -> prints change id
  local work_item="$1"
  local work_type="$2"
  local title="$3"
  local output
  output="$("${FACTORY_BIN}" intake submit --config "${LAST_CONFIG}" \
    --work-item "${work_item}" --work-item-revision 1 \
    --title "${title}" --work-type "${work_type}" 2>&1)"
  local change
  change="$(printf '%s\n' "${output}" | sed -n 's/^Change ID: //p')"
  [[ -n "${change}" ]] || fail "intake did not report a change id: ${output}"
  note "change ${change} accepted" >&2
  printf '%s\n' "${change}"
}

wait_pr_head() { # wait_pr_head <timeout> -> prints published head sha
  local timeout="$1"
  local deadline=$((SECONDS + timeout))
  while true; do
    provider_state "${STATE}/logs/provider-state.json"
    local head
    head="$(jsonq "${STATE}/logs/provider-state.json" pulls[-1].head.sha 2>/dev/null || true)"
    if [[ -n "${head}" ]]; then
      note "published review head ${head}" >&2
      printf '%s\n' "${head}"
      return 0
    fi
    if ((SECONDS >= deadline)); then
      fail "no published review target appeared within ${timeout}s"
    fi
    sleep 1
  done
}

ingest_ci() { # ingest_ci <change-id> <head>
  local change="$1"
  local head="$2"
  local result_file="${STATE}/logs/ci-${change}.json"
  python3 "${FIXTURES}/lifecycle_sign.py" ci-sign \
    --key-file "${STATE}/keys/ci-result.key" \
    --repository acme/app --run-id "demo-ci-${change}" \
    --commit "${head}" --out "${result_file}"
  local deadline=$((SECONDS + 45))
  while true; do
    if "${FACTORY_BIN}" ci ingest --config "${LAST_CONFIG}" --change "${change}" \
      --result-file "${result_file}" >"${STATE}/logs/ci-ingest-${change}.log" 2>&1; then
      note "authenticated CI result ingested for ${head}"
      return 0
    fi
    if ((SECONDS >= deadline)); then
      cat "${STATE}/logs/ci-ingest-${change}.log" >&2 || true
      fail "CI result was not accepted for ${change}"
    fi
    sleep 1
  done
}

inject_forge_review() { # inject_forge_review <login> <state>
  admin_curl "${FORGE_URL}/__admin/review" -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"login\": \"$1\", \"state\": \"$2\"}" >/dev/null
  note "provider review recorded by $1 ($2)"
}

wait_cards() { # wait_cards <timeout>
  local timeout="$1"
  local deadline=$((SECONDS + timeout))
  while true; do
    provider_state "${STATE}/logs/provider-state.json"
    if [[ "$(json_file_len "${STATE}/logs/provider-state.json" cards)" -gt 0 ]]; then
      return 0
    fi
    if ((SECONDS >= deadline)); then
      fail "the workflow did not send a Teams approval card within ${timeout}s"
    fi
    sleep 1
  done
}

verify_bundle() { # verify_bundle <scenario> <change-id>
  local scenario="$1"
  local change="$2"
  local file
  file="$(change_json "${change}")"
  local state path
  state="$(jsonq "${file}" lifecycle.state)"
  # The durable terminal transition and the signed bundle write are separate
  # activities; wait for the recorded bundle instead of racing it.
  local deadline=$((SECONDS + 60))
  while true; do
    path="$(jsonq "${file}" lifecycle.evidence.path 2>/dev/null || true)"
    if [[ -n "${path}" && -f "${path}" ]]; then
      break
    fi
    if ((SECONDS >= deadline)); then
      fail "change ${change} records no signed evidence bundle at ${path:-<unset>}"
    fi
    sleep 1
    file="$(change_json "${change}")"
    state="$(jsonq "${file}" lifecycle.state)"
  done
  local log="${STATE}/logs/evidence-${change}.log"
  "${FACTORY_BIN}" evidence verify "${path}" --public-key "${PUB_KEY}" \
    --attachments "${STATE}" >"${log}" 2>&1 \
    || { cat "${log}" >&2; fail "offline evidence verification failed for ${change}"; }
  grep -q 'VERDICT: VERIFIED' "${log}" \
    || { cat "${log}" >&2; fail "evidence verifier did not print VERIFIED for ${change}"; }
  note "bundle verified offline: ${path}"
  printf '%s\t%s\t%s\t%s\n' "${scenario}" "${change}" "${state}" "${path}" \
    >>"${STATE}/evidence-index.tsv"
  SCENARIOS+=("${scenario}:${change}:${state}:${path}")
}

audit_contains() { # audit_contains <change> <needle>
  local file="${STATE}/changes/$1.audit.jsonl"
  [[ -f "${file}" ]] || fail "no audit trail for $1"
  grep -q -- "$2" "${file}"
}

assert_no_approvals() { # assert_no_approvals <change>
  local file
  file="$(change_json "$1")"
  local count
  count="$(json_file_len "${file}" lifecycle.approvals)"
  [[ "${count}" == "0" ]] || fail "change $1 unexpectedly records ${count} approval(s)"
  note "no approval recorded"
}

# ────────────────────────────────────────────────────────────────────────────
# Scenarios
# ────────────────────────────────────────────────────────────────────────────

scenario_low_risk() {
  section "Scenario 1: low-risk docs change -> auto-approve -> DEPLOYED"
  local cfg="${STATE}/config-low.toml"
  write_lifecycle_config "${cfg}" low staging-low deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  start_worker "${cfg}" low

  local change
  change="$(intake_change "demo-low-${RUN_TOKEN}" docs "[lifecycle-docs] Document the lifecycle acceptance path")"
  local head
  head="$(wait_pr_head 90)"
  ingest_ci "${change}" "${head}"
  wait_change_state "${change}" DEPLOYED 180

  local file
  file="$(change_json "${change}")"
  local channel revision merge_commit target
  channel="$(jsonq "${file}" lifecycle.approvals[0].channel)"
  revision="$(jsonq "${file}" lifecycle.deploy.revision)"
  merge_commit="$(jsonq "${file}" lifecycle.merge.commit)"
  target="$(jsonq "${file}" lifecycle.deploy.target)"
  [[ "${channel}" == "policy" ]] || fail "low-risk change was not auto-approved by policy (channel ${channel})"
  [[ "${revision}" == "${merge_commit}" ]] || fail "deployed revision ${revision} is not the verified merge commit ${merge_commit}"
  [[ "${target}" == "staging-low" ]] || fail "deployed target ${target} is not staging-low"
  verify_bundle "low-risk-auto" "${change}"
}

scenario_forge_approval() {
  section "Scenario 2: high-risk change blocked without approval, then forge review -> DEPLOYED"
  local cfg="${STATE}/config-forge.toml"
  write_lifecycle_config "${cfg}" forge staging-forge deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  start_worker "${cfg}" forge

  local change
  change="$(intake_change "demo-forge-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"

  assert_state "${change}" REVIEW
  expect_failure "lifecycle merge before any provider-verified approval" \
    "${FACTORY_BIN}" lifecycle merge "${change}" --confirm --config "${LAST_CONFIG}"
  expect_failure "lifecycle deploy before the merge" \
    "${FACTORY_BIN}" lifecycle deploy "${change}" --confirm --config "${LAST_CONFIG}"

  inject_forge_review alice APPROVED
  wait_change_state "${change}" DEPLOYED 180

  local file
  file="$(change_json "${change}")"
  [[ "$(jsonq "${file}" lifecycle.approvals[0].channel)" == "forge" ]] \
    || fail "the applied approval is not a forge review"
  [[ "$(jsonq "${file}" lifecycle.approvals[0].actor)" == "alice" ]] \
    || fail "the applied approval is not attributed to alice"
  verify_bundle "forge-approval" "${change}"
}

scenario_teams() {
  section "Scenario 3: Teams card matrix (bare/unlinked/expired refused, signed approved, replay refused)"
  local cfg="${STATE}/config-teams.toml"
  write_lifecycle_config "${cfg}" teams staging-teams deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  start_worker "${cfg}" teams

  local change
  change="$(intake_change "demo-teams-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  wait_cards 60

  provider_state "${STATE}/logs/provider-state.json"
  python3 - "${STATE}/logs/provider-state.json" "${STATE}/logs/teams-card.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    state = json.load(handle)
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump(state["cards"][-1], handle)
PY

  local common=(
    --card-file "${STATE}/logs/teams-card.json"
    --key-file "${STATE}/keys/teams-card.key"
    --inbound-token-file "${STATE}/keys/teams-inbound.token"
    --tenant-id 11111111-1111-1111-1111-111111111111
    --user-id teams-alice
    --conversation-id "19:demo-lifecycle@thread.tacv2"
  )

  python3 "${FIXTURES}/lifecycle_sign.py" teams-request "${common[@]}" \
    --mutation bare-message --out "${STATE}/logs/req-bare.json"
  python3 "${FIXTURES}/lifecycle_sign.py" teams-request "${common[@]}" \
    --mutation unlinked-user --out "${STATE}/logs/req-unlinked.json"
  python3 "${FIXTURES}/lifecycle_sign.py" teams-request "${common[@]}" \
    --mutation expired --out "${STATE}/logs/req-expired.json"

  expect_failure "bare chat message as an approval" \
    "${FACTORY_BIN}" teams decision --config "${LAST_CONFIG}" --change "${change}" \
    --request "${STATE}/logs/req-bare.json"
  expect_failure "Teams user without an operator-managed link" \
    "${FACTORY_BIN}" teams decision --config "${LAST_CONFIG}" --change "${change}" \
    --request "${STATE}/logs/req-unlinked.json"
  expect_failure "expired Teams card" \
    "${FACTORY_BIN}" teams decision --config "${LAST_CONFIG}" --change "${change}" \
    --request "${STATE}/logs/req-expired.json"
  assert_no_approvals "${change}"

  python3 "${FIXTURES}/lifecycle_sign.py" teams-request "${common[@]}" \
    --out "${STATE}/logs/req-approved.json"
  "${FACTORY_BIN}" teams decision --config "${LAST_CONFIG}" --change "${change}" \
    --request "${STATE}/logs/req-approved.json" >"${STATE}/logs/teams-approved.log" 2>&1 \
    || { cat "${STATE}/logs/teams-approved.log" >&2; fail "a signed Teams card was not accepted"; }
  note "signed Teams card accepted"
  expect_failure "replayed Teams card" \
    "${FACTORY_BIN}" teams decision --config "${LAST_CONFIG}" --change "${change}" \
    --request "${STATE}/logs/req-approved.json"

  wait_change_state "${change}" DEPLOYED 180
  local file
  file="$(change_json "${change}")"
  [[ "$(jsonq "${file}" lifecycle.approvals[0].channel)" == "teams" ]] \
    || fail "the applied approval is not a Teams decision"
  [[ "$(jsonq "${file}" lifecycle.approvals[0].actor)" == "alice" ]] \
    || fail "the Teams approval is not bound to the linked GitHub login"
  verify_bundle "teams-card" "${change}"
}

scenario_approval_expiry() {
  section "Scenario 4: unanswered approval -> NEEDS_HUMAN with a dead-man entry"
  local cfg="${STATE}/config-expiry.toml"
  write_lifecycle_config "${cfg}" expiry staging-expiry deployed-and-verified safe "${EXPIRY_TIMEOUT}"
  provider_reset
  start_worker "${cfg}" expiry

  local change
  change="$(intake_change "demo-expiry-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  wait_change_state "${change}" NEEDS_HUMAN 180

  assert_no_approvals "${change}"
  audit_contains "${change}" '"action":"dead-man"' \
    || fail "the expired approval wait did not record a dead-man audit entry"
  note "approval timeout recorded as NEEDS_HUMAN, never as approval"
  verify_bundle "approval-expiry" "${change}"
}

scenario_lost_response() {
  section "Scenario 5: lost deploy response reconciled by operation id -> exactly one effect -> DEPLOYED"
  local cfg="${STATE}/config-lost.toml"
  write_lifecycle_config "${cfg}" lost staging-lost deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  provider_mode lost-response success
  start_worker "${cfg}" lost

  local change
  change="$(intake_change "demo-lost-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  inject_forge_review alice APPROVED
  wait_change_state "${change}" DEPLOYED 180

  local dispatches
  dispatches="$(provider_count_requests deploy /deploy)"
  [[ "${dispatches}" == "1" ]] \
    || fail "expected exactly one deploy dispatch, saw ${dispatches}"
  provider_state "${STATE}/logs/provider-state.json"
  local op
  op="$(jsonq "$(change_json "${change}")" lifecycle.deploy.operation_id)"
  [[ -n "${op}" ]] || fail "the change records no deploy operation id"
  [[ "$(jsonq "${STATE}/logs/provider-state.json" "deploy.operations.${op}.state")" == "succeeded" ]] \
    || fail "the target does not report the reconciled operation as succeeded"
  note "one external deploy effect reconciled by operation ${op}"
  verify_bundle "lost-response" "${change}"
}

scenario_deploy_failure_rollback() {
  section "Scenario 6: failed deploy -> verified rollback -> linked revert -> ROLLED_BACK"
  local cfg="${STATE}/config-rollback.toml"
  write_lifecycle_config "${cfg}" rollback staging-rollback deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  provider_mode fail success
  start_worker "${cfg}" rollback

  local change
  change="$(intake_change "demo-rollback-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  inject_forge_review alice APPROVED
  # The deploy fails, the safe rollback is verified, and the change must stay in
  # rework until a linked revert or deploy block is recorded.
  wait_change_state "${change}" RECONCILING 180
  "${FACTORY_BIN}" lifecycle rollback "${change}" \
    --reason "demo: verified rollback awaits a linked revert" \
    --confirm --config "${LAST_CONFIG}" >"${STATE}/logs/rollback-nolink.log" 2>&1 \
    || { cat "${STATE}/logs/rollback-nolink.log" >&2; fail "rollback convergence failed"; }
  grep -q 'stays in rework until a linked revert' "${STATE}/logs/rollback-nolink.log" \
    || { cat "${STATE}/logs/rollback-nolink.log" >&2; fail "rollback completed without a linked revert"; }
  assert_state "${change}" RECONCILING
  note "a verified rollback without a linked revert stays in rework"

  "${FACTORY_BIN}" lifecycle rollback "${change}" \
    --reason "demo: record the linked revert commit" \
    --revert "${BASE_SHA}" --confirm --config "${LAST_CONFIG}" \
    >"${STATE}/logs/rollback-link.log" 2>&1 \
    || { cat "${STATE}/logs/rollback-link.log" >&2; fail "linked revert completion failed"; }
  wait_change_state "${change}" ROLLED_BACK 60
  local file
  file="$(change_json "${change}")"
  [[ "$(jsonq "${file}" lifecycle.rollback.class)" == "safe" ]] \
    || fail "the recorded rollback class is not safe"
  verify_bundle "deploy-failure-rollback" "${change}"
}

scenario_rollback_failure() {
  section "Scenario 7: failed rollback -> ROLLBACK_FAILED incident, no completion"
  local cfg="${STATE}/config-rbfail.toml"
  write_lifecycle_config "${cfg}" rbfail staging-rbfail deployed-and-verified safe "${APPROVAL_TIMEOUT}"
  provider_reset
  provider_mode fail fail
  start_worker "${cfg}" rbfail

  local change
  change="$(intake_change "demo-rbfail-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  inject_forge_review alice APPROVED
  wait_change_state "${change}" ROLLBACK_FAILED 180

  python3 - "${STATE}/changes/${change}.audit.jsonl" <<'PY'
import json
import sys

entries = []
with open(sys.argv[1], "r", encoding="utf-8") as handle:
    for line in handle:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
failed = [entry for entry in entries
          if entry.get("action") == "rollback" and entry.get("outcome") == "FAILED"]
if not failed:
    raise SystemExit("no FAILED rollback audit entry was recorded")
if not (failed[-1].get("detail") or {}).get("alert"):
    raise SystemExit("the failed rollback audit entry is not marked as an alert")
PY
  note "failed rollback recorded as a terminal incident with an alert entry"
  verify_bundle "rollback-failure" "${change}"
}

scenario_forward_only() {
  section "Scenario 8: forward-only migration deploy failure -> NEEDS_HUMAN, never auto-restored"
  local cfg="${STATE}/config-forward.toml"
  write_lifecycle_config "${cfg}" forward staging-forward deployed-and-verified forward-only "${APPROVAL_TIMEOUT}"
  provider_reset
  provider_mode fail success
  start_worker "${cfg}" forward

  local change
  change="$(intake_change "demo-forward-${RUN_TOKEN}" high-risk "[lifecycle-high] Change the deployment-relevant greeting")"
  wait_change_state "${change}" REVIEW 120
  local head
  head="$(wait_pr_head 60)"
  ingest_ci "${change}" "${head}"
  inject_forge_review alice APPROVED
  wait_change_state "${change}" NEEDS_HUMAN 180

  provider_state "${STATE}/logs/provider-state.json"
  [[ "$(json_file_len "${STATE}/logs/provider-state.json" deploy.rollbacks)" == "0" ]] \
    || fail "a forward-only migration was rolled back automatically"
  local file
  file="$(change_json "${change}")"
  python3 - "${file}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    change = json.load(handle)
history = (change.get("lifecycle") or {}).get("history") or []
reasons = " ".join(entry.get("reason", "") for entry in history[-4:]).lower()
if "migration" not in reasons and "forward-only" not in reasons and "forward-only" not in json.dumps(change).lower():
    raise SystemExit("the change history does not record the forward-only migration outcome")
PY
  note "forward-only migration refused automatic rollback and ended NEEDS_HUMAN"
  verify_bundle "forward-only-migration" "${change}"
}

scenario_no_deploy() {
  section "Scenario 9: target with no deploy step -> MERGED_NO_DEPLOY"
  local cfg="${STATE}/config-nodeploy.toml"
  write_lifecycle_config "${cfg}" nodeploy docs-preview merged-with-no-deploy-step "" "${APPROVAL_TIMEOUT}"
  provider_reset
  start_worker "${cfg}" nodeploy

  local change
  change="$(intake_change "demo-nodeploy-${RUN_TOKEN}" docs "[lifecycle-docs] Document the merged-no-deploy completion")"
  local head
  head="$(wait_pr_head 90)"
  ingest_ci "${change}" "${head}"
  wait_change_state "${change}" MERGED_NO_DEPLOY 180

  local file
  file="$(change_json "${change}")"
  [[ -z "$(jsonq "${file}" lifecycle.deploy.operation_id 2>/dev/null || true)" ]] \
    || fail "a no-deploy-step target dispatched a deploy"
  provider_state "${STATE}/logs/provider-state.json"
  [[ "$(json_file_len "${STATE}/logs/provider-state.json" deploy.operations)" == "0" ]] \
    || fail "the fake deploy target received a dispatch for a no-deploy change"
  note "completed MERGED_NO_DEPLOY with no deploy dispatch"
  verify_bundle "no-deploy-step" "${change}"
}

scenario_lifecycle_disabled() {
  section "Scenario 10: lifecycle-disabled conformance (run/apply/review/DONE unchanged)"
  local cfg="${STATE}/config-disabled.toml"
  write_disabled_config "${cfg}" disabled ""
  start_worker "${cfg}" disabled

  # A lifecycle CLI action and forge intake must refuse while the lifecycle is off.
  expect_failure "forge intake with the lifecycle disabled" \
    "${FACTORY_BIN}" intake submit --config "${cfg}" \
    --work-item "disabled-${RUN_TOKEN}" --work-item-revision 1 --title "disabled"
  expect_failure "lifecycle transition with the lifecycle disabled" \
    "${FACTORY_BIN}" lifecycle reopen "run-disabled" --reason "disabled demo" --confirm --config "${cfg}"

  # Direct run + review approval: legacy DONE still means a human approved.
  local run_out="${STATE}/logs/direct-run.out"
  "${FACTORY_BIN}" run --config "${cfg}" --local-path "${WORK_REPO}" --rev "${BASE_SHA}" \
    --task "[lifecycle-docs] Legacy review path" --agent conformance \
    --verification default --review --wait=false >"${run_out}" 2>&1
  local run_id
  run_id="$(sed -n 's/^Run ID:[[:space:]]*//p' "${run_out}")"
  [[ -n "${run_id}" ]] || { cat "${run_out}" >&2; fail "direct run did not report a run id"; }
  "${FACTORY_BIN}" review "${run_id}" --approve --note "demo acceptance" --config "${cfg}" \
    >"${STATE}/logs/direct-review.out" 2>&1
  wait_run_approved "${run_id}" 180
  local change
  change="$(change_for_run "${run_id}")"
  [[ -n "${change}" ]] || fail "direct run ${run_id} recorded no change"
  [[ "$(change_status "${change}")" == "DONE" ]] \
    || fail "approved legacy run did not leave the change DONE"
  note "legacy review approval still records DONE"
  assert_no_lifecycle_state "${change}"

  # Direct run without review keeps IN_REVIEW and never DONE.
  "${FACTORY_BIN}" run --config "${cfg}" --local-path "${WORK_REPO}" --rev "${BASE_SHA}" \
    --task "[lifecycle-docs] Legacy unreviewed run" --agent conformance \
    --verification default --wait >"${STATE}/logs/direct-unreviewed.out" 2>&1
  local unreviewed
  unreviewed="$(sed -n 's/^Run ID:[[:space:]]*//p' "${STATE}/logs/direct-unreviewed.out")"
  [[ -n "${unreviewed}" ]] || { cat "${STATE}/logs/direct-unreviewed.out" >&2; fail "unreviewed run did not report a run id"; }
  local unreviewed_change
  unreviewed_change="$(change_for_run "${unreviewed}")"
  [[ "$(change_status "${unreviewed_change}")" == "IN_REVIEW" ]] \
    || fail "an unreviewed successful run did not stay IN_REVIEW"
  note "unreviewed legacy run stays IN_REVIEW, not DONE"

  # apply -f: the reviewed-manifest entry point is unchanged.
  cat >"${STATE}/apply-spec.toml" <<EOF
run_id = "apply-${RUN_TOKEN}"
repository = "${GIT_URL}"
revision = "${BASE_SHA}"
task = "[lifecycle-docs] Applied legacy run"
agent_harness = "conformance"
verification_profile = "default"
EOF
  "${FACTORY_BIN}" apply -f "${STATE}/apply-spec.toml" --config "${cfg}" --wait \
    >"${STATE}/logs/apply.out" 2>&1 \
    || { cat "${STATE}/logs/apply.out" >&2; fail "legacy apply failed"; }
  grep -q 'FACTORY RESULT: SUCCEEDED' "${STATE}/logs/apply.out" \
    || { cat "${STATE}/logs/apply.out" >&2; fail "legacy apply did not succeed"; }
  note "legacy apply path succeeded"
  stop_worker

  # Review timeout: the gate times out and the run finishes normally, not DONE.
  local cfg_timeout="${STATE}/config-disabled-timeout.toml"
  write_disabled_config "${cfg_timeout}" disabled-timeout "3s"
  start_worker "${cfg_timeout}" disabled-timeout
  "${FACTORY_BIN}" run --config "${cfg_timeout}" --local-path "${WORK_REPO}" --rev "${BASE_SHA}" \
    --task "[lifecycle-docs] Legacy review timeout" --agent conformance \
    --verification default --review --wait >"${STATE}/logs/direct-timeout.out" 2>&1
  local timeout_run
  timeout_run="$(sed -n 's/^Run ID:[[:space:]]*//p' "${STATE}/logs/direct-timeout.out")"
  [[ -n "${timeout_run}" ]] || { cat "${STATE}/logs/direct-timeout.out" >&2; fail "timeout run did not report a run id"; }
  "${FACTORY_BIN}" status "${timeout_run}" --json --config "${cfg_timeout}" \
    >"${STATE}/logs/direct-timeout.json"
  [[ "$(jsonq "${STATE}/logs/direct-timeout.json" review_outcome)" == "timeout" ]] \
    || fail "review timeout outcome was not recorded"
  local timeout_change
  timeout_change="$(change_for_run "${timeout_run}")"
  [[ "$(change_status "${timeout_change}")" == "IN_REVIEW" ]] \
    || fail "a review timeout did not leave the legacy change IN_REVIEW"
  note "legacy review timeout recorded without DONE"
}

wait_run_approved() { # wait_run_approved <run-id> <timeout>
  local run_id="$1"
  local timeout="$2"
  local deadline=$((SECONDS + timeout))
  local file="${STATE}/logs/run-${run_id}.json"
  while true; do
    "${FACTORY_BIN}" status "${run_id}" --json --config "${LAST_CONFIG}" >"${file}" 2>/dev/null || true
    if [[ "$(jsonq "${file}" factory_result 2>/dev/null || true)" == "SUCCEEDED" ]] \
      && [[ "$(jsonq "${file}" human_result 2>/dev/null || true)" == "approved" ]]; then
      return 0
    fi
    if ((SECONDS >= deadline)); then
      fail "run ${run_id} did not finish approved within ${timeout}s"
    fi
    sleep 1
  done
}

change_for_run() { # change_for_run <run-id>
  local run_id="$1"
  local file="${STATE}/logs/changes.json"
  "${FACTORY_BIN}" get changes --json --config "${LAST_CONFIG}" >"${file}" 2>/dev/null || true
  python3 - "${file}" "${run_id}" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        changes = json.load(handle)
except (OSError, json.JSONDecodeError):
    sys.exit(0)
for change in changes:
    for activation in change.get("activations") or []:
        if activation.get("run_id") == sys.argv[2]:
            print(change.get("change_id", ""))
            sys.exit(0)
PY
}

change_status() { # change_status <change-id>
  local file
  file="$(change_json "$1")"
  jsonq "${file}" status
}

assert_no_lifecycle_state() { # assert_no_lifecycle_state <change-id>
  local file
  file="$(change_json "$1")"
  local state
  state="$(jsonq "${file}" lifecycle.state 2>/dev/null || true)"
  [[ -z "${state}" ]] || fail "a lifecycle-disabled change recorded lifecycle state ${state}"
}

# ────────────────────────────────────────────────────────────────────────────
# Leak check and summary
# ────────────────────────────────────────────────────────────────────────────

check_no_leaks() {
  section "Leak check"
  stop_worker
  if ! "${FACTORY_BIN}" sandboxes --config "${LAST_CONFIG}" >"${STATE}/sandboxes.txt" 2>&1; then
    cat "${STATE}/sandboxes.txt" >&2
    fail "factory-owned sandboxes leaked"
  fi
  if grep -q 'origin=factory' "${STATE}/sandboxes.txt"; then
    cat "${STATE}/sandboxes.txt" >&2
    fail "factory-owned sandboxes leaked"
  fi
  note "zero factory-owned sandboxes"
}

print_summary() {
  section "Acceptance summary"
  printf '  %-24s %-32s %-18s %s\n' "SCENARIO" "CHANGE" "FINAL STATE" "SIGNED BUNDLE"
  local row name change state path
  for row in "${SCENARIOS[@]}"; do
    IFS=':' read -r name change state path <<<"${row}" || true
    printf '  %-24s %-32s %-18s %s\n' "${name}" "${change}" "${state}" "${path}"
  done
  printf '\n  State directory: %s\n' "${STATE}"
  printf '  Provider log:    %s\n' "${STATE}/providers/providers-requests.jsonl"
  printf '  Evidence index:  %s\n' "${STATE}/evidence-index.tsv"
  printf '  Sandbox check:   %s\n' "${STATE}/sandboxes.txt"
  printf '\n  LIFECYCLE DEMO: PASSED\n'
}

# ────────────────────────────────────────────────────────────────────────────
# Self-check (no sandbox, no Temporal)
# ────────────────────────────────────────────────────────────────────────────

self_check() {
  section "Static self-check"
  require_tool python3
  require_tool git
  require_tool openssl
  require_tool curl

  bash -n "${SELF}" || fail "bash -n failed for ${SELF}"
  note "bash -n ${SELF}"

  local fixture_script
  for fixture_script in "${FIXTURES}"/lifecycle_*.sh; do
    bash -n "${fixture_script}" || fail "bash -n failed for ${fixture_script}"
    note "bash -n ${fixture_script}"
  done

  python3 - "${FIXTURES}/lifecycle_fake_providers.py" "${FIXTURES}/lifecycle_sign.py" <<'PY'
import sys

for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as handle:
        compile(handle.read(), path, "exec")
print("python fixtures compile")
PY
  note "python fixtures compile"

  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "${SELF}" "${FIXTURES}"/lifecycle_*.sh || fail "shellcheck failed"
    note "shellcheck clean"
  else
    note "shellcheck not installed (skipped)"
  fi

  local temp_root
  temp_root="$(mktemp -d "${TMPDIR:-/tmp}/esf-lifecycle-selfcheck.XXXXXX")"
  # shellcheck disable=SC2064 # expanded now, removed on exit and on failure
  trap "rm -rf '${temp_root}'" EXIT

  # The fixture repository: three agent variants, gates green before and after.
  bash "${FIXTURES}/lifecycle_fixture_repo.sh" "${temp_root}/repo" >/dev/null
  git -C "${temp_root}/repo" init -q -b main
  git -C "${temp_root}/repo" config user.email "factory@localhost"
  git -C "${temp_root}/repo" config user.name "Self Check"
  git -C "${temp_root}/repo" add -A
  git -C "${temp_root}/repo" commit -qm "self-check baseline"
  (cd "${temp_root}/repo" && bash build.sh >/dev/null && bash test.sh >/dev/null)
  local variant
  for variant in lifecycle-docs lifecycle-feature lifecycle-high; do
    rm -rf "${temp_root}/variant"
    cp -a "${temp_root}/repo" "${temp_root}/variant"
    (cd "${temp_root}/variant" && printf '[%s] self check\n' "${variant}" | ./.factory-agent.sh >/dev/null)
    (cd "${temp_root}/variant" && bash build.sh >/dev/null && bash test.sh >/dev/null)
    note "fixture agent variant ${variant} applies and its gates pass"
  done

  # Generated configuration: validate every lifecycle/forge/deploy/evidence field.
  local check_state="${temp_root}/state"
  mkdir -p "${check_state}/keys" "${check_state}/teams-nonces"
  chmod 700 "${check_state}/teams-nonces"
  local name
  for name in forge-api.token forge-write.token webhook.secret ci-result.key \
    teams-bot.token teams-inbound.token teams-card.key deploy.token; do
    openssl rand -hex 32 >"${check_state}/keys/${name}"
    chmod 600 "${check_state}/keys/${name}"
  done
  cat >"${check_state}/keys/teams-links.json" <<'JSON'
{
  "version": 1,
  "links": [
    {
      "tenant_id": "11111111-1111-1111-1111-111111111111",
      "user_id": "teams-alice",
      "user_principal_name": "alice@example.test",
      "github_login": "alice"
    }
  ]
}
JSON
  chmod 600 "${check_state}/keys/teams-links.json"
  openssl genpkey -algorithm ed25519 -out "${check_state}/keys/evidence-signing-key.pem" 2>/dev/null
  chmod 600 "${check_state}/keys/evidence-signing-key.pem"
  openssl pkey -in "${check_state}/keys/evidence-signing-key.pem" -pubout \
    -out "${check_state}/keys/evidence-public-keys.pem" 2>/dev/null
  chmod 644 "${check_state}/keys/evidence-public-keys.pem"

  local binary="${FACTORY_BIN}"
  if [[ -z "${binary}" ]]; then
    if [[ -x "${ROOT}/bin/factory" ]]; then
      binary="${ROOT}/bin/factory"
    else
      require_tool go
      mkdir -p "${check_state}/bin"
      (cd "${ROOT}" && go build -o "${check_state}/bin/factory" ./cmd/factory) \
        || fail "go build ./cmd/factory failed"
      binary="${check_state}/bin/factory"
    fi
  fi
  FACTORY_BIN="${binary}"
  note "factory binary: ${binary}"

  local check_config="${temp_root}/config.toml"
  local saved_state="${STATE}"
  local saved_base="${BASE_SHA}"
  STATE="${check_state}"
  CUBE_API="http://127.0.0.1:4000"
  CUBE_TEMPLATE="tpl-selfcheck"
  CUBE_PROXY_NODE_IP=""
  CUBE_PROXY_PORT=443
  CUBE_PROXY_SCHEME="https"
  CUBE_VERSION="0.9.0"
  BASE_SHA="$(git -C "${temp_root}/repo" rev-parse HEAD)"
  BASE_BRANCH="main"
  GIT_HOST="192.0.2.10"
  FORGE_PORT=19418
  DEPLOY_PORT=19419
  TEAMS_PORT=19420
  WEBHOOK_PORT=19421
  FORGE_URL="https://192.0.2.10:19418"
  GIT_URL="git://192.0.2.10:19418/acme/app.git"
  DEPLOY_URL="http://127.0.0.1:19419"
  TEAMS_URL="http://127.0.0.1:19420"
  WORK_REPO="${temp_root}/repo"
  write_lifecycle_config "${check_config}" selfcheck staging deployed-and-verified safe 30s
  "${binary}" config validate --config "${check_config}" >/dev/null \
    || fail "generated lifecycle configuration failed factory config validate"
  note "factory config validate accepted the generated lifecycle configuration"

  local disabled_config="${temp_root}/config-disabled.toml"
  write_disabled_config "${disabled_config}" disabled ""
  "${binary}" config validate --config "${disabled_config}" >/dev/null \
    || fail "generated lifecycle-disabled configuration failed factory config validate"
  note "factory config validate accepted the lifecycle-disabled configuration"

  STATE="${saved_state}"
  BASE_SHA="${saved_base}"

  # Chart rendering: default, lifecycle enabled, and the queue-separation guard.
  if command -v helm >/dev/null 2>&1; then
    local values_default="${temp_root}/values-default.yaml"
    cat >"${values_default}" <<'YAML'
factory:
  enabled: true
  configSecret: esf-config
  image:
    repository: ghcr.io/mitkox/esf-factory
    digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
YAML
    helm template esf "${ROOT}/deploy/helm/esf" -f "${values_default}" >/dev/null \
      || fail "helm template failed for the default values"
    note "helm template clean (lifecycle disabled default)"

    local values_lifecycle="${temp_root}/values-lifecycle.yaml"
    cat >"${values_lifecycle}" <<'YAML'
factory:
  enabled: true
  configSecret: esf-config
  image:
    repository: ghcr.io/mitkox/esf-factory
    digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
  taskQueue: factory
  lifecycle:
    enabled: true
    taskQueue: factory-lifecycle
    credentialSecret: esf-lifecycle-credentials
YAML
    helm template esf "${ROOT}/deploy/helm/esf" -f "${values_lifecycle}" \
      >"${temp_root}/rendered-lifecycle.yaml" \
      || fail "helm template failed for the lifecycle values"
    grep -q 'esf.io/lifecycle-task-queue: "factory-lifecycle"' "${temp_root}/rendered-lifecycle.yaml" \
      || fail "the rendered Deployment does not record the lifecycle task queue"
    grep -q 'esf-lifecycle-credentials' "${temp_root}/rendered-lifecycle.yaml" \
      || fail "the rendered Deployment does not mount the lifecycle credential Secret"
    note "helm template clean (lifecycle enabled, queue recorded, credentials mounted)"

    local values_invalid="${temp_root}/values-invalid.yaml"
    sed 's/taskQueue: factory-lifecycle/taskQueue: factory/' "${values_lifecycle}" >"${values_invalid}"
    if helm template esf "${ROOT}/deploy/helm/esf" -f "${values_invalid}" >/dev/null 2>&1; then
      fail "helm accepted a lifecycle queue equal to the factory queue"
    fi
    note "helm template refuses an equal lifecycle/factory task queue"
  else
    note "helm not installed: chart rendering skipped (static review only)"
  fi

  rm -rf "${temp_root}"
  trap - EXIT
  printf '\nSELF-CHECK PASSED: fixtures, configuration, script syntax and chart rendering validated.\n'
  printf 'Run the live lifecycle acceptance with: %s\n' "${SELF}"
}

# ────────────────────────────────────────────────────────────────────────────
# Main
# ────────────────────────────────────────────────────────────────────────────

build_factory() {
  mkdir -p "${STATE}/bin"
  if [[ -n "${FACTORY_DEMO_FACTORY_BINARY:-}" ]]; then
    FACTORY_BIN="${FACTORY_DEMO_FACTORY_BINARY}"
    [[ -x "${FACTORY_BIN}" ]] || fail "FACTORY_DEMO_FACTORY_BINARY is not executable: ${FACTORY_BIN}"
    note "using factory binary ${FACTORY_BIN}"
    return
  fi
  if [[ "${NO_BUILD}" == "1" ]]; then
    local candidate="${ROOT}/bin/factory"
    [[ -x "${candidate}" ]] || fail "--no-build requires an executable ${candidate}"
    FACTORY_BIN="${candidate}"
    note "using existing factory binary ${FACTORY_BIN}"
    return
  fi
  require_tool go
  (cd "${ROOT}" && go build -o "${STATE}/bin/factory" ./cmd/factory) \
    || fail "go build ./cmd/factory failed"
  FACTORY_BIN="${STATE}/bin/factory"
  note "built ${FACTORY_BIN}"
}

on_exit() {
  local code=$?
  stop_worker >/dev/null 2>&1 || true
  stop_providers >/dev/null 2>&1 || true
  if ((code != 0)); then
    printf '\nLifecycle demo FAILED (exit %d). State retained at %s\n' "${code}" "${STATE}" >&2
    if [[ -n "${WORKER_LOG}" && -f "${WORKER_LOG}" ]]; then
      tail -n 40 "${WORKER_LOG}" >&2 || true
    fi
    if [[ -n "${FACTORY_BIN}" && -n "${LAST_CONFIG}" && -x "${FACTORY_BIN}" ]]; then
      "${FACTORY_BIN}" sandboxes --config "${LAST_CONFIG}" >&2 2>&1 || true
    fi
  fi
  trap - EXIT
  exit "${code}"
}

main() {
  local mode="live"
  while (($# > 0)); do
    case "$1" in
      --help | -h)
        usage
        exit 0
        ;;
      --self-check)
        mode="self-check"
        ;;
      --no-build)
        NO_BUILD=1
        ;;
      --state-dir)
        [[ $# -ge 2 ]] || fail "--state-dir requires a value"
        PARENT_STATE="$2"
        STATE="${PARENT_STATE}/${RUN_TOKEN}"
        shift
        ;;
      --git-host)
        [[ $# -ge 2 ]] || fail "--git-host requires a value"
        GIT_HOST="$2"
        shift
        ;;
      *)
        fail "unknown argument: $1 (use --help)"
        ;;
    esac
    shift
  done

  if [[ "${mode}" == "self-check" ]]; then
    mkdir -p "${STATE}"
    self_check
    return
  fi

  require_tool python3
  require_tool git
  require_tool openssl
  require_tool curl

  trap on_exit EXIT

  section "Preparing isolated state"
  discover_cube_config
  prepare_state
  build_factory
  note "state:        ${STATE}"
  note "forge host:   ${GIT_HOST}:${FORGE_PORT} (TLS API + git protocol)"
  note "clone url:    ${GIT_URL}"
  note "deploy fake:  ${DEPLOY_URL}"
  note "teams fake:   ${TEAMS_URL}"
  note "base sha:     ${BASE_SHA}"

  section "Starting local fake providers"
  start_providers
  note "providers ready (pid ${PROVIDERS_PID})"

  : >"${STATE}/evidence-index.tsv"

  scenario_low_risk
  scenario_forge_approval
  scenario_teams
  scenario_approval_expiry
  scenario_lost_response
  scenario_deploy_failure_rollback
  scenario_rollback_failure
  scenario_forward_only
  scenario_no_deploy
  scenario_lifecycle_disabled

  check_no_leaks
  print_summary
}

main "$@"
