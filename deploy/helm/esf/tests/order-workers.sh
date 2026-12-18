#!/bin/sh
# Exercise the shipped chart with no cluster or real credentials.
#
# These checks render the chart with Helm and inspect the YAML only. They prove
# default/V1 behavior, the V2 activation rows (shadow, protected and drain), the
# three isolated worker roles and queues, distinct Secrets/claims, the
# V2 operator profile mount (no operator/provider/coordinator/journal or
# gateway credentials; optional bounded trial.identity test credential
# excepted), dedicated verification config/input/output
# mounts, the shared host socket root layout, proof-key-mode validation and all
# refusal cases. They do NOT prove effective permissions, storage enforcement,
# NetworkPolicy enforcement by a CNI, worker startup against real Temporal/Cube,
# or lab qualification. U11 records the real lab evidence.
set -eu
chart=$(dirname "$0")/..
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if ! command -v helm >/dev/null 2>&1; then
  echo "helm is not installed; chart render checks are unavailable" >&2
  exit 2
fi

cat >"$tmp/default.yaml" <<'YAML'
factory:
  configSecret: direct-config
  image:
    digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
YAML

# V1 order workers with V2 inactive. This is the upgrade shape for an existing
# protected installation: no V2 profile, socket, input/output or verification
# volumes are required or emitted.
cat >"$tmp/v1.yaml" <<'YAML'
factory:
  credentialSecret: direct-credentials
  lifecycle:
    enabled: true
    credentialSecret: shipping
networkPolicy:
  egress:
    - {cidr: 192.0.2.1/32, ports: [443]}
orders:
  enabled: true
  project: power
  taskQueue: protected
  nodeHostname: node-a
  dataClaim: private-data
  auditClaim: independent-audit
  coordinator:
    configSecret: coord-config
    credentialSecret: coord-credentials
    egress:
      - {cidr: 192.0.2.2/32, ports: [7233]}
  execution:
    configSecret: exec-config
    credentialSecret: exec-credentials
    observerClaim: exec-observer
    egress:
      - {cidr: 192.0.2.6/32, ports: [443]}
      - {cidr: 192.0.2.7/32, ports: [443]}
YAML

# Complete V2 activation fixture. The Secrets are synthetic names; Helm cannot
# read their contents. The lab operator supplies the V2 operator profile
# key `v2-profile.json` (no operator/provider/coordinator/journal or gateway
# credentials; optional bounded trial.identity test credential excepted),
# the minimal verification factory.toml and its dedicated
# v2-verification.json role config plus Cube credentials as documented.
cat >"$tmp/v2.yaml" <<'YAML'
factory:
  credentialSecret: direct-credentials
  lifecycle:
    enabled: true
    credentialSecret: shipping
networkPolicy:
  egress:
    - {cidr: 192.0.2.1/32, ports: [443]}
orders:
  enabled: true
  v2Mode: protected
  proofKeyMode: dedicated
  project: power
  taskQueue: protected
  v2Queue: protected-v2
  v2ExecutionQueue: protected-v2-execution
  v2VerificationQueue: protected-v2-verification
  v2ProfileSecret: power-v2-profile
  hostSocketRoot: /run/esf-v2
  nodeHostname: node-a
  dataClaim: private-data
  auditClaim: independent-audit
  coordinator:
    configSecret: coord-config
    credentialSecret: coord-credentials
    observerClaim: coord-observer
    sourceClaim: approved-sources
    egress:
      - {cidr: 192.0.2.2/32, ports: [7233]}
      - {cidr: 192.0.2.8/32, ports: [443]}
    relayEgress:
      - {cidr: 192.0.2.3/32, ports: [443]}
      - {cidr: 192.0.2.4/32, ports: [9443]}
  execution:
    configSecret: exec-config
    egress:
      - {cidr: 192.0.2.9/32, ports: [7233]}
  verification:
    configSecret: verify-config
    credentialSecret: verify-credentials
    inputClaim: verify-input
    outputClaim: verify-output
    observerClaim: verify-observer
    egress:
      - {cidr: 192.0.2.5/32, ports: [7233]}
YAML

# Same V2 activation without explicit V2 queue names: the chart derives the
# same defaults as Config.V2Queues.
sed '/^  v2Queue:/d; /^  v2ExecutionQueue:/d; /^  v2VerificationQueue:/d' "$tmp/v2.yaml" >"$tmp/v2-derived.yaml"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

assert_has() {
  # assert_has FILE FIXED_STRING LABEL
  if ! grep -Fq -- "$2" "$1"; then
    fail "$3 (missing: $2)"
  fi
}

assert_lacks() {
  # assert_lacks FILE FIXED_STRING LABEL
  if grep -Fq -- "$2" "$1"; then
    fail "$3 (unexpected: $2)"
  fi
}

assert_lacks_re() {
  # assert_lacks_re FILE ERE LABEL
  if grep -Eq -- "$2" "$1"; then
    fail "$3 (unexpected pattern: $2)"
  fi
}

expect_render_fail() {
  # expect_render_fail LABEL FILE... or --set...
  label=$1
  shift
  if helm template esf "$chart" -f "$tmp/default.yaml" "$@" >"$tmp/failed.out" 2>"$tmp/failed.err"; then
    fail "unexpectedly rendered: $label"
  fi
  if grep -q '^kind:' "$tmp/failed.out"; then
    fail "failed render still emitted resources: $label"
  fi
}

expect_render_fail_msg() {
  # expect_render_fail_msg LABEL MESSAGE FILE... or --set...
  label=$1
  message=$2
  shift 2
  if helm template esf "$chart" -f "$tmp/default.yaml" "$@" >"$tmp/failed.out" 2>"$tmp/failed.err"; then
    fail "unexpectedly rendered: $label"
  fi
  if grep -q '^kind:' "$tmp/failed.out"; then
    fail "failed render still emitted resources: $label"
  fi
  if ! grep -Fq -- "$message" "$tmp/failed.err"; then
    echo "--- stderr for $label ---" >&2
    cat "$tmp/failed.err" >&2
    fail "$label failed without expected message: $message"
  fi
}

role_doc() {
  # role_doc FILE ROLE
  awk -v role="$2" 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-" role "\n") {print}' "$1"
}

policy_doc() {
  # policy_doc FILE ROLE
  awk -v role="$2" 'BEGIN {RS="---"} /kind: NetworkPolicy/ && index($0, "app.kubernetes.io/component: " role) {print}' "$1"
}

render_v2() {
  helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v2.yaml" "$@"
}

# ── Default values and V1 disabled behavior ────────────────────────────────

helm lint "$chart" -f "$tmp/default.yaml" >/dev/null
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >/dev/null
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v2.yaml" >/dev/null
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v2-derived.yaml" >/dev/null

helm template esf "$chart" -f "$tmp/default.yaml" >"$tmp/default"
test "$(grep -c '^kind: Deployment' "$tmp/default")" = 1
if grep -q 'order-' "$tmp/default"; then fail "default render emitted order resources"; fi
if grep -Eq 'esf.io/order-v2|ESF_EXPECT_V2|v2-profile|hostPath:' "$tmp/default"; then
  fail "default render emitted V2 surfaces"
fi

helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >"$tmp/v1"
test "$(grep -c '^kind: Deployment' "$tmp/v1")" = 3
assert_has "$tmp/v1" 'esf.io/order-v2-mode: "disabled"' "V1 activation annotation"
assert_has "$tmp/v1" 'esf.io/order-v2-accepts-new-orders: "false"' "V1 accepts annotation"
assert_has "$tmp/v1" 'esf.io/order-v2-protected-dispatch: "false"' "V1 dispatch annotation"
assert_has "$tmp/v1" 'esf.io/order-v2-serves-decisions: "false"' "V1 decisions annotation"
if grep -Eq 'esf-command|esf-proof|esf-permission|esf/projections|v2-profile|profile-source|profile-staged|private-profile|hostPath:|host-command|host-proof|host-admission|host-trial|verification-input|verification-output|ESF_EXPECT_V2|esf.io/order-v2-role|esf.io/order-v2-coordinator-queue|order-v2-journal-signing|order v2' "$tmp/v1"; then
  fail "V2-only surfaces rendered while V2 is inactive"
fi

role_doc "$tmp/v1" coordinator >"$tmp/v1-coordinator"
role_doc "$tmp/v1" execution >"$tmp/v1-execution"
test -s "$tmp/v1-coordinator" || fail "missing V1 coordinator Deployment"
test -s "$tmp/v1-execution" || fail "missing V1 execution Deployment"
assert_has "$tmp/v1-coordinator" '"order", "worker", "coordinator"' "V1 coordinator command"
assert_has "$tmp/v1-execution" '"order", "worker", "execution"' "V1 execution command"
assert_has "$tmp/v1-coordinator" 'ESF_EXPECT_ORDER_QUEUE, value: "protected"' "V1 coordinator queue env"
assert_has "$tmp/v1-execution" 'ESF_EXPECT_ORDER_QUEUE, value: "protected"' "V1 execution queue env"
assert_has "$tmp/v1-coordinator" 'ESF_EXPECT_ORDER_PROJECT, value: "power"' "V1 coordinator project env"
assert_has "$tmp/v1-execution" 'ESF_EXPECT_ORDER_PROJECT, value: "power"' "V1 execution project env"
assert_has "$tmp/v1-coordinator" 'esf.io/order-task-queue: "protected"' "V1 coordinator queue annotation"
assert_has "$tmp/v1-execution" 'esf.io/order-task-queue: "protected-execution"' "V1 execution queue annotation"
assert_has "$tmp/v1-coordinator" 'serviceAccountName: esf-esf-order-coordinator' "V1 coordinator SA"
assert_has "$tmp/v1-execution" 'serviceAccountName: esf-esf-order-execution' "V1 execution SA"
assert_has "$tmp/v1-coordinator" 'automountServiceAccountToken: false' "V1 coordinator no token mount"
assert_has "$tmp/v1-execution" 'automountServiceAccountToken: false' "V1 execution no token mount"

# V1 execution keeps its observer claim read-only; the V1 coordinator does not.
assert_has "$tmp/v1-execution" '{name: observer, mountPath: /run/esf-observer, readOnly: true}' "V1 execution observer mount"
assert_has "$tmp/v1-execution" 'persistentVolumeClaim: {claimName: "exec-observer", readOnly: true}' "V1 execution observer claim"
assert_lacks "$tmp/v1-coordinator" 'esf-observer' "V1 coordinator inherited observer"
for dir in blobs claims isolation; do
  assert_has "$tmp/v1-execution" "subPath: private/power/$dir" "V1 execution writable subpath $dir"
  assert_has "$tmp/v1-execution" "mountPath: /var/lib/esf/orders/private/power/$dir, subPath: private/power/$dir" "V1 execution mount $dir"
done
assert_has "$tmp/v1-execution" '{name: data, mountPath: /var/lib/esf/orders, readOnly: true}' "V1 execution data RO mount"
assert_has "$tmp/v1-execution" '{name: audit, mountPath: /var/lib/esf/order-audit, readOnly: true}' "V1 execution audit RO mount"
assert_has "$tmp/v1-coordinator" '{name: data, mountPath: /var/lib/esf/orders, readOnly: false}' "V1 coordinator data RW mount"
assert_has "$tmp/v1-coordinator" '{name: audit, mountPath: /var/lib/esf/order-audit, readOnly: false}' "V1 coordinator audit RW mount"

policy_doc "$tmp/v1" coordinator >"$tmp/v1-policy-coordinator"
policy_doc "$tmp/v1" execution >"$tmp/v1-policy-execution"
assert_has "$tmp/v1-policy-execution" 'ingress: []' "V1 execution ingress denied"
assert_has "$tmp/v1-policy-execution" '192.0.2.6/32' "V1 execution egress"
assert_has "$tmp/v1-policy-execution" '192.0.2.7/32' "V1 execution egress second"
assert_lacks_re "$tmp/v1-policy-execution" '192\.0\.2\.3/32|192\.0\.2\.4/32' "V1 execution inherited relay egress"
assert_has "$tmp/v1-policy-coordinator" '192.0.2.2/32' "V1 coordinator egress"

# V1 validation remains: observer claim required and distinct, queue/Secret/claim
# collisions and invalid identifiers refused, V2-only values refused.
expect_render_fail "missing V1 execution observer claim" -f "$tmp/v1.yaml" --set orders.execution.observerClaim=
expect_render_fail "shared V1 execution observer claim" -f "$tmp/v1.yaml" --set orders.execution.observerClaim=independent-audit
for invalid in \
  orders.taskQueue=factory \
  orders.taskQueue=factory-lifecycle \
  orders.taskQueue= \
  orders.project=../unsafe \
  orders.dataClaim=independent-audit \
  orders.auditClaim=private-data \
  orders.execution.configSecret=coord-config \
  orders.verification.configSecret=exec-config \
  orders.coordinator.credentialSecret=shipping \
  orders.v2Mode=enabled \
  orders.v2Mode=staging \
  orders.proofKeyMode=legacy-read \
  orders.proofKeyMode=read \
  orders.v2Queue=protected-v2 \
  orders.v2ExecutionQueue=protected-v2-execution \
  orders.v2VerificationQueue=protected-v2-verification \
  orders.v2ProfileSecret=power-v2-profile \
  orders.hostSocketRoot=/run/esf-v2 \
  orders.coordinator.observerClaim=coord-observer \
  orders.coordinator.sourceClaim=approved-sources \
  orders.verification.inputClaim=verify-input \
  orders.verification.outputClaim=verify-output \
  orders.verification.observerClaim=verify-observer; do
  expect_render_fail "V1 refused $invalid" -f "$tmp/v1.yaml" --set "$invalid"
done
expect_render_fail "V1 refused relayEgress" -f "$tmp/v1.yaml" \
  --set orders.coordinator.relayEgress[0].cidr=192.0.2.3/32 --set orders.coordinator.relayEgress[0].ports[0]=443
expect_render_fail "V1 refused verification egress" -f "$tmp/v1.yaml" \
  --set orders.verification.egress[0].cidr=192.0.2.5/32 --set orders.verification.egress[0].ports[0]=7233
# orders.enabled=false stays the direct worker and rejects any V2 activation or
# unrelated V2 value rather than silently ignoring it.
helm template esf "$chart" -f "$tmp/default.yaml" --set orders.enabled=false >"$tmp/direct"
test "$(grep -c '^kind: Deployment' "$tmp/direct")" = 1
expect_render_fail_msg "orders disabled with V2 mode" 'orders.v2Mode requires orders.enabled=true' --set orders.enabled=false --set orders.v2Mode=protected
expect_render_fail_msg "orders disabled with V2 profile" 'require a non-disabled orders.v2Mode' --set orders.enabled=false --set orders.v2ProfileSecret=power-v2-profile
expect_render_fail_msg "default V2 mode invalid" 'orders.v2Mode must be' --set orders.v2Mode=enabled
expect_render_fail_msg "default proof mode legacy-read" 'orders.proofKeyMode must be dedicated' --set orders.proofKeyMode=legacy-read
expect_render_fail_msg "default proof mode empty" 'orders.proofKeyMode must be dedicated' --set orders.proofKeyMode=

# ── V2 protected activation: three roles and no shared authority ───────────

render_v2 >"$tmp/v2-all"
test "$(grep -c '^kind: Deployment' "$tmp/v2-all")" = 4
test "$(grep -c '^kind: ServiceAccount' "$tmp/v2-all")" = 4
test "$(grep -c '^kind: NetworkPolicy' "$tmp/v2-all")" = 4
if grep -Eq '^kind: (Service|Ingress|StatefulSet|DaemonSet)$' "$tmp/v2-all"; then
  fail "V2 render emitted Service, Ingress or extra workload"
fi
render_v2 --show-only templates/orders.yaml >"$tmp/v2-orders"
test "$(grep -c '^kind: Deployment' "$tmp/v2-orders")" = 3
test "$(grep -c '^kind: ServiceAccount' "$tmp/v2-orders")" = 3
test "$(grep -c '^kind: NetworkPolicy' "$tmp/v2-orders")" = 3

render_v2 --set factory.enabled=false --show-only templates/orders.yaml >"$tmp/v2-isolated"
if grep -Eq 'direct-config|direct-credentials|shipping|192\.0\.2\.1/32' "$tmp/v2-isolated"; then
  fail "order deployment inherited a factory or delivery setting"
fi

role_doc "$tmp/v2-orders" coordinator >"$tmp/v2-coordinator"
role_doc "$tmp/v2-orders" execution >"$tmp/v2-execution"
role_doc "$tmp/v2-orders" verification >"$tmp/v2-verification"
test -s "$tmp/v2-coordinator" || fail "missing V2 coordinator Deployment"
test -s "$tmp/v2-execution" || fail "missing V2 execution Deployment"
test -s "$tmp/v2-verification" || fail "missing V2 verification Deployment"

# Common role identity and activation matrix.
for role in coordinator execution verification; do
  doc="$tmp/v2-$role"
  assert_has "$doc" 'replicas: 1' "V2 $role replicas"
  assert_has "$doc" 'strategy: {type: Recreate}' "V2 $role strategy"
  assert_has "$doc" 'kubernetes.io/hostname: "node-a"' "V2 $role node pin"
  assert_has "$doc" "serviceAccountName: esf-esf-order-$role" "V2 $role service account"
  assert_has "$doc" 'automountServiceAccountToken: false' "V2 $role no token mount"
  assert_has "$doc" '--config", "/etc/esf/factory.toml", "order", "v2", "worker", "'"$role"'"' "V2 $role command"
  assert_has "$doc" 'esf.io/order-v2-mode: "protected"' "V2 $role mode annotation"
  assert_has "$doc" 'esf.io/order-v2-accepts-new-orders: "true"' "V2 $role accepts annotation"
  assert_has "$doc" 'esf.io/order-v2-protected-dispatch: "true"' "V2 $role dispatch annotation"
  assert_has "$doc" 'esf.io/order-v2-serves-decisions: "true"' "V2 $role decisions annotation"
  assert_has "$doc" "esf.io/order-v2-role: \"$role\"" "V2 $role role annotation"
  assert_has "$doc" 'esf.io/order-v2-coordinator-queue: "protected-v2"' "V2 $role coordinator queue annotation"
  assert_has "$doc" 'esf.io/order-v2-execution-queue: "protected-v2-execution"' "V2 $role execution queue annotation"
  assert_has "$doc" 'esf.io/order-v2-verification-queue: "protected-v2-verification"' "V2 $role verification queue annotation"
  assert_has "$doc" 'ESF_EXPECT_ORDER_PROJECT, value: "power"' "V2 $role project env"
  assert_has "$doc" 'ESF_EXPECT_V2_MODE, value: "protected"' "V2 $role mode env"
  assert_has "$doc" 'ESF_EXPECT_V2_QUEUE, value: "protected-v2"' "V2 $role coordinator queue env"
  assert_has "$doc" 'ESF_EXPECT_V2_EXECUTION_QUEUE, value: "protected-v2-execution"' "V2 $role execution queue env"
  assert_has "$doc" 'ESF_EXPECT_V2_VERIFICATION_QUEUE, value: "protected-v2-verification"' "V2 $role verification queue env"
  assert_lacks "$doc" 'ESF_EXPECT_ORDER_QUEUE' "V2 $role inherited V1 queue env"
  policy_doc "$tmp/v2-orders" "$role" >"$tmp/v2-policy-$role"
  test "$(grep -c '^kind: NetworkPolicy' "$tmp/v2-policy-$role")" = 1
  assert_has "$tmp/v2-policy-$role" 'policyTypes: [Ingress, Egress]' "V2 $role policy types"
  assert_has "$tmp/v2-policy-$role" 'ingress: []' "V2 $role ingress denied"
  assert_has "$tmp/v2-policy-$role" 'k8s-app: kube-dns' "V2 $role DNS egress"
  assert_has "$tmp/v2-policy-$role" 'protocol: UDP, port: 53' "V2 $role DNS UDP"
done

# Coordinator: journal writer and protected attempt host with its own secrets,
# claims, profile and host socket subdirectories.
assert_has "$tmp/v2-coordinator" 'esf.io/order-task-queue: "protected"' "coordinator queue annotation"
assert_has "$tmp/v2-coordinator" 'esf.io/order-v2-journal-signing: "true"' "coordinator journal signing"
assert_has "$tmp/v2-coordinator" 'esf.io/order-v2-verifier: "false"' "coordinator not verifier"
assert_has "$tmp/v2-coordinator" 'secret: {secretName: "coord-config", defaultMode: 0440}' "coordinator config Secret"
assert_has "$tmp/v2-coordinator" 'secret: {secretName: "coord-credentials", defaultMode: 0440}' "coordinator credential Secret"
assert_has "$tmp/v2-coordinator" 'secretName: "power-v2-profile"' "coordinator profile Secret volume"
assert_has "$tmp/v2-coordinator" '{key: v2-profile.json, path: v2-profile.json}' "coordinator profile key"
assert_has "$tmp/v2-coordinator" '- name: private-profile' "coordinator profile staging init container"
assert_has "$tmp/v2-coordinator" 'cp /profile-source/v2-profile.json /profile-stage/private/v2-profile.json' "coordinator profile staging copy"
assert_has "$tmp/v2-coordinator" '{name: profile-source, mountPath: /profile-source, readOnly: true}' "coordinator profile source read-only"
assert_has "$tmp/v2-coordinator" '{name: profile-staged, mountPath: /etc/esf/v2-profile.json, subPath: private/v2-profile.json, readOnly: true}' "coordinator profile staged read-only mount"
assert_has "$tmp/v2-coordinator" 'emptyDir: {medium: Memory, sizeLimit: 2Mi}' "coordinator staged profile bounded memory volume"
assert_has "$tmp/v2-coordinator" '{name: data, mountPath: /var/lib/esf/orders, readOnly: false}' "coordinator data RW mount"
assert_has "$tmp/v2-coordinator" '{name: audit, mountPath: /var/lib/esf/order-audit, readOnly: false}' "coordinator audit RW mount"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "private-data", readOnly: false}' "coordinator data claim RW"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "independent-audit", readOnly: false}' "coordinator audit claim RW"
assert_has "$tmp/v2-coordinator" '{name: observer, mountPath: /run/esf-observer, readOnly: true}' "coordinator observer mount"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "coord-observer", readOnly: true}' "coordinator observer claim"
assert_has "$tmp/v2-coordinator" '{name: source, mountPath: /var/lib/esf/sources, readOnly: true}' "coordinator source mount"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "approved-sources", readOnly: true}' "coordinator source claim"
assert_has "$tmp/v2-coordinator" '{name: verification-input, mountPath: /var/lib/esf/verification/input, readOnly: false}' "coordinator input RW mount"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "verify-input", readOnly: false}' "coordinator input claim RW"
assert_has "$tmp/v2-coordinator" '{name: verification-output, mountPath: /var/lib/esf/verification/output, readOnly: true}' "coordinator output RO mount"
assert_has "$tmp/v2-coordinator" 'persistentVolumeClaim: {claimName: "verify-output", readOnly: true}' "coordinator output claim RO"
assert_has "$tmp/v2-coordinator" '{name: host-command, mountPath: "/run/esf-v2/command", readOnly: false}' "coordinator command socket mount"
assert_has "$tmp/v2-coordinator" '{name: host-proof, mountPath: "/run/esf-v2/proof", readOnly: true}' "coordinator proof socket mount"
assert_has "$tmp/v2-coordinator" '{name: host-admission, mountPath: "/run/esf-v2/admission", readOnly: false}' "coordinator admission socket mount"
assert_has "$tmp/v2-coordinator" '{name: host-trial, mountPath: "/run/esf-v2/trial", readOnly: false}' "coordinator trial socket mount"
for sub in command proof admission trial; do
  assert_has "$tmp/v2-coordinator" "hostPath: {path: \"/run/esf-v2/$sub\", type: Directory}" "coordinator hostPath $sub"
done
test "$(grep -c 'hostPath:' "$tmp/v2-coordinator")" = 4
assert_lacks "$tmp/v2-coordinator" 'verify-config' "coordinator inherited verification config Secret"
assert_lacks "$tmp/v2-coordinator" 'verify-credentials' "coordinator inherited verification credential Secret"
assert_lacks "$tmp/v2-coordinator" 'verify-observer' "coordinator inherited verification observer claim"
assert_lacks "$tmp/v2-coordinator" 'exec-config' "coordinator inherited execution config Secret"
assert_lacks "$tmp/v2-coordinator" 'exec-credentials' "coordinator inherited execution credential Secret"

# Execution: journal-free role with only its own config Secret (Temporal and
# [orders] v2 mode/queues); no credentials, policy, data/audit, observer,
# profile, input/output, socket or Cube/observer mounts.
assert_has "$tmp/v2-execution" 'esf.io/order-task-queue: "protected-v2-execution"' "execution queue annotation"
assert_has "$tmp/v2-execution" 'esf.io/order-v2-journal-signing: "false"' "execution not journal signer"
assert_has "$tmp/v2-execution" 'esf.io/order-v2-verifier: "false"' "execution not verifier"
assert_has "$tmp/v2-execution" 'secret: {secretName: "exec-config", defaultMode: 0440}' "execution config Secret"
if grep -Eq 'private-credentials|credentials-source|credential-stage|exec-credentials|private-profile|profile-source|profile-staged|v2-profile|/var/lib/esf/orders|/var/lib/esf/order-audit|/var/lib/esf/sources|name: data|name: audit|name: source|name: observer|verification-input|verification-output|hostPath:|host-command|host-proof|host-admission|host-trial|coord-config|coord-credentials|verify-config|verify-credentials|power-v2-profile|coord-observer|verify-observer|verify-input|verify-output|approved-sources|subPath: private/power' "$tmp/v2-execution"; then
  fail "V2 execution inherited a coordinator, verification or V1 attempt-host mount"
fi
# Only the config Secret subPath is allowed on V2 execution.
test "$(grep -c 'subPath:' "$tmp/v2-execution")" = 1

# Verification: credential-free role with its own config/credentials, shared
# read-only profile, read-only input, writable output staging, read-only
# observer and read-only admission socket. No journal data/audit, command/proof
# or trial sockets, source claim, or coordinator/execution secrets.
assert_has "$tmp/v2-verification" 'esf.io/order-task-queue: "protected-v2-verification"' "verification queue annotation"
assert_has "$tmp/v2-verification" 'esf.io/order-v2-journal-signing: "false"' "verification not journal signer"
assert_has "$tmp/v2-verification" 'esf.io/order-v2-verifier: "true"' "verification verifier annotation"
assert_has "$tmp/v2-verification" 'secret: {secretName: "verify-config", defaultMode: 0440}' "verification config Secret"
assert_has "$tmp/v2-verification" 'secret: {secretName: "verify-credentials", defaultMode: 0440}' "verification credential Secret"
assert_has "$tmp/v2-verification" 'secretName: "power-v2-profile"' "verification profile Secret volume"
assert_has "$tmp/v2-verification" '- name: private-profile' "verification profile staging init container"
assert_has "$tmp/v2-verification" '{name: profile-staged, mountPath: /etc/esf/v2-profile.json, subPath: private/v2-profile.json, readOnly: true}' "verification profile staged read-only mount"
assert_has "$tmp/v2-verification" '{name: profile-source, mountPath: /profile-source, readOnly: true}' "verification profile source read-only"
assert_has "$tmp/v2-verification" '{name: verification-input, mountPath: /var/lib/esf/verification/input, readOnly: true}' "verification input RO mount"
assert_has "$tmp/v2-verification" '{name: verification-output, mountPath: /var/lib/esf/verification/output, readOnly: false}' "verification output RW mount"
assert_has "$tmp/v2-verification" 'persistentVolumeClaim: {claimName: "verify-input", readOnly: true}' "verification input claim RO"
assert_has "$tmp/v2-verification" 'persistentVolumeClaim: {claimName: "verify-output", readOnly: false}' "verification output claim RW"
assert_has "$tmp/v2-verification" '{name: observer, mountPath: /run/esf-observer, readOnly: true}' "verification observer mount"
assert_has "$tmp/v2-verification" 'persistentVolumeClaim: {claimName: "verify-observer", readOnly: true}' "verification observer claim RO"
assert_has "$tmp/v2-verification" '{name: host-admission, mountPath: "/run/esf-v2/admission", readOnly: true}' "verification admission RO mount"
assert_has "$tmp/v2-verification" 'hostPath: {path: "/run/esf-v2/admission", type: Directory}' "verification admission hostPath"
# The only explicit readOnly: false entries are the output staging mount and its
# claim; every other V2 verification mount is read-only.
test "$(grep -c 'readOnly: false' "$tmp/v2-verification")" = 2
if grep -Eq 'var/lib/esf/orders|var/lib/esf/order-audit|var/lib/esf/sources|name: data,|name: audit,|name: source,|host-command|host-proof|host-trial|/run/esf-v2/command|/run/esf-v2/proof|/run/esf-v2/trial|coord-config|coord-credentials|exec-config|exec-credentials|private-data|independent-audit|coord-observer|approved-sources|verify-config.*exec|v2-profile.json, readOnly: false' "$tmp/v2-verification"; then
  fail "V2 verification inherited a journal, coordinator, execution or forbidden mount"
fi

# Per-role egress policies stay separate; relayEgress renders only on the
# coordinator, and no order role inherits factory egress.
assert_has "$tmp/v2-policy-coordinator" '192.0.2.2/32' "coordinator egress"
assert_has "$tmp/v2-policy-coordinator" '192.0.2.8/32' "coordinator GitHub egress"
assert_has "$tmp/v2-policy-coordinator" '192.0.2.3/32' "coordinator relay egress"
assert_has "$tmp/v2-policy-coordinator" '192.0.2.4/32' "coordinator relay egress second"
assert_lacks_re "$tmp/v2-policy-coordinator" '192\.0\.2\.5/32|192\.0\.2\.9/32|192\.0\.2\.1/32' "coordinator inherited other role or factory egress"
assert_has "$tmp/v2-policy-execution" '192.0.2.9/32' "execution egress"
assert_lacks_re "$tmp/v2-policy-execution" '192\.0\.2\.2/32|192\.0\.2\.3/32|192\.0\.2\.4/32|192\.0\.2\.5/32|192\.0\.2\.6/32|192\.0\.2\.7/32|192\.0\.2\.8/32|192\.0\.2\.1/32' "execution inherited other or relay egress"
assert_has "$tmp/v2-policy-verification" '192.0.2.5/32' "verification egress"
assert_lacks_re "$tmp/v2-policy-verification" '192\.0\.2\.2/32|192\.0\.2\.3/32|192\.0\.2\.4/32|192\.0\.2\.8/32|192\.0\.2\.9/32|192\.0\.2\.1/32' "verification inherited coordinator or execution egress"

# Derived V2 queues match Config.V2Queues defaults.
helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v2-derived.yaml" --show-only templates/orders.yaml >"$tmp/v2-derived"
for role in coordinator execution verification; do
  role_doc "$tmp/v2-derived" "$role" >"$tmp/v2-derived-$role"
  test -s "$tmp/v2-derived-$role" || fail "derived V2 queue render missing $role"
  assert_has "$tmp/v2-derived-$role" 'esf.io/order-v2-coordinator-queue: "protected-v2"' "derived $role coordinator queue"
  assert_has "$tmp/v2-derived-$role" 'esf.io/order-v2-execution-queue: "protected-v2-execution"' "derived $role execution queue"
  assert_has "$tmp/v2-derived-$role" 'esf.io/order-v2-verification-queue: "protected-v2-verification"' "derived $role verification queue"
  assert_has "$tmp/v2-derived-$role" 'ESF_EXPECT_V2_QUEUE, value: "protected-v2"' "derived $role coordinator env"
  assert_has "$tmp/v2-derived-$role" 'ESF_EXPECT_V2_EXECUTION_QUEUE, value: "protected-v2-execution"' "derived $role execution env"
  assert_has "$tmp/v2-derived-$role" 'ESF_EXPECT_V2_VERIFICATION_QUEUE, value: "protected-v2-verification"' "derived $role verification env"
done

# Activation matrix: shadow accepts new orders, has no protected dispatch and
# serves decisions; protected permits dispatch; drain refuses new orders while
# serving existing decisions. All rows render the same three isolated roles.
for mode in shadow protected drain; do
  render_v2 --set "orders.v2Mode=$mode" --show-only templates/orders.yaml >"$tmp/mode-$mode"
  test "$(grep -c '^kind: Deployment' "$tmp/mode-$mode")" = 3 || fail "$mode did not render three V2 roles"
  coord="$tmp/mode-$mode"
  assert_has "$coord" "esf.io/order-v2-mode: \"$mode\"" "$mode mode annotation"
  assert_has "$coord" "ESF_EXPECT_V2_MODE, value: \"$mode\"" "$mode mode env"
  assert_has "$coord" 'esf.io/order-v2-serves-decisions: "true"' "$mode decisions annotation"
  case "$mode" in
    protected)
      assert_has "$coord" 'esf.io/order-v2-accepts-new-orders: "true"' "protected accepts annotation"
      assert_has "$coord" 'esf.io/order-v2-protected-dispatch: "true"' "protected dispatch annotation"
      ;;
    shadow)
      assert_has "$coord" 'esf.io/order-v2-accepts-new-orders: "true"' "shadow accepts annotation"
      assert_has "$coord" 'esf.io/order-v2-protected-dispatch: "false"' "shadow dispatch annotation"
      ;;
    drain)
      assert_has "$coord" 'esf.io/order-v2-accepts-new-orders: "false"' "drain accepts annotation"
      assert_has "$coord" 'esf.io/order-v2-protected-dispatch: "false"' "drain dispatch annotation"
      ;;
  esac
done

# ── V2 failure cases ───────────────────────────────────────────────────────

# Invalid/empty V2 modes and proof key modes.
for bad in enabled disabledish verification coordinator execution staging ""; do
  if [ -z "$bad" ]; then
    expect_render_fail "empty V2 mode" -f "$tmp/v2.yaml" --set orders.v2Mode=
  else
    expect_render_fail "invalid V2 mode $bad" -f "$tmp/v2.yaml" --set "orders.v2Mode=$bad"
  fi
done
for bad in legacy-read legacy_read read dedicated-legacy "" DEDICATED " dedicated"; do
  if [ -z "$bad" ]; then
    expect_render_fail_msg "empty proof key mode" 'orders.proofKeyMode must be dedicated' -f "$tmp/v2.yaml" --set orders.proofKeyMode=
  else
    expect_render_fail_msg "proof key mode $bad" 'orders.proofKeyMode must be dedicated' -f "$tmp/v2.yaml" --set "orders.proofKeyMode=$bad"
  fi
done
expect_render_fail_msg "V2 enabled with orders disabled" 'orders.v2Mode requires orders.enabled=true' -f "$tmp/v2.yaml" --set orders.enabled=false

# Missing or colliding queues.
expect_render_fail "missing task queue" -f "$tmp/v2.yaml" --set orders.taskQueue=
for invalid in \
  orders.v2Queue=protected \
  orders.v2Queue=protected-execution \
  orders.v2Queue=factory \
  orders.v2Queue=factory-execution \
  orders.v2ExecutionQueue=protected-v2 \
  orders.v2ExecutionQueue=protected \
  orders.v2ExecutionQueue=protected-execution \
  orders.v2ExecutionQueue=factory \
  orders.v2VerificationQueue=protected-v2 \
  orders.v2VerificationQueue=protected-v2-execution \
  orders.v2VerificationQueue=factory \
  orders.v2VerificationQueue=factory-lifecycle \
  orders.v2Queue=factory-lifecycle \
  orders.v2Queue=../../unsafe \
  orders.v2ExecutionQueue=bad/queue \
  orders.v2VerificationQueue=bad.queue \
  factory.taskQueue=protected-v2 \
  factory.taskQueue=protected-v2-execution \
  factory.lifecycle.taskQueue=protected-v2-verification; do
  expect_render_fail "V2 refused queue $invalid" -f "$tmp/v2.yaml" --set "$invalid"
done
expect_render_fail "derived V2 queue collides lifecycle queue" \
  -f "$tmp/v2-derived.yaml" --set factory.lifecycle.taskQueue=protected-v2-verification
expect_render_fail "derived V2 queue collides factory queue" \
  -f "$tmp/v2-derived.yaml" --set factory.taskQueue=protected-v2-execution
expect_render_fail "V2 derived execution queue collides coordinator queue" \
  -f "$tmp/v2-derived.yaml" --set orders.v2Queue=protected-v2 --set orders.v2ExecutionQueue=protected-v2
expect_render_fail "V2 invalid project" -f "$tmp/v2.yaml" --set orders.project=../unsafe

# Missing, shared or colliding Secrets and claims, including the credential-free
# profile Secret and verification Secrets.
for invalid in \
  orders.coordinator.configSecret= \
  orders.coordinator.credentialSecret= \
  orders.execution.configSecret= \
  orders.execution.credentialSecret=exec-credentials \
  orders.verification.configSecret= \
  orders.verification.credentialSecret= \
  orders.v2ProfileSecret= \
  orders.dataClaim= \
  orders.auditClaim= \
  orders.coordinator.observerClaim= \
  orders.coordinator.sourceClaim= \
  orders.verification.inputClaim= \
  orders.verification.outputClaim= \
  orders.verification.observerClaim= \
  orders.hostSocketRoot= \
  orders.coordinator.configSecret=coord-credentials \
  orders.coordinator.configSecret=exec-config \
  orders.coordinator.configSecret=verify-config \
  orders.coordinator.credentialSecret=shipping \
  orders.coordinator.credentialSecret=verify-credentials \
  orders.execution.configSecret=coord-config \
  orders.execution.credentialSecret=coord-credentials \
  orders.verification.configSecret=exec-config \
  orders.verification.configSecret=coord-config \
  orders.verification.configSecret=verify-credentials \
  orders.verification.credentialSecret=coord-credentials \
  orders.verification.credentialSecret=verify-config \
  orders.v2ProfileSecret=coord-config \
  orders.v2ProfileSecret=verify-config \
  orders.v2ProfileSecret=direct-credentials \
  orders.dataClaim=independent-audit \
  orders.auditClaim=private-data \
  orders.coordinator.observerClaim=independent-audit \
  orders.coordinator.observerClaim=verify-observer \
  orders.coordinator.sourceClaim=coord-observer \
  orders.coordinator.sourceClaim=private-data \
  orders.verification.inputClaim=private-data \
  orders.verification.inputClaim=independent-audit \
  orders.verification.inputClaim=verify-output \
  orders.verification.outputClaim=verify-input \
  orders.verification.outputClaim=approved-sources \
  orders.verification.observerClaim=coord-observer \
  orders.verification.observerClaim=verify-input \
  orders.execution.observerClaim=legacy-observer \
  orders.hostSocketRoot=run/esf-v2 \
  orders.hostSocketRoot=/run/esf-v2/ \
  orders.hostSocketRoot=/run//esf-v2 \
  orders.hostSocketRoot=/run/../esf-v2 \
  orders.hostSocketRoot=/ \
  orders.hostSocketRoot=relative/esf; do
  expect_render_fail "V2 refused $invalid" -f "$tmp/v2.yaml" --set "$invalid"
done
# Explicit V1 execution observer claim is refused with a directed message.
expect_render_fail_msg "V2 refuses V1 execution observer claim" 'orders.execution.observerClaim is V1-only' \
  -f "$tmp/v2.yaml" --set orders.execution.observerClaim=legacy-observer
# Sharing any V2-only value with a disabled activation fails closed.
for invalid in \
  orders.v2ProfileSecret=power-v2-profile \
  orders.hostSocketRoot=/run/esf-v2 \
  orders.verification.configSecret=verify-config \
  orders.verification.inputClaim=verify-input; do
  expect_render_fail "V1 refused V2-only $invalid" -f "$tmp/v1.yaml" --set "$invalid"
done

# Proof key material must not be a chart value.
if grep -Eq '^[[:space:]]*(proofKey|proof_key|proof_key_file|proofKeyFile|apiKey|api_key|privateKey|private_key):' "$chart/values.yaml"; then
  fail "chart values advertise proof key material or credentials"
fi
assert_has "$chart/values.yaml" 'proofKeyMode: dedicated' "chart default proof key mode"
if grep -q '^  verification:' "$chart/values.yaml"; then :; else fail "chart values missing verification role block"; fi
echo "order-workers chart checks passed"
