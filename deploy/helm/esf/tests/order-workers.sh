#!/bin/sh
# Exercise the shipped chart with no cluster or real credentials.
#
# The checks encode the U15 deployment contract: a default installation keeps
# V2 inactive, the activation matrix renders for all four rows, the three V2
# queues are distinct from each other and from the factory queues, and each
# role receives only its own private mounts. They do not prove effective
# permissions, storage or network enforcement on a site.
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
# protected installation: no V2 socket or projection volumes are required.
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
  project: power
  taskQueue: protected
  v2Queue: protected-v2
  v2ExecutionQueue: protected-v2-execution
  v2VerificationQueue: protected-v2-verification
  nodeHostname: node-a
  dataClaim: private-data
  auditClaim: independent-audit
  coordinator:
    configSecret: coord-config
    credentialSecret: coord-credentials
    commandClaim: coord-command
    proofClaim: coord-proof
    permissionClaim: coord-permission
    observerClaim: observer
    projectionClaim: projections
    egress:
      - {cidr: 192.0.2.2/32, ports: [7233]}
    relayEgress:
      - {cidr: 192.0.2.3/32, ports: [443]}
      - {cidr: 192.0.2.4/32, ports: [9443]}
  execution:
    configSecret: exec-config
    credentialSecret: exec-credentials
    egress:
      - {cidr: 192.0.2.2/32, ports: [7233]}
  verification:
    configSecret: verify-config
    credentialSecret: verify-credentials
    projectionClaim: verify-projections
    verifierClaim: verifier
    egress:
      - {cidr: 192.0.2.5/32, ports: [7233]}
YAML

sed '/^  v2Queue:/d; /^  v2ExecutionQueue:/d; /^  v2VerificationQueue:/d' "$tmp/v2.yaml" >"$tmp/v2-derived.yaml"

helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >/dev/null
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v2.yaml" >/dev/null
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v2-derived.yaml" >/dev/null

helm template esf "$chart" -f "$tmp/default.yaml" >"$tmp/default"
test "$(grep -c '^kind: Deployment' "$tmp/default")" = 1
if grep -q 'order-' "$tmp/default"; then exit 1; fi

# V2 disabled with the V1 workers rendered: the activation row is visible, but
# no V2 claim or private socket mount is required or emitted.
helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >"$tmp/v1"
test "$(grep -c '^kind: Deployment' "$tmp/v1")" = 3
grep -q 'esf.io/order-v2-mode: "disabled"' "$tmp/v1"
grep -q 'esf.io/order-v2-accepts-new-orders: "false"' "$tmp/v1"
if grep -Eq 'esf-command|esf-proof|esf-permission|esf/projections' "$tmp/v1"; then
  echo "V2 mounts rendered while V2 is inactive" >&2
  exit 1
fi
# The V1 execution worker hosts Cube guests, measures isolation/metering
# through the observer socket and clones enrolled sources. It keeps its
# observer claim mount and Cube/source egress; the V1 coordinator does not.
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-coordinator\n") {print}' "$tmp/v1" >"$tmp/v1-coordinator"
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-execution\n") {print}' "$tmp/v1" >"$tmp/v1-execution"
test -s "$tmp/v1-coordinator"
test -s "$tmp/v1-execution"
grep -Fq '"order", "worker", "execution"' "$tmp/v1-execution"
grep -q 'mountPath: /run/esf-observer, readOnly: true' "$tmp/v1-execution"
grep -q 'claimName: "exec-observer"' "$tmp/v1-execution"
if grep -q 'esf-observer' "$tmp/v1-coordinator"; then
  echo "V1 coordinator inherited the execution observer mount" >&2
  exit 1
fi
awk 'BEGIN {RS="---"} /kind: NetworkPolicy/ && index($0, "app.kubernetes.io/component: execution") {print}' "$tmp/v1" >"$tmp/v1-policy-execution"
test "$(grep -c '^kind: NetworkPolicy' "$tmp/v1-policy-execution")" = 1
grep -q '192.0.2.6/32' "$tmp/v1-policy-execution"
grep -q '192.0.2.7/32' "$tmp/v1-policy-execution"

# A V1 installation still needs its execution observer claim, and the claim
# must stay distinct from order storage and factory storage.
if helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" --set orders.execution.observerClaim= >/dev/null 2>&1; then
  echo "V1 execution worker rendered without its observer claim" >&2
  exit 1
fi
if helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" --set orders.execution.observerClaim=independent-audit >/dev/null 2>&1; then
  echo "V1 execution observer claim reused an order claim" >&2
  exit 1
fi

render() {
  helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v2.yaml" "$@"
}

render >"$tmp/all"
for kind in Deployment ServiceAccount NetworkPolicy; do
  test "$(grep -c "^kind: $kind" "$tmp/all")" = 4
done
render --set factory.enabled=false --show-only templates/orders.yaml >"$tmp/isolated"
grep -q '192.0.2.2/32' "$tmp/isolated"
if grep -Eq 'shipping|direct-config|direct-credentials|192\.0\.2\.1/32|hostPath:|privileged: true' "$tmp/isolated"; then
  echo "order deployment inherited a delivery setting or host access" >&2
  exit 1
fi

for role in coordinator execution verification; do
  awk -v role="$role" 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-" role "\n") {print}' "$tmp/all" >"$tmp/$role"
  if [ "$role" = verification ]; then
    grep -Fq '"order", "v2", "worker", "verification"' "$tmp/$role"
  else
    grep -Fq "\"order\", \"worker\", \"$role\"" "$tmp/$role"
    grep -q 'ESF_EXPECT_ORDER_QUEUE' "$tmp/$role"
  fi
  grep -q "serviceAccountName: esf-esf-order-$role" "$tmp/$role"
  grep -q 'automountServiceAccountToken: false' "$tmp/$role"
  grep -q 'ESF_EXPECT_ORDER_PROJECT' "$tmp/$role"
  # No inbound connection reaches either worker.
  awk -v role="$role" 'BEGIN {RS="---"} /kind: NetworkPolicy/ && index($0, "app.kubernetes.io/component: " role) {print}' "$tmp/all" >"$tmp/policy-$role"
  test "$(grep -c '^kind: NetworkPolicy' "$tmp/policy-$role")" = 1
  grep -q 'policyTypes: \[Ingress, Egress\]' "$tmp/policy-$role"
  grep -q 'ingress: \[\]' "$tmp/policy-$role"
done

# Queue routing: the roles poll distinct queues, and V2 never reuses the factory
# or lifecycle queues.
grep -q 'esf.io/order-task-queue: "protected"' "$tmp/coordinator"
grep -q 'esf.io/order-task-queue: "protected-execution"' "$tmp/execution"
for role in coordinator execution verification; do
  grep -q 'esf.io/order-v2-mode: "protected"' "$tmp/$role"
  grep -q 'esf.io/order-v2-coordinator-queue: "protected-v2"' "$tmp/$role"
  grep -q 'esf.io/order-v2-execution-queue: "protected-v2-execution"' "$tmp/$role"
  grep -q 'esf.io/order-v2-verification-queue: "protected-v2-verification"' "$tmp/$role"
  grep -q 'ESF_EXPECT_V2_MODE' "$tmp/$role"
  grep -q 'ESF_EXPECT_V2_QUEUE' "$tmp/$role"
  grep -q 'ESF_EXPECT_V2_EXECUTION_QUEUE' "$tmp/$role"
  grep -q 'ESF_EXPECT_V2_VERIFICATION_QUEUE' "$tmp/$role"
  grep -q 'esf.io/order-v2-accepts-new-orders: "true"' "$tmp/$role"
  grep -q 'esf.io/order-v2-protected-dispatch: "true"' "$tmp/$role"
done

# Empty V2 queues derive <taskQueue>-v2 and its role suffixes, matching
# Config.V2Queues when [orders].v2_queue and friends are empty.
helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v2-derived.yaml" >"$tmp/derived"
for role in coordinator execution verification; do
  awk -v role="$role" 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-" role "\n") {print}' "$tmp/derived" >"$tmp/derived-$role"
  test -s "$tmp/derived-$role"
  grep -q 'esf.io/order-v2-mode: "protected"' "$tmp/derived-$role"
  grep -q 'esf.io/order-v2-coordinator-queue: "protected-v2"' "$tmp/derived-$role"
  grep -q 'esf.io/order-v2-execution-queue: "protected-v2-execution"' "$tmp/derived-$role"
  grep -q 'esf.io/order-v2-verification-queue: "protected-v2-verification"' "$tmp/derived-$role"
  grep -Fq '{name: ESF_EXPECT_V2_QUEUE, value: "protected-v2"}' "$tmp/derived-$role"
  grep -Fq '{name: ESF_EXPECT_V2_EXECUTION_QUEUE, value: "protected-v2-execution"}' "$tmp/derived-$role"
  grep -Fq '{name: ESF_EXPECT_V2_VERIFICATION_QUEUE, value: "protected-v2-verification"}' "$tmp/derived-$role"
done

# Coordinator authority: the protected coordinator is the attempt host. It
# keeps the journal key and private decision sockets, and also mounts the
# observer socket and a reserved projection volume read-only. Approved material
# comes from [repositories].local_paths mirrors, not that mount. Guest creation
# is still gated by the single-use V2CreateGuard claim.
grep -q 'mountPath: /run/esf-command, readOnly: true' "$tmp/coordinator"
grep -q 'mountPath: /run/esf-proof, readOnly: true' "$tmp/coordinator"
grep -q 'mountPath: /run/esf-permission, readOnly: true' "$tmp/coordinator"
grep -q 'mountPath: /run/esf-observer, readOnly: true' "$tmp/coordinator"
grep -q 'mountPath: /var/lib/esf/projections, readOnly: true' "$tmp/coordinator"
grep -q 'esf.io/order-v2-journal-signing: "true"' "$tmp/coordinator"
grep -q 'esf.io/order-v2-guest-ops: "host"' "$tmp/coordinator"
grep -q 'esf.io/order-v2-guest-create: "guarded"' "$tmp/coordinator"
grep -q 'esf.io/order-v2-source-fetch: "denied"' "$tmp/coordinator"
if grep -Eq 'exec-config|exec-credentials' "$tmp/coordinator"; then
  echo "coordinator inherited an execution credential" >&2
  exit 1
fi

# Execution authority: the execution role registers only the per-attempt
# workflow. It holds no journal key, no observer or projection volume, no
# private decision socket and no Cube data-plane egress.
grep -q 'mountPath: /var/lib/esf/orders, readOnly: true' "$tmp/execution"
grep -q 'esf.io/order-v2-journal-signing: "false"' "$tmp/execution"
grep -q 'esf.io/order-v2-guest-ops: "denied"' "$tmp/execution"
grep -q 'esf.io/order-v2-guest-create: "denied"' "$tmp/execution"
grep -q 'esf.io/order-v2-source-fetch: "denied"' "$tmp/execution"
for dir in blobs claims isolation; do
  grep -q "subPath: private/power/$dir" "$tmp/execution"
done
if grep -Eq 'esf-observer|esf/projections|esf-command|esf-proof|esf-permission|coord-config|coord-credentials|coord-command|coord-proof|coord-permission' "$tmp/execution"; then
  echo "execution inherited a host, coordinator or signing surface" >&2
  exit 1
fi

# Verification authority: a read-only sealed candidate, a reserved projection
# mount and its own verifier inputs. It has no journal key, command/proof/permission
# socket, observer socket, writable order volume or source fetch.
grep -q 'mountPath: /var/lib/esf/projections, readOnly: true' "$tmp/verification"
grep -q 'mountPath: /var/lib/esf/verifier, readOnly: true' "$tmp/verification"
grep -q 'mountPath: /var/lib/esf/orders, readOnly: true' "$tmp/verification"
grep -q 'mountPath: /var/lib/esf/order-audit, readOnly: true' "$tmp/verification"
grep -q 'esf.io/order-v2-journal-signing: "false"' "$tmp/verification"
grep -q 'esf.io/order-v2-verifier: "true"' "$tmp/verification"
grep -q 'esf.io/order-v2-guest-create: "denied"' "$tmp/verification"
grep -q 'esf.io/order-v2-source-fetch: "denied"' "$tmp/verification"
if grep -Eq 'esf-command|esf-proof|esf-permission|esf-observer|coord-config|coord-credentials|exec-config|exec-credentials|coord-command|coord-proof|coord-permission|subPath: private/power' "$tmp/verification"; then
  echo "verification inherited a coordinator, execution or writable-order surface" >&2
  exit 1
fi

# Egress: the Cube data plane and private trial relay belong to the coordinator
# because it hosts attempts. Execution needs only Temporal; verification reaches
# its own destination.
grep -q '192.0.2.2/32' "$tmp/policy-coordinator"
grep -q '192.0.2.3/32' "$tmp/policy-coordinator"
grep -q '192.0.2.4/32' "$tmp/policy-coordinator"
grep -q '192.0.2.2/32' "$tmp/policy-execution"
grep -q '192.0.2.5/32' "$tmp/policy-verification"
if grep -Eq '192\.0\.2\.3/32|192\.0\.2\.4/32' "$tmp/policy-execution" ||
   grep -Eq '192\.0\.2\.3/32|192\.0\.2\.4/32' "$tmp/policy-verification"; then
  echo "host or verifier egress crossed worker roles" >&2
  exit 1
fi

# Activation matrix: shadow has no protected dispatch, drain refuses new orders
# and keeps the compatible workers for decisions, cleanup and exports.
for mode in shadow drain; do
  render --set "orders.v2Mode=$mode" >"$tmp/$mode"
  grep -q "esf.io/order-v2-mode: \"$mode\"" "$tmp/$mode"
  grep -q 'esf.io/order-v2-serves-decisions: "true"' "$tmp/$mode"
  test "$(grep -c '^kind: Deployment' "$tmp/$mode")" = 4
  if [ "$mode" = shadow ]; then
    grep -q 'esf.io/order-v2-accepts-new-orders: "true"' "$tmp/$mode"
    grep -q 'esf.io/order-v2-protected-dispatch: "false"' "$tmp/$mode"
  else
    grep -q 'esf.io/order-v2-accepts-new-orders: "false"' "$tmp/$mode"
    grep -q 'esf.io/order-v2-protected-dispatch: "false"' "$tmp/$mode"
  fi
done

for invalid in \
  orders.v2Mode=enabled \
  orders.v2Queue=protected \
  orders.v2Queue=protected-execution \
  orders.v2ExecutionQueue=protected-v2 \
  orders.v2VerificationQueue=protected-v2-execution \
  orders.v2Queue=factory \
  orders.v2VerificationQueue=factory-lifecycle \
  orders.coordinator.commandClaim= \
  orders.coordinator.proofClaim= \
  orders.coordinator.permissionClaim= \
  orders.coordinator.observerClaim= \
  orders.coordinator.projectionClaim= \
  orders.verification.projectionClaim= \
  orders.verification.verifierClaim= \
  orders.coordinator.commandClaim=private-data \
  orders.coordinator.projectionClaim=observer \
  orders.verification.verifierClaim=verify-projections \
  orders.verification.projectionClaim=verifier \
  orders.execution.configSecret=coord-config \
  orders.verification.configSecret=exec-config \
  orders.coordinator.credentialSecret=shipping \
  orders.execution.credentialSecret=coord-credentials \
  orders.verification.credentialSecret=exec-credentials \
  orders.execution.observerClaim=legacy-observer \
  orders.dataClaim=independent-audit \
  orders.taskQueue=factory \
  orders.project=../unsafe; do
  if render --set "$invalid" >/dev/null 2>&1; then
    echo "unexpectedly accepted $invalid" >&2
    exit 1
  fi
done
# Enabling the V2 row while order workers are off must fail rather than look
# like a deployed protection that does not exist.
if helm template esf "$chart" -f "$tmp/default.yaml" \
  --set orders.enabled=false --set orders.v2Mode=protected >/dev/null 2>&1; then
  echo "accepted V2 activation with orders disabled" >&2
  exit 1
fi
# A custom execution or verification queue belongs to V2; silently treating it
# as a V1 setting would route work to the wrong worker.
if render --set orders.v2Mode=disabled --set orders.v2ExecutionQueue=other >/dev/null 2>&1; then
  echo "accepted a V2 queue while V2 is disabled" >&2
  exit 1
fi
if helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v2-derived.yaml" --set factory.lifecycle.taskQueue=protected-v2 >/dev/null 2>&1; then
  echo "accepted a derived V2 queue colliding with the lifecycle queue" >&2
  exit 1
fi

# N1 role render: the protected coordinator is the single guarded attempt host.
# The execution role registers the attempt workflow without journal signing,
# guest creation, observer/reserved-projection mounts or Cube data-plane egress.
render --show-only templates/orders.yaml >"$tmp/n1"
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-coordinator\n") {print}' "$tmp/n1" >"$tmp/n1-coordinator"
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-execution\n") {print}' "$tmp/n1" >"$tmp/n1-execution"
test -s "$tmp/n1-coordinator"
test -s "$tmp/n1-execution"
grep -q 'esf.io/order-v2-journal-signing: "true"' "$tmp/n1-coordinator"
grep -q 'esf.io/order-v2-guest-ops: "host"' "$tmp/n1-coordinator"
grep -q 'esf.io/order-v2-guest-create: "guarded"' "$tmp/n1-coordinator"
grep -q 'mountPath: /run/esf-observer, readOnly: true' "$tmp/n1-coordinator"
grep -q 'mountPath: /var/lib/esf/projections, readOnly: true' "$tmp/n1-coordinator"
grep -q 'esf.io/order-v2-journal-signing: "false"' "$tmp/n1-execution"
grep -q 'esf.io/order-v2-guest-ops: "denied"' "$tmp/n1-execution"
grep -q 'esf.io/order-v2-guest-create: "denied"' "$tmp/n1-execution"
if grep -Eq 'esf-observer|esf/projections|esf-command|esf-proof|esf-permission' "$tmp/n1-execution"; then
  echo "execution role rendered an attempt-host surface" >&2
  exit 1
fi
if grep -Eq '192\.0\.2\.3/32|192\.0\.2\.4/32' "$tmp/policy-execution"; then
  echo "execution role rendered Cube data-plane egress" >&2
  exit 1
fi
