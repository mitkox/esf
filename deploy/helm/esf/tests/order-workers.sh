#!/bin/sh
# Exercise the shipped chart with no cluster or real credentials.
#
# This build renders only the V1 coordinator and execution workers. V2 is a
# library preview: every non-disabled orders.v2Mode must fail the render with
# the explicit lifecycle-unavailable message rather than deploying workers
# that would fence every order, and the chart no longer advertises or renders
# an independent verification role. These checks inspect rendered YAML only;
# they do not prove effective permissions, storage or network enforcement on a
# site.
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

helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >/dev/null

helm template esf "$chart" -f "$tmp/default.yaml" >"$tmp/default"
test "$(grep -c '^kind: Deployment' "$tmp/default")" = 1
if grep -q 'order-' "$tmp/default"; then exit 1; fi

# V1 disabled with the V1 workers rendered: the activation row is visible, but
# no V2 claim or private socket mount is required or emitted.
helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" >"$tmp/v1"
test "$(grep -c '^kind: Deployment' "$tmp/v1")" = 3
grep -q 'esf.io/order-v2-mode: "disabled"' "$tmp/v1"
grep -q 'esf.io/order-v2-accepts-new-orders: "false"' "$tmp/v1"
grep -q 'esf.io/order-v2-protected-dispatch: "false"' "$tmp/v1"
grep -q 'esf.io/order-v2-serves-decisions: "false"' "$tmp/v1"
if grep -Eq 'esf-command|esf-proof|esf-permission|esf/projections|esf/verifier|order-v2-verifier|"verification"' "$tmp/v1"; then
  echo "V2-only surfaces rendered while V2 is inactive" >&2
  exit 1
fi
# The V1 execution worker hosts Cube guests, measures isolation/metering
# through the observer socket and clones enrolled sources. It keeps its
# observer claim mount and Cube/source egress; the V1 coordinator does not.
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-coordinator\n") {print}' "$tmp/v1" >"$tmp/v1-coordinator"
awk 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "name: esf-esf-order-execution\n") {print}' "$tmp/v1" >"$tmp/v1-execution"
test -s "$tmp/v1-coordinator"
test -s "$tmp/v1-execution"
grep -Fq '"order", "worker", "coordinator"' "$tmp/v1-coordinator"
grep -Fq '"order", "worker", "execution"' "$tmp/v1-execution"
grep -q 'mountPath: /run/esf-observer, readOnly: true' "$tmp/v1-execution"
grep -q 'claimName: "exec-observer"' "$tmp/v1-execution"
if grep -q 'esf-observer' "$tmp/v1-coordinator" 2>/dev/null; then
  echo "V1 coordinator inherited the execution observer mount" >&2
  exit 1
fi
if grep -Eq 'esf-command|esf-proof|esf-permission|esf/projections|esf/verifier|coord-command|coord-proof|coord-permission' "$tmp/v1-execution"; then
  echo "V1 execution inherited a coordinator or signing surface" >&2
  exit 1
fi
for dir in blobs claims isolation; do
  grep -q "subPath: private/power/$dir" "$tmp/v1-execution"
done
awk 'BEGIN {RS="---"} /kind: NetworkPolicy/ && index($0, "app.kubernetes.io/component: execution") {print}' "$tmp/v1" >"$tmp/v1-policy-execution"
test "$(grep -c '^kind: NetworkPolicy' "$tmp/v1-policy-execution")" = 1
grep -q '192.0.2.6/32' "$tmp/v1-policy-execution"
grep -q '192.0.2.7/32' "$tmp/v1-policy-execution"
if grep -Eq '192\.0\.2\.3/32|192\.0\.2\.4/32' "$tmp/v1-policy-execution"; then
  echo "V1 execution inherited V2 trial-relay egress" >&2
  exit 1
fi
grep -q 'esf.io/order-task-queue: "protected"' "$tmp/v1-coordinator"
grep -q 'esf.io/order-task-queue: "protected-execution"' "$tmp/v1-execution"
grep -q 'serviceAccountName: esf-esf-order-coordinator' "$tmp/v1-coordinator"
grep -q 'serviceAccountName: esf-esf-order-execution' "$tmp/v1-execution"
grep -q 'automountServiceAccountToken: false' "$tmp/v1-coordinator"
grep -q 'automountServiceAccountToken: false' "$tmp/v1-execution"
grep -q 'ESF_EXPECT_ORDER_PROJECT' "$tmp/v1-coordinator"
grep -q 'ESF_EXPECT_ORDER_PROJECT' "$tmp/v1-execution"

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

# V2 is a library preview. Any activation other than disabled must fail the
# render with the same explicit message as the Go entrypoints and must not
# render any resource.
expect_v2_failure() {
  label=$1
  shift
  if helm template esf "$chart" "$@" >"$tmp/failed.out" 2>"$tmp/failed.err"; then
    echo "unexpectedly rendered V2 configuration: $label" >&2
    exit 1
  fi
  if ! grep -Fq 'V2 lifecycle wiring is not available in this build; V2 is a library preview' "$tmp/failed.err"; then
    echo "V2 configuration failed without the explicit lifecycle message: $label" >&2
    cat "$tmp/failed.err" >&2
    exit 1
  fi
  if grep -q '^kind:' "$tmp/failed.out"; then
    echo "V2 configuration still rendered resources: $label" >&2
    exit 1
  fi
}
for mode in shadow protected drain enabled; do
  expect_v2_failure "orders.v2Mode=$mode" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" --set "orders.v2Mode=$mode"
done
expect_v2_failure "orders disabled with v2Mode=protected" -f "$tmp/default.yaml" --set orders.enabled=false --set orders.v2Mode=protected
# Old V2 queue settings must fail closed instead of being silently ignored.
for key in v2Queue v2ExecutionQueue v2VerificationQueue; do
  expect_v2_failure "orders.$key" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" --set "orders.$key=protected-v2"
done
# The legacy queue check must also fire when orders are disabled (the default).
for key in v2Queue v2ExecutionQueue v2VerificationQueue; do
  expect_v2_failure "orders disabled with orders.$key" -f "$tmp/default.yaml" --set orders.enabled=false --set "orders.$key=protected-v2"
done

# The removal of the verification role is visible in the shipped values.
if grep -q '^  verification:' "$chart/values.yaml"; then
  echo "chart values still advertise a verification role" >&2
  exit 1
fi

# Remaining V1 validation: queue collisions, invalid identifiers, and shared
# Secrets or claims must still fail.
for invalid in \
  orders.taskQueue=factory \
  orders.taskQueue=factory-lifecycle \
  orders.project=../unsafe \
  orders.dataClaim=independent-audit \
  orders.execution.configSecret=coord-config \
  orders.coordinator.credentialSecret=shipping; do
  if helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/v1.yaml" --set "$invalid" >/dev/null 2>&1; then
    echo "unexpectedly accepted $invalid" >&2
    exit 1
  fi
done
