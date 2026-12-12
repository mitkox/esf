#!/bin/sh
# Exercise the shipped chart with no cluster or real credentials.
set -eu
chart=$(dirname "$0")/..
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/default.yaml" <<'YAML'
factory:
  configSecret: direct-config
  image:
    digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
YAML
cat >"$tmp/orders.yaml" <<'YAML'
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
    observerClaim: observer
YAML
helm lint "$chart" -f "$tmp/default.yaml" -f "$tmp/orders.yaml"
helm template esf "$chart" -f "$tmp/default.yaml" >"$tmp/default"
test "$(grep -c '^kind: Deployment' "$tmp/default")" = 1
if grep -q 'order-' "$tmp/default"; then exit 1; fi

render() {
  helm template esf "$chart" -f "$tmp/default.yaml" -f "$tmp/orders.yaml" "$@"
}
render >"$tmp/all"
for kind in Deployment ServiceAccount NetworkPolicy; do
  test "$(grep -c "^kind: $kind" "$tmp/all")" = 3
done
render --set factory.enabled=false --show-only templates/orders.yaml >"$tmp/isolated"
grep -q '192.0.2.2/32' "$tmp/isolated"
if grep -Eq 'shipping|direct-config|direct-credentials|192\.0\.2\.1/32|hostPath:|privileged: true' "$tmp/isolated"; then
  echo "order deployment inherited a delivery setting or host access" >&2
  exit 1
fi
for role in coordinator execution; do
  awk -v role="$role" 'BEGIN {RS="---"} /kind: Deployment/ && index($0, "order-" role) {print}' "$tmp/all" >"$tmp/$role"
  grep -Fq "\"order\", \"worker\", \"$role\"" "$tmp/$role"
  grep -q "serviceAccountName: esf-esf-order-$role" "$tmp/$role"
  grep -q 'automountServiceAccountToken: false' "$tmp/$role"
  grep -q 'ESF_EXPECT_ORDER_QUEUE' "$tmp/$role"
  grep -q 'ESF_EXPECT_ORDER_PROJECT' "$tmp/$role"
done
grep -q 'coord-credentials' "$tmp/coordinator"
grep -q 'exec-credentials' "$tmp/execution"
grep -q 'mountPath: /run/esf-observer, readOnly: true' "$tmp/execution"
grep -q 'mountPath: /var/lib/esf/orders, readOnly: true' "$tmp/execution"
for dir in blobs claims isolation; do
  grep -q "subPath: private/power/$dir" "$tmp/execution"
done
if grep -Eq 'exec-config|exec-credentials|observer' "$tmp/coordinator" ||
   grep -Eq 'coord-config|coord-credentials' "$tmp/execution"; then exit 1; fi
for invalid in orders.execution.configSecret=coord-config orders.coordinator.credentialSecret=shipping \
  orders.dataClaim=independent-audit orders.execution.observerClaim= orders.taskQueue=factory \
  factory.taskQueue=protected-execution orders.project=../unsafe; do
  if render --set "$invalid" >/dev/null 2>&1; then
    echo "unexpectedly accepted $invalid" >&2
    exit 1
  fi
done
