# Deploy protected work order workers

Work order workers are disabled by default. For a protected V1 project, the
[Helm chart](../deploy/helm/esf) can run one coordinator and one execution
worker. Each has a separate service account, configuration Secret, staged
credentials and NetworkPolicy. Both use the image digest and resource settings
under `factory`. Neither receives the direct worker's storage, agents or
delivery Secrets.

V2 is a library preview in this release. The shipped chart renders only the V1
workers and refuses any `orders.v2Mode` other than `disabled` with the explicit
message `V2 lifecycle wiring is not available in this build; V2 is a library
preview`. It does not render V2 workers, an independent verification worker, V2
queues or V2 claims. V2 discovery, planning, qualification, trial, package
review and feedback are library-only; the internal exported APIs are library
seams without production callers.

The default chart values keep V2 inactive even when the V1 order workers run:
`orders.v2Mode: disabled` and no V2 configuration in the mounted TOMLs. An
existing installation upgrades without new claims, credentials or queues: the
V1 execution worker keeps `orders.execution.observerClaim` mounted at
`/run/esf-observer` and its Cube/source egress.

## Activation and library preview

`[orders].v2_mode` is an empty or `disabled` value for a V1 installation. The
V2 activation rows (`shadow`, `protected`, `drain`) and the three-queue split
(`V2Queues`) remain in configuration validation as library seams for the V2
library tests, but no shipped worker or workflow consumes them in this build.
`Config.Validate` still validates the activation schema; it does not make V2
deployable.

A trusted local operator host may still use a non-disabled `[orders].v2_mode`
for the V2 library-preview CLI commands (`order v2 health`, `restore` and
`cutover`); that configuration is described under [Monitor V2
orders](#monitor-v2-orders). It is not a chart values file and deploys no
workers.

The shipped V2 lifecycle entrypoints fail fast before opening a desk or starting
a Temporal worker or workflow: `RunV2OrderWorker`, `RunOrderWorkerGroup` with a
non-disabled V2 mode, `StartV2Flow`, `ScanV2FlowStarts` and `WakeV2Flow` all
return:

```text
V2 lifecycle wiring is not available in this build; V2 is a library preview
```

The chart performs the same check at render time and fails any non-disabled
`orders.v2Mode`. Legacy `orders.v2Queue`, `orders.v2ExecutionQueue` and
`orders.v2VerificationQueue` values are rejected with the same message instead
of being silently ignored. There is no deployable V2 worker, verification
role, coordinator/execution/verification queue pair or V2-only claim in the
chart in this release.

Never start a V2 worker against V1 storage or an active V1 order. A V1
protected installation uses `orders.v2Mode: disabled` and the chart refuses to
render any V2 activation.

## Prepare one project

Use the following values as a starting point. Supply `factory.image.digest`
and the direct worker's settings separately, or set `factory.enabled: false`
for a release containing only order workers. Replace the example names with
existing resources in the release namespace. The chart requires distinct,
non-empty `orders.dataClaim`, `orders.auditClaim` and
`orders.execution.observerClaim` claims, and distinct per-role configuration
and credential Secrets.

```yaml
orders:
  enabled: true
  v2Mode: disabled
  project: power
  taskQueue: protected                 # [orders].queue; V1 execution appends -execution
  nodeHostname: qualified-node
  dataClaim: power-orders
  auditClaim: power-checkpoints
  coordinator:
    configSecret: power-coordinator-config
    credentialSecret: power-coordinator-credentials
    egress: []
  execution:
    configSecret: power-execution-config
    credentialSecret: power-execution-credentials
    observerClaim: power-observer
    egress: []
```

The V1 base queue and its derived execution queue must be valid identifiers,
distinct from each other, and distinct from `factory.taskQueue` and
`factory.lifecycle.taskQueue`. The chart refuses a queue collision, an unknown
or non-disabled V2 activation, a legacy V2 queue field, an empty claim, a shared
claim and a reused Secret. The chart cannot read the Secrets. Each worker
receives `ESF_EXPECT_ORDER_QUEUE` and `ESF_EXPECT_ORDER_PROJECT`; the V1 worker
startup checks the mounted configuration before registering a poller.

Empty egress lists allow only cluster DNS. For each role, add only required
TCP destinations using entries such as `{cidr: 192.0.2.10/32, ports: [7233]}`.
Both workers need Temporal. A protected V1 installation (`orders.v2Mode:
disabled`) runs the V1 execution worker as the attempt host: it hosts Cube
guests, measures through the observer socket and clones enrolled sources, so
`orders.execution.observerClaim` is mounted read-only at `/run/esf-observer`
and `execution.egress` carries the Cube data-plane and source destinations. The
V1 coordinator needs Temporal; it mounts no observer, V2 socket or projection
volume. Neither V1 worker is configured to fetch a pinned source revision as
part of a V2 lifecycle. Verify enforcement by the site CNI and account for any
other policies selecting these pods.

## Separate the worker authorities

Give each config Secret its own `factory.toml`. Set `[orders].mode` to
`protected` for a V1 protected installation (`v2Mode: disabled`) and keep
`[orders].v2_mode` at `disabled` or empty. Set `[orders].queue` to the V1 base
queue. Keep every queue separate from the direct and lifecycle queues. Disable
lifecycle, forge publication, the GitHub delivery adapter and ordinary evidence
signing in every worker config. Use writable temporary storage under `/tmp` for
local runtime scratch.

Point `[orders].policy_file` and `public_key` to files staged under
`/etc/esf/credentials`. Both roles need the same policy and journal
verification key. The credential init container stages regular owner-only
files from that role's Secret, up to 64 KiB each and 1 MiB total.

| Worker | Additional access |
| --- | --- |
| Coordinator | Journal signing key under `[orders].key_file`, write access to order state and checkpoints. A V1 coordinator mounts no observer, V2 socket or projection volume. |
| Execution | A protected V1 installation (`orders.v2Mode: disabled`) runs the V1 execution worker: it hosts Cube guests, measures isolation and metering through the observer socket mounted read-only at `/run/esf-observer` from `orders.execution.observerClaim`, clones enrolled sources and needs Cube/source egress in `execution.egress`. Leave `key_file` and `permission_token_file` empty. |
| V2 preview (not deployed) | The V2 attempt-host wiring and qualification/trial paths exist only as library seams exercised by library tests with injected providers, harnesses and meters. No verification worker, package review, qualification, trial or feedback production caller exists in this build; the chart renders no V2 resources. |

The chart enforces the surface it can see: in a V1 protected installation
(`orders.v2Mode: disabled`) the execution Deployment mounts
`orders.execution.observerClaim` at `/run/esf-observer` read-only and receives
the destinations configured in `execution.egress`, while the coordinator
mounts no observer, V2 socket or projection volume; every per-role NetworkPolicy
sets `ingress: []`. The chart rejects any non-disabled `orders.v2Mode` and any
legacy V2 queue field. Keep merge, publication, deployment and human decision
credentials out of all worker configurations and Secrets. Protect the
[decision CLI](order-cli.md) separately. The operator must check the actual
Secret contents and access controls; a chart render is not proof of separation.

The chart starts only the V1 coordinator and execution workers. It does not
start V2 workers, a verification worker or a staging service; those surfaces
are not part of this build. The coordinator and execution workers use the
`esf.io/order-v2-mode` annotation (`disabled`) to keep the activation state
visible from `kubectl describe`.

### V2 library preview boundary

The V2 coordinator/execution role split and the attempt-host wiring remain
library seams in this release. Library tests exercise `v2FlowWorkerWiring`
and `V2FlowActivities` directly with injected providers, harnesses and meters;
they cover attempt admission, measured attempt execution, claim/first-use
fencing and settlement through the library wiring. No shipped V2 worker
registration exists in this build: no entrypoint registers V2 workflows or
activities, the chart renders no V2 workers, and the exported worker and flow
entrypoints fail fast with the lifecycle preview message above. Qualification,
trial launch, package review and feedback likewise have no production caller;
their exported APIs are library seams kept for the future lifecycle wiring and
exercised by the library tests. In particular, the independent verification
role is not rendered, configured or accepted by `ValidateV2Worker` in this
build, and no qualification or trial activity is registered.

## Prepare and test the volumes

Use distinct local or block-backed ReadWriteOnce claims on the selected
Linux node. Both pods use UID and GID 10001. Prepare the claim roots for
GID 10001 with mode `02770` and verify that the storage driver preserves
nested private permissions with `fsGroupChangePolicy: OnRootMismatch`.
Create the following directories as UID 10001 with mode `0700` before
starting either pod.

| Claim | Directories and configuration |
| --- | --- |
| `dataClaim` | Create `private` and `private/power/{journal,blobs,claims,isolation}`. Set `[orders].root` to `/var/lib/esf/orders/private`. Substitute your project for `power`. |
| `auditClaim` | Create `private`. Set `[orders].audit_root` to `/var/lib/esf/order-audit/private`. Provide independently retained append-only checkpoints. |
| `execution.observerClaim` | V1 protected execution (`orders.v2Mode: disabled`). Provide an operator-approved, same-node volume containing only the live Unix socket, mounted read-only at `/run/esf-observer`; configure `Runtime.SocketPath` under `/run/esf-observer`. Keep the observer signing key outside every worker pod. |

Execution mounts the data and audit roots read-only. Only the project's
`blobs`, `claims` and `isolation` subdirectories receive writable mounts.
The observer volume is read-only and exclusive to the V1 execution worker.
The chart provides no host path, privileged container or observer service.
Leave the workers disabled if the site cannot supply the socket and approved
storage.

Before admission, verify the mounted permissions, file locking, durable
writes, observer identity, enforcement probes, queue isolation and separation
of credentials. Chart rendering cannot establish these properties.

## Start the order workers

The chart starts `factory order worker coordinator` and
`factory order worker execution`. With `v2Mode: disabled` and
`[orders].mode = protected` they serve the V1 queues. With a non-disabled
`[orders].v2_mode`, `RunOrderWorkerGroup` returns the lifecycle preview error
before starting either a V1 or V2 worker. `factory order v2 worker` is hidden
and fails fast with the same error; legacy V2 dispatch, scan and wake commands
are hidden and fail fast as well. No V2 worker command is part of the shipped
operator flow.

## Monitor V2 orders

`V2Desk.HealthV2` returns a private record with counts and alert codes but no
order or subject identifiers, people, prompts, account names, leases, guest
IDs or raw evidence. Run `order v2 health` (and `order v2 restore` or `order v2
cutover`) from a trusted operator host with a local library-preview
configuration. The `--config` file must have a non-disabled `[orders].v2_mode`
and explicit V2 queues; the chart intentionally refuses every non-disabled
`orders.v2Mode` because V2 workers are not deployed in this build. An empty or
`disabled` `[orders].v2_mode` fails with `V2 work orders disabled`. For example,
use this `[orders]` section in `/etc/esf/v2-reader.toml` (merge it into a
working factory configuration if you run `factory config validate`):

```toml
[orders]
mode = "disabled"
repositories = ["https://github.com/acme/api.git"]
policy_file = "/etc/esf/credentials/power.json"
public_key = "/etc/esf/credentials/journal-public.pem"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
v2_mode = "shadow"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
```

Use `v2_mode = "shadow"` for a read-only reader; the `protected` row also
requires `key_file`. The journal root and audit root must be existing canonical
private directories (`0700`), and the policy and public key must be regular
owner-only files (`chmod 600`). `order v2 health`, `order v2 restore` and
`order v2 cutover status` open the desk read-only and do not need `key_file`.
`order v2 cutover bind` opens a writer desk and additionally needs `key_file`
pointing to the coordinator journal signing key and a policy whose
`options.v2_budget` names the billable account. Copy the reader file to a
writer configuration such as `/etc/esf/v2-writer.toml`, add `key_file` there,
and pass that file to `order v2 cutover bind`.

Run the health command from a trusted scheduler with a read-only configuration:

```sh
factory --config /etc/esf/v2-reader.toml order v2 health power-1 45m --authority-window 2h
factory --config /etc/esf/v2-reader.toml order v2 health power-1 45m --guests /run/esf-guests.json
```

The command opens the V2 journal without the signing key, so it cannot act as
the coordinator. It exits nonzero when any alert remains; alert on the exit
status, timeout or missing output and route the codes below. `--guests` takes
a bounded JSON list of `{ "id": ..., "metadata": {...} }` records exported by
the provider. The guest inventory and baseline files must be regular,
non-symlinked, owner-only files (`chmod 600`); keep them outside the restored
volumes. Without `--guests`, a probe that holds guest claims reports
`guest_inventory_unavailable` instead of a clean result. The health probe reads
V2 journal records produced by the library seams; the chart does not deploy a
V2 worker that would act on those alerts.

| Code | Meaning and first action |
| --- | --- |
| `activation_invalid` | The configured mode is not a matrix row. Fix `[orders].v2_mode` before dispatch. |
| `inventory_mismatch` | The order journal and the independent inventory anchor disagree. Do not dispatch; reconcile explicitly or restore a matched pair. |
| `held` | The order has a hold. Read the private record. |
| `stale` | No durable update within the probe's threshold while the order is open. |
| `decision_unfilled` | A routed human decision has stayed open past the threshold. Check delivery and the eligible owner. |
| `notification_dropped` | A durable invitation stayed unacknowledged past the replay window. Redeliver; delivery grants no authority. |
| `decision_overdue` | An invitation passed its deadline without a counted decision. Reassign to an eligible alternate. |
| `decision_blocked` | Routing could not find an eligible current owner. Add or restore authority. |
| `decision_state_invalid` | The decision unit cannot be verified. Hold the order. |
| `correction_pending` | A specific sample correction must be repaired and a fresh sample presented. |
| `grant_missing` | An authorized stage has no grant. Do not dispatch. |
| `authority_expired` / `authority_expiring` | The grant or order authority expired or is about to expire. Renew through a fresh human decision. |
| `dispatch_missing` / `stale_dispatch` | A committed start request was not recorded or has not advanced. Restore Temporal access and run recovery; do not repeat the decision. |
| `budget_unavailable` / `budget_unbalanced` / `budget_exhausted` | The verified balance cannot be read, does not add back to the ceiling, or has no remaining funds. Block admission. |
| `charges_unknown` | A funded effect has no account of its first use or its metering boundary. Keep the ceiling held until a signed measurement or no-start arrives. |
| `orphan_lease` | A claim and its reservation disagree or lost their lease binding. Reconcile before new work. |
| `observer_stalled` | A metering right or started effect stopped advancing. The observer, not the coordinator, must publish the signed final bill. |
| `creation_stalled` | A creation right was claimed but never began. Reconcile the guest inventory; do not invent a no-start. |
| `guest_inventory_unavailable` | Provider ownership could not be read. Treat cleanup as unproven. |
| `orphan_guest` / `guest_missing` | An owned guest has no live claim, or a live claim lost its guest. Reconcile before resuming. |

Monitor live gateways, rejected attempts, meter sessions, cleanup, backups and
archival integrity separately. A healthy probe grants no authorization.

## Restore and rollback

`V2Desk.RestoreBaseline` captures the verified order heads, balances and
grants while the coordinator is fenced. Store the JSON outside both restored
volumes. `V2Desk.CheckRestore` compares a restored pair with that baseline and
reports `missing_order`, `older_decision`, `older_grant`, `balance_mismatch`,
`anchor_mismatch`, `inventory_mismatch`, `guest_missing`, `orphan_guest` and
`guest_inventory_unavailable`. A missing order is counted separately from an
older decision, so a pair restored to before a funded order and a pair restored
to before a winning vote are both visible.

```sh
umask 077
factory --config /etc/esf/v2-reader.toml order v2 restore baseline > order-baseline.json
chmod 600 order-baseline.json
factory --config /etc/esf/v2-reader.toml order v2 restore check order-baseline.json --guests /run/esf-guests.json
```

Use the local library-preview reader configuration from [Monitor V2
orders](#monitor-v2-orders), not the V1 worker configuration whose
`[orders].v2_mode` is `disabled`. Both commands use a read-only desk. The
baseline and the `--guests` inventory must be regular, non-symlinked, owner-only
files (`chmod 600`); keep them outside both restored volumes. `restore check`
exits nonzero unless every anchor, balance, grant and owned guest matches or
already advanced beyond the baseline.

V2 is not deployed by this chart in this release. For V2 library data, quiesce
any library process that writes the journal before taking a restore baseline;
the chart refuses a non-disabled `v2Mode`, so do not try to deploy a V2 worker
during restore:

1. Stop the V1 order workers and any library process that writes V2 journal
   records. Do not admit new V2 work while the store is being snapshotted.
2. Take matching snapshots of the data and audit volumes together, plus
   Temporal state, configuration and keys. Capture the restore baseline from
   the fenced state and keep it outside the snapshots.
3. Restore both volumes to the same point. Do not mix a data volume with an
   audit volume from another time.
4. Run the restore check. Mismatched anchors, a missing order or an older
   decision block admission. Reconcile balances, grants and owned guests; keep
   every mismatched order on hold. Do not reset or reapply a granted authority.
5. Recreate the V1 pods after rotating staged credentials. Verify the image,
   policy, permissions, queue names and current human grants before resuming.
   Revalidate any human authority before reopening admission.

Disabling the pods leaves repository enrollment in force. Preserve that
enrollment in all direct worker configurations. On a reliability breach, halt
admission, revoke sessions, fence workers and cancel affected jobs; never feed
an active V2 order to a V1 worker.
