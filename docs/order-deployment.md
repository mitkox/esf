# Deploy protected work order workers

Work order workers are disabled by default. V1 workers stay off during shadow
planning; V2 adds a separate, opt-in activation matrix. For a protected
project, the [Helm chart](../deploy/helm/esf) can run one coordinator, one
execution worker and, when V2 is active, one independent verification worker.
Each has a separate service account, configuration Secret, staged credentials
and NetworkPolicy. All three use the image digest and resource settings under
`factory`. None receives the direct worker's storage, agents or delivery
Secrets.

The default chart values keep V2 inactive even when the V1 order workers run:
`orders.v2Mode: disabled` and no V2 configuration in the mounted TOMLs. An
existing installation upgrades without new claims, credentials or queues: the
V1 execution worker keeps `orders.execution.observerClaim` mounted at
`/run/esf-observer` and its Cube/source egress.

## Activation matrix

V2 is selected only by `[orders].v2_mode`. An empty value means `disabled`, so
an installation without the new keys stays on V1.

| `v2_mode` | New V2 orders | Protected dispatch | Serves decisions, cleanup, reconciliation and exports |
| --- | --- | --- | --- |
| `disabled` | No | No | No |
| `shadow` | Yes, bounded planning on authorized inputs only | No | Yes |
| `protected` | Yes | Yes | Yes |
| `drain` | No | No | Yes |

`internal/factory/order_health.go` owns the matrix (`V2ActivationRowFor`,
`V2ActivationMatrix`), the queue split (`Config.V2Queues`) and the role checks
(`ValidateV2Activation`, `ValidateV2Worker`). `Config.Validate` and V2 worker
startup enforce them, so a bad activation, queue split or credential mix stops
before a poller registers. The chart performs the same checks at render time
and records the row in `esf.io/order-v2-*` annotations.

Use `shadow` for the first reviewable draft. Use `protected` only after the
site controls in [order-isolation.md](order-isolation.md),
[order-meter.md](order-meter.md), [order-access.md](order-access.md) and
[order-decisions.md](order-decisions.md) are exercised with the actual roles.
Switch to `drain` before maintenance, credential rotation or a restore. Never
start a V2 worker against V1 storage or an active V1 order.

## Prepare one project

Use the following values as a starting point. Supply `factory.image.digest`
and the direct worker's settings separately, or set `factory.enabled: false`
for a release containing only order workers. Replace the example names with
existing resources in the release namespace. The V2 claims are required only
when `v2Mode` is not `disabled`. For a V1 protected installation
(`v2Mode: disabled`) set `orders.execution.observerClaim` instead of the
coordinator and verification V2 claims; `orders.execution.observerClaim` is
rejected when V2 is active.

```yaml
orders:
  enabled: true
  v2Mode: protected
  project: power
  taskQueue: protected                 # [orders].queue; V1 execution appends -execution
  v2Queue: protected-v2                # [orders].v2_queue
  v2ExecutionQueue: protected-v2-execution # default: <v2Queue>-execution
  v2VerificationQueue: protected-v2-verification # default: <v2Queue>-verification
  nodeHostname: qualified-node
  dataClaim: power-orders
  auditClaim: power-checkpoints
  coordinator:
    configSecret: power-coordinator-config
    credentialSecret: power-coordinator-credentials
    commandClaim: power-command-socket
    proofClaim: power-proof-socket
    permissionClaim: power-permission
    observerClaim: power-observer
    projectionClaim: power-projections
    egress: []
    relayEgress: []
  execution:
    configSecret: power-execution-config
    credentialSecret: power-execution-credentials
    egress: []
  verification:
    configSecret: power-verification-config
    credentialSecret: power-verification-credentials
    projectionClaim: power-verifier-projections
    verifierClaim: power-verifier
    egress: []
```

The three V2 queues must be distinct from each other, from the V1 base and
execution queues, and from `factory.taskQueue` and
`factory.lifecycle.taskQueue`. The chart refuses a collision, an unknown
activation mode, a V2 row with `orders.enabled: false`, an empty role claim, a
shared claim and a reused Secret. `orders.v2Queue`, `orders.v2ExecutionQueue`
and `orders.v2VerificationQueue` may be left empty: the chart derives
`<taskQueue>-v2`, `<taskQueue>-v2-execution` and
`<taskQueue>-v2-verification`, and `Config.V2Queues` applies the same defaults
to empty `[orders].v2_queue`, `[orders].v2_execution_queue` and
`[orders].v2_verification_queue` fields. Explicit queue names override the
defaults; set the same queue names in the mounted TOMLs or leave both sides
empty. The chart cannot read the Secrets. Each worker receives
`ESF_EXPECT_V2_MODE` and the three `ESF_EXPECT_V2_*_QUEUE` values; V2 worker
startup refuses a mismatched mounted configuration before registering a
poller.

Empty egress lists allow only cluster DNS. For each role, add only required
TCP destinations using entries such as `{cidr: 192.0.2.10/32, ports: [7233]}`.
Every worker needs Temporal. A protected V1 installation (`orders.v2Mode:
disabled`) runs the V1 execution worker as the attempt host: it hosts Cube
guests, measures through the observer socket and clones enrolled sources, so
`orders.execution.observerClaim` is mounted read-only at `/run/esf-observer`
and `execution.egress` carries the Cube data-plane and source destinations.
In protected V2 mode the coordinator is the attempt host, so it needs the
approved Cube data-plane endpoints and the private trial relay; put those
destinations in `coordinator.relayEgress`, never in `coordinator.egress`. The
V2 execution role needs Temporal only and must not receive Cube, relay,
observer or source access. Neither V2 worker fetches a pinned source revision.
The protected attempt host reads approved material from local Git mirrors
registered in `[repositories].local_paths`, and the staging service (outside
this chart) is responsible for making those mirrors available. The chart's
`/var/lib/esf/projections` mount is reserved for that integration and is not
consumed by current code: register each approved mirror in
`[repositories].local_paths` (the path may be on that volume). Verify
enforcement by the site CNI and account for any other policies selecting these
pods.

## Separate the worker authorities

Give each config Secret its own `factory.toml`. Set `[orders].mode` to
`protected` for a V1 protected installation (`v2Mode: disabled`), or to
`disabled` for a V2-only installation; in a V2 installation set
`[orders].v2_mode` and leave the three `[orders].v2_*_queue` fields empty or
set them to match the chart. Set `[orders].queue` to the V1 base queue in
either case so empty V2 queue fields derive from it. Keep every queue separate
from the direct and lifecycle queues. Disable lifecycle, forge publication,
the GitHub delivery adapter and ordinary evidence signing in every worker
config. Use writable temporary storage under `/tmp` for local runtime scratch.

Point `[orders].policy_file` and `public_key` to files staged under
`/etc/esf/credentials`. Both roles need the same policy and journal
verification key. The credential init container stages regular owner-only
files from that role's Secret, up to 64 KiB each and 1 MiB total.

| Worker | Additional access |
| --- | --- |
| Coordinator | Journal signing key under `[orders].key_file`, write access to order state and checkpoints, the private gateway command socket (read-only mount `/run/esf-command`), the proof service socket (`/run/esf-proof`) and the read-only permission snapshot (`/run/esf-permission`). When V2 is active in protected mode it is also the attempt host: the observer socket (`/run/esf-observer`, read-only), approved material from local Git mirrors registered in `[repositories].local_paths`, Cube data-plane and private trial relay egress, and guest creation strictly through the single-use `V2CreateGuard` claim. The `/var/lib/esf/projections` mount is reserved for the staging integration and is not read by current code. A V1 coordinator does not mount the observer or V2 sockets. |
| Execution | A V1 protected installation (`orders.v2Mode: disabled`) runs the V1 execution worker: it hosts Cube guests, measures isolation and metering through the observer socket mounted read-only at `/run/esf-observer` from `orders.execution.observerClaim`, clones enrolled sources and needs Cube/source egress in `execution.egress`. When V2 is active, the V2 execution role registers only the per-attempt workflow: it holds no journal signing key, no observer or projection volume, no permission snapshot and no Cube data-plane, relay or source access. Leave `key_file` and `permission_token_file` empty. |
| Verification | The verification queue, read-only sealed candidate and audit volumes, a reserved read-only projection mount and its own read-only verifier inputs. It neither signs journal transitions, holds the coordinator's permission token, mounts the observer socket nor fetches sources. The chart renders this worker only when V2 is active. |
| Staging (outside this chart) | The only role allowed to fetch pinned source revisions. It populates the approved local Git mirrors that the attempt host reads through `[repositories].local_paths`; the chart's projection mount is reserved for it. It shares no worker credential or writable order volume. |
| Creation adapter | Runs inside the coordinator's attempt host; no separate creation service exists. It requests a new V2 guest only after admission records the effect and a single-use creation claim exists; a direct Cube `Create` without the claim is denied by `V2CreateGuard`. |

The chart enforces the surface it can see: in a V1 protected installation
(`orders.v2Mode: disabled`) the execution Deployment mounts
`orders.execution.observerClaim` at `/run/esf-observer` read-only and receives
the destinations configured in `execution.egress`, while the coordinator
mounts no V2 socket. With V2 active the coordinator mounts the observer and
approved projection volumes and is the only role with guest-host and
journal-signing capability; execution mounts no command, proof, permission,
observer or projection volume, gets no relay egress or coordinator Secret;
verification mounts no journal, command, proof, permission or observer surface
and no writable order volume; every per-role NetworkPolicy sets `ingress: []`.
The chart rejects `orders.execution.observerClaim` while V2 is active. Keep
merge, publication, deployment and human decision credentials out of all
worker configurations and Secrets. Protect the [decision CLI](order-cli.md)
separately. The operator must check the actual Secret contents and access
controls; a chart render is not proof of separation.

The chart starts the coordinator, execution and verification workers. It does
not start the staging service; that remains a separate site authority. There
is no separate V2 creation service: the creation adapter runs in-process in the
coordinator's attempt host and can only create a guest after admission records
a funded effect and the single-use guard claim exists.

The coordinator and execution workers use the `esf.io/order-v2-journal-signing`
annotation to make the signing split visible from `kubectl describe`. The
coordinator records `esf.io/order-v2-guest-ops: "host"` and
`esf.io/order-v2-guest-create: "guarded"`. Execution records
`esf.io/order-v2-guest-ops: "denied"`,
`esf.io/order-v2-guest-create: "denied"` and
`esf.io/order-v2-source-fetch: "denied"`.

### V2 attempt host role split

The protected V2 attempt host deliberately runs in the **coordinator**
process, not in the execution worker (N6). One `V2FlowRunAttempt` activity
claims the journal attempt, binds the packet, stages the approved material,
runs the pinned harness and settles the attempt, so claim, bind and settlement
are journal transitions under the coordinator's signing key. Moving the host
to the execution role would either hand that role journal authority or add a
second cross-queue callout and trusted boundary for no security gain.

The coordinator therefore carries the highest-trust V2 data-plane surface: the
single-use `V2CreateGuard` creation claim, the observer meter socket, and
read-only approved source material. Treat it as a trusted coordinator, not as
a low-privilege dispatcher. The V2 execution role hosts only the per-attempt
workflow: it polls its queue, delivers the attempt reference and activity
result, and has no journal key, no observer or projection mount, no
guest-creation capability and no Cube data-plane egress. A compromise of the
V2 execution worker cannot sign a journal transition, create a guest or read
approved source material. This split applies when V2 is active; a protected V1
installation (`orders.v2Mode: disabled`) keeps its V1 execution worker as the
attempt host with the observer socket and Cube/source egress described above.
The guard keeps even the coordinator from creating a guest outside a claimed,
funded effect.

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
| `coordinator.observerClaim` | V2 attempt host. Provide an operator-approved, same-node volume containing only the live Unix socket. Configure the policy's `Runtime.SocketPath` under `/run/esf-observer`. Required when `v2Mode` is not `disabled`. Keep the observer signing key outside every worker pod. |
| `execution.observerClaim` | V1 protected execution (`orders.v2Mode: disabled`). Provide an operator-approved, same-node volume containing only the live Unix socket, mounted read-only at `/run/esf-observer`; configure `Runtime.SocketPath` under `/run/esf-observer`. Keep the observer signing key outside every worker pod. |
| `coordinator.commandClaim` | Provide the gateway command socket volume. Point the gateway process (`factory order v2 serve SOCKET`) at a socket under `/run/esf-command`; the volume is read-only in the coordinator. |
| `coordinator.proofClaim` | Provide the proof service socket volume and set the policy's `Approvals.ProofSocket` under `/run/esf-proof`. |
| `coordinator.permissionClaim` | Provide a read-only permission snapshot and set `[orders].permission_token_file` under `/run/esf-permission`. The coordinator rechecks current permissions for every counted decision; an unavailable authority denies. |
| `coordinator.projectionClaim` | Reserved staging-integration volume, mounted read-only at `/var/lib/esf/projections` in the coordinator attempt host; current code does not read it. Register the approved local Git mirrors in `[repositories].local_paths` (they may live on this volume) so the attempt host can materialize approved material. |
| `verification.projectionClaim` | Reserved for the independent verifier's read-only approved projections at `/var/lib/esf/projections`; no verifier code reads it yet. |
| `verification.verifierClaim` | Provide the independent verifier's own read-only inputs and tooling under `/var/lib/esf/verifier`; keep expected results and fixture keys out of the worker configuration and logs. |

Execution mounts the data and audit roots read-only. Only the project's
`blobs`, `claims` and `isolation` subdirectories receive writable mounts.
The observer volume is read-only and exclusive to the attempt host: the V1
execution worker while `v2Mode` is `disabled`, or the V2 coordinator while V2
is active. The projection volumes are mounted read-only for the coordinator and
verification but are reserved: current code does not consume
`/var/lib/esf/projections`; approved material comes from local Git mirrors
registered in `[repositories].local_paths`. The command, proof and permission
volumes are read-only and exclusive to the coordinator. Verification mounts
the data and audit roots, the reserved projection volume and its verifier
inputs read-only; it has no writable order volume. The chart provides no host
path, privileged container or observer service. Leave the workers disabled if
the site cannot supply the sockets and approved storage.

Before admission, verify the mounted permissions, file locking, durable
writes, observer identity, enforcement probes, queue isolation and separation
of credentials. Chart rendering cannot establish these properties.

## Start the V2 workers

The chart starts `factory order worker coordinator` and
`factory order worker execution`. With `v2Mode: disabled` and
`[orders].mode = protected` they serve the V1 queues. When `v2Mode` is not
`disabled`, the same processes serve their V2 queues when `[orders].mode` is
enabled, or only the V2 queues when `[orders].mode` is `disabled`. The chart
mounts the V1 execution observer volume only when `v2Mode: disabled`; keep V1
attempts off a V2-enabled execution Deployment. The verification role uses its
own command and queue:

```sh
factory --config /etc/esf/verification.toml order v2 worker verification
```

`factory order v2 worker coordinator|execution` serves a V2 role without the
V1 worker, for a V2-only installation. Every V2 role checks its activation
queue, project, credential split and `ESF_EXPECT_V2_MODE` /
`ESF_EXPECT_V2_*_QUEUE` values before registering a poller, so a stale
Deployment or a mis-mounted configuration stops instead of consuming another
order's work. A V2 worker never feeds an active order to a V1 worker.

## Monitor V2 orders

`V2Desk.HealthV2` returns a private record with counts and alert codes but no
order or subject identifiers, people, prompts, account names, leases, guest
IDs or raw evidence. Run the health command from a trusted scheduler with a
read-only configuration:

```sh
factory --config /etc/esf/reader.toml order v2 health power-1 45m --authority-window 2h
factory --config /etc/esf/reader.toml order v2 health power-1 45m --guests /run/esf-guests.json
```

The command opens the V2 journal without the signing key, so it cannot act as
the coordinator. It exits nonzero when any alert remains; alert on the exit
status, timeout or missing output and route the codes below. `--guests` takes
a bounded JSON list of `{ "id": ..., "metadata": {...} }` records exported by
the provider; without it, a probe that holds guest claims reports
`guest_inventory_unavailable` instead of a clean result.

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
factory --config /etc/esf/coordinator.toml order v2 restore baseline > order-baseline.json
factory --config /etc/esf/coordinator.toml order v2 restore check order-baseline.json --guests /run/esf-guests.json
```

Both commands use a read-only desk. `restore check` exits nonzero unless every
anchor, balance, grant and owned guest matches or already advanced beyond the
baseline.

1. Set `[orders].v2_mode = drain`, stop new admissions, drain active attempts
   and reconcile the Cube inventory.
2. Stop both deployments. Take matching snapshots of the data and audit
   volumes together, plus Temporal state, configuration and keys. Capture the
   restore baseline from the fenced state and keep it outside the snapshots.
3. Restore both volumes to the same point. Do not mix a data volume with an
   audit volume from another time.
4. Run the restore check. Mismatched anchors, a missing order or an older
   decision block admission. Reconcile balances, grants and owned guests; keep
   every mismatched order on hold. Do not reset or reapply a granted authority.
5. Recreate both pods after rotating staged credentials. Verify the image,
   policy, permissions, queue names and current human grants before resuming.
   Revalidate authority before reopening admission.

Disabling the pods leaves repository enrollment in force. Preserve that
enrollment in all direct worker configurations. On a reliability breach, halt
admission, revoke sessions, fence workers and cancel affected jobs; never feed
an active V2 order to a V1 worker.
