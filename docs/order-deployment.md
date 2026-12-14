# Deploy protected work order workers

Work order workers are disabled by default. V1 workers stay off during shadow
planning; V2 adds a separate, opt-in activation matrix. For a protected
project, the [Helm chart](../deploy/helm/esf) can run one coordinator and one
execution worker. Each has a separate service account, configuration Secret,
staged credentials and NetworkPolicy. Both use the image digest and resource
settings under `factory`. Neither worker receives the direct worker's storage,
agents or delivery Secrets.

The default chart values keep V2 inactive even when the V1 order workers run:
`orders.v2Mode: disabled` and no V2 configuration in the mounted TOMLs. An
existing installation upgrades without new claims, credentials or queues.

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
(`ValidateV2Activation`, `ValidateV2Worker`). The final U15 integration calls
those checks from configuration validation and worker startup; the chart
performs the same checks at render time and records the row in
`esf.io/order-v2-*` annotations.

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
when `v2Mode` is not `disabled`.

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
    egress: []
  execution:
    configSecret: power-execution-config
    credentialSecret: power-execution-credentials
    observerClaim: power-observer
    projectionClaim: power-projections
    egress: []
    relayEgress: []
```

The three V2 queues must be distinct from each other, from the V1 base and
execution queues, and from `factory.taskQueue` and
`factory.lifecycle.taskQueue`. The chart refuses a collision, an unknown
activation mode, a V2 row with `orders.enabled: false`, an empty role claim, a
shared claim and a reused Secret. Set the same queue names in the mounted
TOMLs (`[orders].v2_queue`, `[orders].v2_execution_queue` and
`[orders].v2_verification_queue`); the chart cannot read the Secrets. Each
worker receives `ESF_EXPECT_V2_MODE` and the three `ESF_EXPECT_V2_*_QUEUE`
values so the final U15 worker wiring can refuse a mismatched mounted config
before registering a poller.

Empty egress lists allow only cluster DNS. For each role, add only required
TCP destinations using entries such as `{cidr: 192.0.2.10/32, ports: [7233]}`.
Both workers need Temporal. Execution also needs the approved Cube data-plane
endpoints; trial relay destinations belong in `relayEgress`, never in
`execution.egress` or `coordinator.egress`. Execution must not receive a
source origin: the trusted staging service is the only component that fetches
pinned sources and it writes the approved projections consumed read-only at
`/var/lib/esf/projections`. Verify enforcement by the site CNI and account for
any other policies selecting these pods.

## Separate the worker authorities

Give each config Secret its own `factory.toml`. Set `[orders].mode` to
`protected`, `[orders].queue` to the V1 base queue and `[orders].v2_mode` and
the three V2 queue names to the values above. Keep every queue separate from
the direct and lifecycle queues. Disable lifecycle, forge publication, the
GitHub delivery adapter and ordinary evidence signing in both configs. Use
writable temporary storage under `/tmp` for local runtime scratch.

Point `[orders].policy_file` and `public_key` to files staged under
`/etc/esf/credentials`. Both roles need the same policy and journal
verification key. The credential init container stages regular owner-only
files from that role's Secret, up to 64 KiB each and 1 MiB total.

| Worker | Additional access |
| --- | --- |
| Coordinator | Journal signing key under `[orders].key_file`, write access to order state and checkpoints, the private gateway command socket (read-only mount `/run/esf-command`), the proof service socket (`/run/esf-proof`) and the read-only permission snapshot (`/run/esf-permission`). |
| Execution | Cube data-plane access, read-only source projections, the observer socket (`/run/esf-observer`, read-only) and scoped guest operations. Leave `key_file` and `permission_token_file` empty. |
| Verification | The verification queue and read-only proof access. It neither signs journal transitions nor holds the coordinator's permission token. The chart validates and annotates the verification queue today; it starts the independent verifier worker only when that role is integrated with the qualification pipeline. |
| Staging (outside this chart) | The only role allowed to fetch pinned source revisions. It publishes approved projections and shares no worker credential or writable order volume. |
| Creation adapter (outside this chart) | The only role allowed to request a new V2 guest. It obtains a single-use creation claim from coordinator admission; execution cannot create a guest, and a direct Cube `Create` without the claim is denied by `V2CreateGuard`. |

The chart enforces the surface it can see: the coordinator mounts no observer,
projection or guest capability; execution mounts no command, proof or
permission volume and no coordinator Secret; relay egress exists only on
execution; both per-role NetworkPolicies set `ingress: []`. Keep merge,
publication, deployment and human decision credentials out of both
configurations and Secrets. Protect the [decision CLI](order-cli.md)
separately. The operator must check the actual Secret contents and access
controls; a chart render is not proof of separation.

The chart starts the coordinator and execution workers. It does not start a
verification worker or the staging/creation services; those are separate
authorities at the site. The verification queue and its read-only proof mount
are reserved for the independent verifier that the U11/U15 integration adds.

The coordinator and execution workers use the `esf.io/order-v2-journal-signing`
annotation to make the signing split visible from `kubectl describe`. Execution
records `esf.io/order-v2-guest-create: "denied"` and
`esf.io/order-v2-source-fetch: "denied"`.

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
| `execution.observerClaim` | Provide an operator-approved, same-node volume containing only the live Unix socket. Configure the policy's `Runtime.SocketPath` under `/run/esf-observer`. Keep the observer signing key outside both pods. |
| `coordinator.commandClaim` | Provide the gateway command socket volume. Point the gateway process (`factory order v2 serve SOCKET`) at a socket under `/run/esf-command`; the volume is read-only in the coordinator. |
| `coordinator.proofClaim` | Provide the proof service socket volume and set the policy's `Approvals.ProofSocket` under `/run/esf-proof`. |
| `coordinator.permissionClaim` | Provide a read-only permission snapshot and set `[orders].permission_token_file` under `/run/esf-permission`. The coordinator rechecks current permissions for every counted decision; an unavailable authority denies. |
| `execution.projectionClaim` | Provide the staging service's approved source projections under `/var/lib/esf/projections`, read-only in execution. |

Execution mounts the data and audit roots read-only. Only the project's
`blobs`, `claims` and `isolation` subdirectories receive writable mounts.
The observer and projection volumes are read-only and exclusive to execution.
The command, proof and permission volumes are read-only and exclusive to the
coordinator. The chart provides no host path, privileged container or observer
service. Leave the workers disabled if the site cannot supply the sockets and
approved storage.

Before admission, verify the mounted permissions, file locking, durable
writes, observer identity, enforcement probes, queue isolation and separation
of credentials. Chart rendering cannot establish these properties.

## Monitor V2 orders

`V2Desk.HealthV2` returns a private record with counts and alert codes but no
order or subject identifiers, people, prompts, account names, leases, guest
IDs or raw evidence. The U15 completion wires it into the operator health
command; call it from an alert manager and alert on any code.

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
