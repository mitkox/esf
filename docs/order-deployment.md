# Deploy protected work order workers

Work order workers are disabled by default. Keep them off during shadow
planning. For a protected project, the [Helm chart](../deploy/helm/esf)
can run one coordinator and one execution worker. Each has a separate
service account, configuration Secret, staged credentials and NetworkPolicy.
Both use the image digest and resource settings under `factory`. Neither
worker receives the direct worker's storage, agents or delivery Secrets.

## Prepare one project

Use the following values as a starting point. Supply `factory.image.digest`
and the direct worker's settings separately, or set `factory.enabled: false`
for a release containing only order workers. Replace the example names
with existing resources in the release namespace.

```yaml
orders:
  enabled: true
  project: power
  taskQueue: factory-orders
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

Empty egress lists allow only cluster DNS. For each role, add only required
TCP destinations using entries such as `{cidr: 192.0.2.10/32, ports: [7233]}`.
Both workers need Temporal. Execution also needs the approved Cube control
and data endpoints and source access. Verify enforcement by the site CNI
and account for any other policies selecting these pods.

## Separate the worker authorities

Give each config Secret its own `factory.toml`. Set `[orders].mode` to
`protected`, `queue` to the same base queue in both configurations and
the policy's `Project` to `orders.project`. The coordinator polls the base
queue. Execution appends `-execution`. Keep both queues separate from the
direct and lifecycle queues. Disable lifecycle, forge publication, the
GitHub delivery adapter and ordinary evidence signing in both configs.
Use writable temporary storage under `/tmp` for local runtime scratch.

Point `[orders].policy_file` and `public_key` to files staged under
`/etc/esf/credentials`. Both roles need the same policy and journal
verification key. The credential init container stages regular owner-only
files from that role's Secret, up to 64 KiB each and 1 MiB total.

| Worker | Additional access |
| --- | --- |
| Coordinator | Journal signing key under `[orders].key_file` and write access to order state and checkpoints. |
| Execution | Cube access, read-only source access and the observer socket. Leave `key_file` and `permission_token_file` empty. |

Keep merge, publication, deployment and human decision credentials out of
both configurations and Secrets. Protect the [decision CLI](order-cli.md)
separately. The chart checks that the Secret and claim names differ. The
operator must check their actual contents and access controls.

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

Execution mounts the data and audit roots read-only. Only the project's
`blobs`, `claims` and `isolation` subdirectories receive writable mounts.
The observer volume is read-only and exclusive to execution. The chart
provides no host path, privileged container or observer service. Leave
workers disabled if the site cannot supply the socket and approved storage.

Before admission, verify the mounted permissions, file locking, durable
writes, observer identity, enforcement probes, queue isolation and separation
of credentials. Chart rendering cannot establish these properties.

## Drain and recover

Stop new admissions, drain active attempts and reconcile the Cube inventory.
Stop both deployments before taking matching snapshots of the data, audit
record, Temporal state, configuration and keys. Fence earlier workers and
compare restored journal heads with independent checkpoints in isolation.
Keep mismatched orders on hold. Recreate both pods after rotating staged
credentials. Verify the image, policy, permissions and current human grants
before resuming work. Disabling the pods leaves repository enrollment in
force. Preserve that enrollment in all direct worker configurations.
