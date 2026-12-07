# ESF v1.0.0-rc.3 Helm chart

This chart runs one factory worker. CubeSandbox 0.8.0, Temporal 1.32.2, and
PostgreSQL 18.7 are operator-managed dependencies. The chart deliberately has
no public UI or Service: the factory is driven by the `factory` CLI. If the
operator runs Temporal's UI, it provides workflow-state visibility; it does not
replace the removed console's evidence view.

Supply existing configuration Secrets and qualified image digests in
`values.yaml`. Set `factory.storage.existingClaim` to a local or block-backed
ReadWriteOnce claim, or set a storage class that provisions one. NFS and
RWX-backed storage are unsupported. The startup probe runs `factory doctor
--profile production --offline`; install the pinned agents on the optional
agent claim before starting the worker. The NetworkPolicy denies ingress and
permits only DNS plus the explicit egress CIDRs and ports you supply. Configure
the CNI to enforce NetworkPolicy and include Cube control/data, Temporal, and
OTLP destinations.

`factory.credentialSecret` is mounted only in a restricted init container. The
factory image copies projected Secret files into a memory-backed volume as
regular files with mode `0600`, inside an owner-only directory. The worker
mounts that directory read-only at `/etc/esf/credentials`; credential paths keep
their existing names. Staging rejects escaping symlinks, nonregular files,
files over 64 KiB, and totals over 1 MiB. Drain and recreate the pod when
rotating credentials; running pods retain their staged credential snapshot.

## Change lifecycle

The change lifecycle is **disabled by default** and this chart renders exactly
the single direct-run worker it always has while `factory.lifecycle.enabled` is
`false`. Enable it by:

1. setting `[lifecycle] enabled = true`, `[forge] enabled = true` and the
   connector, delivery, deploy, policy and evidence sections in the mounted
   `factory.toml` (see `internal/factory/example.toml` and the operator guide);
2. setting `factory.lifecycle.enabled: true` and
   `factory.lifecycle.taskQueue` to the same `[lifecycle] task_queue` value;
3. optionally mounting lifecycle-only credentials with
   `factory.lifecycle.credentialSecret`.

The two credential Secrets are independent. With only
`factory.credentialSecret` set, the chart renders only the private-credential
init container and volume; with only `factory.lifecycle.credentialSecret` set,
it renders only the lifecycle-credential init container and volume. Each init
container is never emitted without the volumes it mounts, so upgrading an
existing private-credential deployment does not add a crash-looping lifecycle
init container. `factory.lifecycle.credentialSecret` also requires
`factory.lifecycle.enabled = true`.

The chart refuses an empty lifecycle queue and a lifecycle queue equal to
`factory.taskQueue` (the direct-run queue recorded in the operator config), so a
release cannot silently mix the two workflows. The enabled Deployment carries
`esf.io/lifecycle-enabled: "true"` and `esf.io/lifecycle-task-queue` annotations
so the queue is visible from `kubectl describe`.

`factory.worker` starts the lifecycle poller on that queue **in the same pod**.
Do not add a second replica, a second Deployment, or a second storage claim: the
durable change store, evidence bundles and deployment receipts live under
`storage.data_dir` on the one RWO factory PVC, and two pods cannot share it.
The startup/readiness probes run `factory doctor --profile production
--offline`, which validates the enabled lifecycle section, rejects a lifecycle
queue equal to the factory queue, and fails closed when a configured credential
or evidence signing key is missing or not owner-only.

`factory.lifecycle.credentialSecret` is an optional second Secret staged by its
own restricted init container (same copy rules as `credentialSecret`) and
mounted read-only at `/etc/esf/lifecycle-credentials`. Point the lifecycle
config paths at that directory. The files are separate authorities and must not
be reused from another slot: the forge-write token, CI HMAC key, Teams bot and
ingress tokens, Teams card signing key, deploy token, evidence signing key and
public key ring are all distinct; the webhook HMAC key and the read-only clone
credential stay separate from the merge and deploy credentials. The teams links
file is not secret material but is staged with the lifecycle credentials so one
directory feeds the Teams adapter.

While the lifecycle is enabled the deployment still creates no Service, no
Ingress and no public UI: intake arrives through the operator-mapped connector
endpoint, and the read-only console stays a separate `factory console` process.
The local fake-provider acceptance run is `scripts/factory-lifecycle-demo.sh`;
it proves factory plumbing only and is not production qualification.

## Upgrade and recovery

1. Stop new submissions, allow active runs to finish, and verify sandbox
   cleanup. Scale this chart's workloads to zero.
2. Take consistent snapshots of the factory PVC (and, when upgrading from a
   Machinist release you want to preserve, the console PVC) and the
   operator-managed Temporal/PostgreSQL state. Save configuration, payload
   keys, image digests, and the release inventory with the snapshot.
3. For an existing CubeSandbox Kubernetes installation upgrading from a CubeSandbox version before 0.7.2,
   follow the upstream node-drain procedure and acknowledge the host-network
   change with `hostNetworkChangeAck` before admitting ESF work.
4. Verify image digests and release provenance, update the chart values, then
   run `helm upgrade`. Recreate strategy keeps a single authoritative pod; do
   not use rolling or multiple replicas. Check probes, `factory doctor`,
   representative historical runs, and a disposable new run before resuming
   submissions.

### Upgrading from a Machinist deployment

ESF 0.6.2 removed the Machinist CLI, local control plane, web UI/console and
managed worker. Before upgrading a chart from an earlier version:

- remove the `console` section from your values file;
- before upgrading, stop the old console and export/snapshot its PVC (or
  `console.storage.existingClaim`); deleting that PVC is irreversible;
- delete any console Deployment or Secret that your installation manages
  outside this chart; `helm upgrade` removes resources created by earlier
  versions of the chart;
- on a host install, archive or delete the Machinist service user's state
  (normally `/home/machinist/.machinist`); it is not cluster state and the
  factory does not read it.

Rollback after a schema migration means scaling down, restoring the matching
PVC and Temporal snapshots, and reinstalling the matching earlier images
and chart. A binary downgrade against migrated state is unsupported. Perform a
restore drill in an isolated namespace and storage set before production use.

Production qualification needs the matching attested companion manifest,
including Kubernetes acceptance, restore, performance, and 24-hour soak
evidence. See [the release procedure](../../../docs/release-v1.0.0-rc.3.md).
