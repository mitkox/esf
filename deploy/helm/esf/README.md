# ESF 1.0.0 Helm chart

By default this chart runs one factory worker. CubeSandbox 0.9.0, Temporal 1.32.3, and
PostgreSQL 19.0 are operator-managed dependencies. The chart deliberately has
no public UI or Service: the factory is driven by the `factory` CLI. If the
operator runs Temporal's UI, it provides workflow-state visibility; it does not
replace the removed console's evidence view.

Supply existing configuration Secrets and qualified image digests in
`values.yaml`. Set `factory.storage.existingClaim` to a local or block-backed
ReadWriteOnce claim, or set a storage class that provisions one. NFS and
RWX-backed storage are unsupported. The startup probe runs `factory doctor
--profile production --offline`. For OpenCode, set the mounted TOML's
`[harnesses.opencode2].binary_sha256` to the guest executable digest in
`dependencies.opencode.linux_amd64_binary_sha256`. Set `preinstalled = true`,
`credential_mode = "cube_egress"` and remove per-run package installs. A
worker volume cannot supply the guest executable. Measure it with
`factory agents verify` on the selected template. The NetworkPolicy denies ingress and
permits only DNS plus the explicit egress CIDRs and ports you supply. Configure
the CNI to enforce NetworkPolicy and include Cube control/data, Temporal, and
OTLP destinations. For publication include the approved Git HTTPS origin
and provider API. Keep the writable `/tmp` mount executable for the Git
credential helper.

`factory.credentialSecret` is mounted only in a restricted init container. The
factory image copies projected Secret files into a memory-backed volume as
regular files with mode `0600`, inside an owner-only directory. The worker
mounts that directory read-only at `/etc/esf/credentials`; credential paths keep
their existing names. Staging rejects escaping symlinks, nonregular files,
files over 64 KiB, and totals over 1 MiB. Drain and recreate the pod when
rotating credentials; running pods retain their staged credential snapshot.

## Protected work orders

Leave `orders.enabled` false for direct runs and lifecycle work. Enabling
orders adds separate coordinator and execution Deployments, service accounts
and egress policies. With `orders.v2Mode: disabled` (the default), the chart
renders the V1 pair exactly as before, including the V1 execution worker's
read-only `orders.execution.observerClaim` mount, and rejects unrelated V2
values. See [work order deployment](../../../docs/order-deployment.md) and the
host material in [`deploy/lab`](../../lab/README.md).

### V2 activation and the three worker roles

V2 is opt-in through `orders.v2Mode`: `disabled` (default), `shadow`,
`protected` or `drain`. The value must match `[orders].v2_mode` in the mounted
configuration. A non-disabled row renders exactly three order Deployments
(coordinator, execution and verification), each with one replica, `Recreate`
strategy, a single `nodeSelector` hostname, `automountServiceAccountToken:
false`, its own ServiceAccount and its own NetworkPolicy with `ingress: []`:

| Row | Accepts new orders | Protected dispatch | Serves decisions | Runtime meaning |
| --- | --- | --- | --- | --- |
| `disabled` | false | false | false | V1 coordinator and execution workers only |
| `shadow` | true | false | true | Planning/draft work only; no protected execution |
| `protected` | true | true | true | Authorized protected work, qualification and trials |
| `drain` | false | false | true | Refuses new work; serves decisions, cleanup, reconciliation and exports |

All three V2 Deployments run
`factory --config /etc/esf/factory.toml order v2 worker <role>` with
`ESF_EXPECT_V2_MODE`, `ESF_EXPECT_V2_QUEUE`,
`ESF_EXPECT_V2_EXECUTION_QUEUE`, `ESF_EXPECT_V2_VERIFICATION_QUEUE` and
`ESF_EXPECT_ORDER_PROJECT`; they do not set the V1 `ESF_EXPECT_ORDER_QUEUE`.
Their annotations expose `esf.io/order-v2-mode`, the activation matrix
(`accepts-new-orders`, `protected-dispatch`, `serves-decisions`),
`esf.io/order-v2-role`, the three V2 queue names, journal-signing ownership and
the verifier flag. V2 queues default to `<taskQueue>-v2`,
`<v2Queue>-execution` and `<v2Queue>-verification` (matching
`Config.V2Queues`) and are validated distinct from each other and from the V1,
factory and lifecycle queues.

The chart requires distinct config and credential Secrets for every active role
plus a distinct `orders.v2ProfileSecret`; it contains no proof key material and
requires `orders.proofKeyMode: dedicated` (the default). `legacy-read`, empty
or any other value fails the render. The operator policy pins the dedicated
proof key (`proof_key`/`ProofKey`, distinct from `ReadPublicKey`), selects
`proof_key_mode`/`ProofKeyMode: "dedicated"`, and names the socket in
`Approvals.ProofSocket`; the separate local proof service holds the proof
private key.

- **Coordinator**: mounts its config/credentials, journals data and audit
  read-write, the V2 operator profile (no operator/provider/coordinator/journal
  or gateway credentials; the optional bounded `trial.identity` lab test
  credential is the only exception) (staged owner-only from the read-only
  `v2-profile.json` Secret by a restricted init container, then mounted read-only
  at `/etc/esf/v2-profile.json`), its own observer claim and approved-source
  claim read-only, the verification input claim read-write and output staging
  claim read-only, and the shared `orders.hostSocketRoot` subdirectories
  `command`/`admission`/`trial` read-write and `proof` read-only. It holds the
  journal signing key and permission token; it never shares them with the
  other roles. Its `[orders]` config serves `v2_command_socket`,
  `v2_admission_socket` and the optional `v2_trial_socket`
  (`<hostSocketRoot>/trial/trial.sock`), and pins `v2_trial_relay` (an
  allowlisted `host:port` such as `relay.lab.example:7443`) into trial grants;
  `v2_trial_relay` must appear verbatim in the profile `trial.allow_out` and
  the relay `allowed_relays`.
- **Execution**: journal-free; mounts only its config/credentials and
  read-only data/audit roots for startup validation. It mounts no observer,
  profile, source, verification input/output or host socket root. A configured
  `orders.execution.observerClaim` is V1-only and is rejected when V2 is active;
  it remains required and mounted read-only for a V1 protected installation
  (`v2Mode: disabled`).
- **Verification**: mounts only its minimal `verification.configSecret`
  (`factory.toml`), its dedicated `verification.credentialSecret`
  (`v2-verification.json` role configuration plus its own Cube credentials,
  staged owner-only under the chart credential limits), the staged shared
  profile read-only, the digest-addressed input claim
  read-only at `/var/lib/esf/verification/input`, the separate output staging
  claim read-write at `/var/lib/esf/verification/output`, its own observer
  claim read-only, and the shared admission socket directory read-only. It
  mounts no journal data/audit, command/proof/trial socket, policy, model/
  harness or coordinator/execution Secret. The coordinator mounts the same
  input claim read-write and output claim read-only.

The `v2-profile.json` operator profile is the sole source of V2 program pins:
it contains no operator/provider/coordinator/journal or gateway credentials
(the optional bounded `trial.identity` lab test credential is the only
exception) and includes the guest-side trial browser/client pins
(`programs.trial_client`/`programs.trial_browser`), the approved `trial.md` pin
and the trial guest template contract (`trial.template`, timeout, outbound
allowlist, `trial.origin`, idle/session limits, digest-shaped
`trial.allowed_inputs`, fixtures, assignments and verification settings). The
outbound allowlist must contain the coordinator `v2_trial_relay` and the
profile `trial.origin` must be an allowlisted HTTPS origin in the relay config.
The profile may additionally carry the additive indOS guest-boundary fields:
the split guest-class allowlists (`trial.allow_out_qualification`,
`trial.allow_out_planning`, `trial.allow_out_execution`,
`trial.fixture_allow_out`), the optional bounded `trial.identity` lab test
identity, and the pinned slice environment manifest(s) under `environment`.
Those fields are validated at Cube host granularity and fail closed on partial
or shared-host configuration; profiles without them keep the legacy behavior.
No operator, provider, coordinator, journal or gateway credential belongs in
the profile.
That contract gives the lab trial relay a pinned guest runtime as well as the
gateway-hosted reviewer viewer. A restricted init container stages the profile
Secret owner-only before the coordinator and verification workers mount it
read-only.

`orders.hostSocketRoot` is required when V2 is active: an absolute canonical
same-node path such as `/run/esf-v2`, rendered as `hostPath` `Directory`
volumes. The operator pre-creates `command`, `proof`, `admission` and `trial`
as mode `0700` directories owned by the service UID 10001, with sockets mode
`0600` (the gateway operator socket is group-owned `0660` in its `0750`
directory). This layout is for the dedicated single-node lab host only; it is
not multi-node or HA material. The local gateway, proof service, read-only
console and trial relay run as host systemd services using the same root and
owner-only configuration. The gateway config names `trial_socket`
(`<root>/trial/trial.sock`), required `coordinator_public_key_file` (required
whenever `trial_socket` is set) and
`trial_relay_ca_file`, and hosts `/gateway/trial/viewer` plus the
`viewer.js`/`viewer.css` assets and `/gateway/trial/session`, `/stream`,
`/input` and `/end` routes; `factory order gateway trial begin|end` and
`factory order gateway trial relay` use the coordinator trial socket and the
strict relay config (`allowed_relays`, `allowed_origins`, TLS for non-loopback
listeners, `coordinator_trial_socket`, `coordinator_public_key_file`, optional
`limits` and `check_timeout_seconds`). See
[`deploy/lab/README.md`](../../lab/README.md) and
[`docs/order-deployment.md`](../../../docs/order-deployment.md) for the full
config examples and host socket layout.

Per-role NetworkPolicies deny all ingress and allow only DNS plus the explicit
`egress` CIDRs/ports for that role; `coordinator.relayEgress` is rendered only
on the coordinator. No order Service or Ingress is rendered. The chart cannot
verify Secret contents, effective permissions, storage/CNI enforcement or real
Temporal/Cube/program behavior: keep merge/deploy/release authority out of all
worker Secrets, and treat the mandatory real-path lab gates and a real
backup/restore rehearsal recorded by unit U11 as operator evidence recorded with
[docs/v2-lab-qualification.md](../../../docs/v2-lab-qualification.md) and
verified by `scripts/esf-v2-lab-qualification.sh --record`. `deploy/lab/backup.sh`
and `deploy/lab/restore-check.sh` provide bounded owner-only snapshots and a
dry-run restore check; the synthetic tests do not qualify the lab.

Run `sh deploy/helm/esf/tests/order-workers.sh` to lint and render the chart
with synthetic settings (default/V1 disabled, shadow/protected/drain, roles,
queues, Secrets/claims, mounts, policies and refusal cases). Real lab
qualification is separate: if any mandatory site gate is unproven or failed,
lab qualification is **not passed** and protected admission stays closed; the
template lists legitimate deferrals separately (full ESF 1.0 release
qualification, HA/multi-node, IEC audit/certification, Teams/enterprise IdP,
indOS product implementation/acceptance and V2 merge/deploy/release
automation), none of which a lab pass covers.

## Change lifecycle

The change lifecycle is **disabled by default**. With both optional features
disabled, the chart renders the single direct-run worker. To enable the lifecycle:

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

Set `factory.taskQueue` to the effective `[temporal] task_queue`. The chart passes
both queue names and the lifecycle switch to the worker pod. Before either
poller registers, the worker checks all three values against its configuration,
including environment overrides. The production doctor checks them too.
Update the configuration Secret before changing a queue or toggling the
lifecycle. A mismatch stops the new worker even if the Secret name is unchanged.

When the lifecycle is enabled, the chart refuses an empty lifecycle queue
or one equal to `factory.taskQueue`. The enabled Deployment carries
`esf.io/lifecycle-enabled: "true"` and `esf.io/lifecycle-task-queue` annotations
so the queue is visible from `kubectl describe`.

`factory worker` starts the lifecycle poller on that queue **in the same pod**.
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
For a V2 installation, drain/fence protected admission and stop the order
workers before snapshotting the data/audit volumes, Temporal state, config,
public keys and host service config with `deploy/lab/backup.sh`; run
`deploy/lab/restore-check.sh` against a copied data set with the admission gate
closed. The real lab backup/restore rehearsal is mandatory operator evidence in the
[v2-lab-qualification record](../../../docs/v2-lab-qualification.md); synthetic
fixture tests do not qualify the lab.

Production qualification needs the matching attested companion manifest,
including Kubernetes acceptance, restore, performance, and 24-hour soak
evidence. See [the release procedure](../../../docs/release-v1.0.0.md).
