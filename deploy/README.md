# Deploying ESF

This directory packages the factory worker for the two supported host
topologies. CubeSandbox, Temporal and PostgreSQL stay operator-managed
dependencies; the factory is a single-authority worker with a local durable
store.

| Artifact | Purpose |
| --- | --- |
| `factory-worker.service` | systemd unit for `factory worker` (direct runs). |
| `factory-worker.service.d/intake.conf` | opt-in drop-in that loads the optional host-side intake credential. |
| `factory-worker.service.d/lifecycle.conf` | opt-in drop-in that loads the change-lifecycle credential/key files and pins `LimitCORE=0`. |
| `factory-lifecycle-worker.service` | optional isolated lifecycle process; requires a lifecycle-specific config with its own direct-run queue. |
| `helm/esf/` | Helm chart for the single-worker Kubernetes deployment. |
| `images/`, `cube/`, `turn-executor/` | image and supporting deployment assets. |

## Host (systemd)

```bash
sudo install -m 0644 deploy/factory-worker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now factory-worker
```

The unit runs `factory worker --config /etc/factory/factory.toml` as the
`factory` user with `StateDirectory=factory`, `ProtectSystem=strict`,
`PrivateTmp`, `PrivateDevices`, `NoNewPrivileges`, a read-write path limited to
`/var/lib/factory`, and no host home or device access.

### The change lifecycle on one host

The lifecycle is **off by default**. With `[lifecycle] enabled = false` the
worker starts no lifecycle poller and `factory run`, `apply`, the direct-run
review gate and the legacy `DONE` meaning are unchanged.

Enabling `[lifecycle] enabled = true` makes the *same* `factory worker` process
start a second Temporal poller on `[lifecycle] task_queue`; the direct-run
workflow and activities stay on `[temporal] task_queue` and neither poller
executes the other's work. No unit change is required, and `lifecycle.task_queue`
must differ from `temporal.task_queue` (the worker refuses to start otherwise).

Install the opt-in credential drop-in and uncomment its `LoadCredential`
block only after provisioning every file it lists:

```bash
sudo install -d -m 0700 /etc/factory/secrets
# forge-webhook.secret, forge-write.token, ci-result.key, teams-bot.token,
# teams-ingress.token, teams-card.key, teams-links.json, deploy.token,
# evidence-signing-key.pem, evidence-public-keys.pem  (owner-only, 0600)
sudo install -m 0644 deploy/factory-worker.service.d/lifecycle.conf \
  /etc/systemd/system/factory-worker.service.d/
sudoedit /etc/systemd/system/factory-worker.service.d/lifecycle.conf  # uncomment LoadCredential
sudo systemctl daemon-reload && sudo systemctl restart factory-worker
```

Installing the drop-in without uncommenting the block only adds `LimitCORE=0`
(safe with the lifecycle off); the worker then fails closed at startup if
`[lifecycle] enabled = true` references files it cannot read.

systemd exposes each file at
`/run/credentials/factory-worker.service/<credential-id>`; that is the path the
lifecycle config must reference. `LoadCredential` fails the unit when a source
file is missing, so a partial provisioning is a start failure rather than a
silently credential-less lifecycle.

`factory-lifecycle-worker.service` is the isolated-process alternative. It runs
the same binary with `/etc/factory/factory-lifecycle.toml`, whose
`[temporal] task_queue` must be its own direct-run queue (for example
`factory-lifecycle-runs`) while `[lifecycle] task_queue` matches the queue
intake/CLI use. Both processes must share the same `storage.data_dir` on the
same host: the change store, evidence and deployment receipts are local files,
not a shared database. Do not run the isolated unit on another host. The default
single-process topology is simpler and is the one the Kubernetes chart uses.

### Credentials and keys

Every credential is a path in configuration; values are never configuration.
All files must be absolute, owner-only, regular files written through the
factory's bounded secret reader. The lifecycle surfaces deliberately use
distinct authorities:

| File | Authority | Never reuse for |
| --- | --- | --- |
| `forge-webhook.secret` | HMAC over the signed webhook body | any API token |
| `forge-api.token` | provider intake/source reads | merge or deploy |
| `git-clone.token` | read-only clone of a private repository | merge, deploy, intake |
| `forge-write.token` | publish branch/PR/status/comment and merge | intake, CI, Teams, deploy |
| `ci-result.key` | HMAC over CI results | webhook, Teams cards |
| `teams-bot.token` / `teams-ingress.token` | outbound bot / inbound ingress credentials | each other, forge |
| `teams-card.key` | HMAC over approval card actions | CI or webhook |
| `deploy.token` | scoped deploy/rollback target authority | forge, CI, identity |
| `evidence-signing-key.pem` | Ed25519 signing key (factory-held) | any transport credential |
| `evidence-public-keys.pem` | retained verification key ring | signing |

The evidence private key is backed up offline and rotated with a new
`key_ref`; keep every old public key in `public_key_files` for the retention
period. `factory evidence verify <bundle> --public-key <ring>` verifies offline.
The Teams app registration, tenant, linked GitHub login and the forge permission
that login must hold are operator configuration, not deployment credentials.

## Kubernetes (Helm)

```bash
helm install esf deploy/helm/esf -f values.yaml
```

The chart runs one factory worker with a `Recreate` strategy and a single
authoritative pod. It creates no Service or Ingress. Supply the operator
configuration and staged credentials as existing Secrets
(`factory.configSecret`, `factory.credentialSecret`), and set a qualified image
digest. The NetworkPolicy denies ingress and allows only DNS plus the explicit
egress CIDRs/ports.

The lifecycle stays disabled unless `factory.lifecycle.enabled: true` and the
mounted `factory.toml` sets `[lifecycle] enabled = true`; the chart fails closed
on an empty or equal `factory.lifecycle.taskQueue`. Optional lifecycle-only
credentials mount read-only at `/etc/esf/lifecycle-credentials` through
`factory.lifecycle.credentialSecret`. See
[`helm/esf/README.md`](helm/esf/README.md) for the full contract, upgrade and
restore notes.

## Acceptance and evidence

Run the existing Phase 1 acceptance (direct run, conformance agent, zero leaked
sandboxes):

```bash
FACTORY_AGENT=conformance ./scripts/factory-run-demo.sh
```

Run the lifecycle acceptance against the local CubeSandbox/Temporal stack:

```bash
./scripts/factory-lifecycle-demo.sh
```

The lifecycle demo builds its own `factory` binary into a unique state
directory, serves a local fake GitHub REST/GraphQL + git endpoint, a fake deploy
target and a fake Teams bot connector, and generates a lifecycle-enabled
configuration with a unique Temporal queue. It exercises the low-risk
auto-approved path to `DEPLOYED`, a human-approval change blocked until a signed
forge review, the Teams card matrix, approval expiry, lost-response
reconciliation, deploy failure and rollback, rollback failure, a forward-only
migration, a no-deploy-step target, offline bundle verification and the
lifecycle-disabled conformance path. It prints every change id and evidence
bundle path and fails if the final `factory sandboxes` count is not zero.
`--self-check` validates the fixtures, the generated configuration, the chart
rendering and the script syntax without starting a sandbox. Local conformance is
not production qualification.
