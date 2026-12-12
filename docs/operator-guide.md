# Operator Guide

Everything an operator needs to run, inspect, and extend the factory.

Before deployment, review [production readiness](production-readiness.md) for
validated behavior, deployment boundaries, and live acceptance checks.

The [rc.5 baseline](release-v1.0.0-rc.5.md) includes the change lifecycle.
It defaults off. Follow the [candidate upgrade and recovery steps](release-v1.0.0-rc.6.md)
before enabling it. For installations predating rc.1, remove obsolete settings
as described in the [rc.1 migration notes](release-v1.0.0-rc.1.md).

---

For multi-team planning and review of installable packages, see
[industrial work orders](industrial-work-orders.md). Enroll repositories on
all workers before enabling the protected queues. Attestation is terminal.

## 1. What the factory discovers and configures

The factory **consumes** an existing CubeSandbox installation. It never installs,
reconfigures, resets, or removes Cube components, and it never creates, mutates,
or deletes templates.

### How Cube is discovered

| Setting | How to find it | This host |
| --- | --- | --- |
| API endpoint | `GET /health` on the Cube API port | `http://127.0.0.1:4000` |
| Template | `cubemastercli tpl list`, pick a `READY` row | `tpl-your-ready-template` |
| Proxy node | data-plane host for `Host: <port>-<id>.cube.app` | `192.0.2.10` |
| Proxy port | `ss -tlnp` on the proxy node | `80` |
| Version | `/usr/local/services/cubetoolbox/VERSION.txt` | `v0.8.0-amd64` (existing host, candidate requires 0.9.0) |

```bash
# Confirm the endpoint first: the SDK's default is port 3000, which is NOT this
# deployment's port.
curl -s http://127.0.0.1:4000/health
cubemastercli tpl list
./bin/factory doctor
```

`factory doctor` validates configuration, proves the Cube API answers, proves the
configured template exists, confirms Temporal is reachable, lists the registered
harnesses, reports whether a configured service identity is usable, and prints
the forge-intake block (bind, TLS, HMAC secret, clone credential, source-adapter
state) and the lifecycle queue without revealing a secret. Run it before
anything else.

### Which template is used

The value in `cube.template_id`, overridable per run with `--sandbox-template`
(an operator-facing flag, not an API-client capability). The factory never
creates a template. If none suits, the production direction is a new, versioned
factory template (`factory-agent-base-v1`) — a deliberate deployment change, made
by the operator.

## 2. Starting Temporal

```bash
make temporal-up       # start and wait for health
make temporal-status   # containers + namespace
make temporal-down     # stop (the data volume is preserved)
make temporal-clean    # stop AND delete the data volume
```

| Endpoint | Value |
| --- | --- |
| gRPC | `127.0.0.1:7233` |
| UI | <http://127.0.0.1:8233> |
| Namespace | `default` |
| PostgreSQL | `127.0.0.1:5433` |

All ports bind to `127.0.0.1`. Temporal is never reachable off-host.

```bash
make temporal-hello    # proves gRPC + namespace + a workflow actually executing
```

## 3. Where factory state lives

| State | Location | Notes |
| --- | --- | --- |
| Workflow state | Temporal (Docker volume `factory-temporal-postgresql-data`) | Survives `make temporal-down` |
| **Artifacts / evidence** | `.factory/runs/<run-id>/` (configurable via `storage.data_dir`) | Survives sandbox destruction |
| **Change records** | `.factory/changes/<change-id>.json` and `.factory/changes/<change-id>.audit.jsonl` | Lifecycle state, lineage and the append-only change audit trail |
| Triage, approvals and receipts | `.factory/changes/triage/`, `specs/`, `approvals/`, `merge/`, `deploy/` | Risk decision, spec, approval and external-operation records |
| **Signed change evidence** | `.factory/changes/evidence/<change-id>.json` | Ed25519 bundle; verifies offline with the public key |
| Forge ingress audit | `.factory/forge/audit.jsonl` (rotated to `audit.jsonl.1` at 4 MiB) | Accepted and refused intake deliveries |
| Configuration | `factory.toml` (or `$FACTORY_CONFIG`) | Gitignored locally; `factory init` writes a template |
| Worker log | stdout, or `.factory/worker.log` when started by the demo script | |

## 4. Running a task

```bash
./bin/factory run \
  --repo https://github.com/your-org/your-repo \   # or --local-path /path/to/repo
  --rev <exact-revision> \
  --task "Change the greeting from hello to hello factory" \
  --agent opencode2 \
  --verification default
```

The CLI prints the run id, workflow id, harness, template, and — on completion —
the three outcomes plus the patch path:

```
FACTORY RESULT: SUCCEEDED
AGENT RESULT:   SUCCESS
VERIFICATION:   PASSED
CLEANUP:        PASSED

Patch:
.factory/runs/run-…/changes.patch
```

Useful flags:

| Flag | Purpose |
| --- | --- |
| `--local-path` | Use a repository that exists on the factory host (packed as a git bundle). Used by the acceptance fixture. |
| `--model` | Override the harness's default model. |
| `--sandbox-template` | Override the template for this run. |
| `--run-id` | Supply an explicit run id (makes submission idempotent). |
| `--wait=false` | Submit and return immediately. |
| `--agent-timeout` | Override the agent timeout. |
| `--scope` | Run under a tenancy scope; the scope's declared resources apply. |
| `--workspace` | Use a named pre-warmed workspace. |
| `--egress` | Run under a named network policy. |
| `--change` | Attach the run to a durable change (default: the run itself). |
| `--parent-run` | Record the run this one reworks. |
| `--review` | Pause for human review before finalizing. |

### Declarative resources and the review gate

A run may reference operator-declared resources instead of repeating settings:
`[workspaces]`, `[models]`, `[egress]`, `[budgets]` and `[scopes]` in
`factory.toml`. Resolution happens once, in validation, and the resolved set
plus its digest is recorded in `run.json`. Unknown names are rejected — a typo
fails loudly rather than running with no policy.

With `[review] enabled = true` (or `--review`), a run pauses after the gates
report:

```bash
./bin/factory status <run-id> --watch          # stream conditions until it pauses
./bin/factory review <run-id> --approve
./bin/factory review <run-id> --reject --note "use the formal greeting"
```

The sandbox is checkpointed while paused when the provider supports it (the
manifest records `suspend_result`), preview URLs are published when
`preview_ports` is set (`preview_result` records `SUCCESS`, `FAILED`, or
`SKIPPED`), and a timeout is recorded as `timeout` — the run then finishes
normally. A rejection does not rewrite the gate result: the factory result
stays `SUCCEEDED` if the gates passed, and the redacted review note becomes the
change's rework instruction while the change returns to `OPEN`.

### Changes (durable work items)

Every run belongs to a change. Without `--change`, the run is its own change.
With `--change`, rework activations accumulate lineage and spend:

```bash
./bin/factory get changes
./bin/factory describe change <change-id>
./bin/factory run --change <id> --parent-run <reviewed-run-id> ...   # rework
```

#### Change lifecycle

A change may exist before its first run. Intake, triage and spec review happen
before implementation, so the durable change can be stored with no activations
while its lifecycle is in a pre-activation state. An active or terminal state
with no activation is still refused: that would claim work that never ran.

The lifecycle record is authoritative for a change that has one. The legacy
`status` field remains the value derived from the latest run manifest, and
`DONE` keeps its original meaning — a human approved the patch. `DONE` is not a
lifecycle completion state.

| Class | States |
| --- | --- |
| Pre-activation | `INTAKE`, `TRIAGED`, `SPEC_REVIEW`, `READY` |
| Active | `IMPLEMENTING`, `VERIFYING`, `REVIEW`, `MERGE_READY`, `MERGING`, `MERGED`, `DEPLOYING`, `POST_DEPLOY_VERIFY` |
| Reconciling | `RECONCILING` |
| Successful terminal | `DEPLOYED`, `MERGED_NO_DEPLOY`, `ROLLED_BACK` |
| Recovery terminal | `ROLLBACK_FAILED`, `VERIFICATION_FAILED`, `NEEDS_HUMAN`, `BLOCKED`, `REJECTED`, `APPROVAL_EXPIRED`, `SUPERSEDED`, `ABANDONED`, `CANCELLED`, `FAILED` |

Terminal states do not move through the normal transition table. Reopening a
terminal change returns it to `READY`; superseding it records the replacement
change and revision and invalidates any approval that is still pending. Both
are audited operator actions: they require an actor and a reason, preserve the
prior state and reason, and append to the change's transition history. A
`SUPERSEDED` change is not reopenable; the superseding change is the live
record.

`factory get changes --json` and `factory describe change --json` include the
lifecycle record when present. The text output and every consumer that predates
the lifecycle keep reading the run-derived `status`. Lifecycle-disabled
operation is unchanged: `factory run`, `apply`, review timeout and legacy
`DONE` keep their existing semantics.

#### Change lifecycle workflow

The lifecycle workflow drives a change through its states and invokes the
existing verified run as a child. It is **disabled by default** and runs on its
own Temporal task queue and its own worker poller:

```toml
[lifecycle]
enabled             = false
task_queue          = "factory-lifecycle"   # must differ from temporal.task_queue
approval_timeout    = "24h"
ci_timeout          = "30m"
decision_poll_interval = "30s"              # bounds provider decision polling
deploy_timeout      = "30m"
max_rework_attempts = 3
dry_run             = false
```

`max_rework_attempts` is validated and recorded, but automated rework is not
implemented in this phase: a failed deterministic gate ends the change at
`VERIFICATION_FAILED` and an operator decides the recovery action.

While `enabled = false`, no lifecycle poller starts and the direct
`factory run` path is unchanged. When it is enabled, `factory worker` starts a
second poller on `lifecycle.task_queue`. The lifecycle workflow and its
activities are registered only on that queue; the run workflow and run
activities stay on `temporal.task_queue`, and neither worker executes the
other's work. `task_queue` equal to `temporal.task_queue` is a configuration
error.

A lifecycle workflow starts from a change in `READY`. It records the
implementation activation on the change, moves it to `IMPLEMENTING`, and runs
`SoftwareChangeWorkflow` as a child on the factory queue with the factory-wide
review gate disabled — the lifecycle's own verified decision is the acceptance
gate. A child whose mandatory gates fail ends `VERIFICATION_FAILED`; an
unavailable or inconsistent child record ends `NEEDS_HUMAN`. A passing child
moves through `VERIFYING` to `REVIEW`.

At `REVIEW` the workflow publishes the change's review surface before it waits
for anything: a draft branch and draft pull request (idempotent per change and
revision), the required status in `pending`, and an evidence comment naming the
exact artifact digest and the run-evidence digest available at publication.
When the forge adapter is configured, the pull request body carries the same
digests. The merge gate sets the required status to success only when every
gate condition holds, and it does so before the merge dispatch so branch
protection can require it. A lifecycle with no forge adapter keeps the
durable approval records and publishes nothing; because no provider-verified
decision surface is configured, a human-required tier cannot be approved and
ends `NEEDS_HUMAN` at the approval timer. Only a policy-permitted unattended
tier can continue without the forge surface.

When CI ingestion is configured, the workflow then waits for an authenticated
CI result on the exact head. A result for another commit is stale, a result
concluded as failure ends `VERIFICATION_FAILED`, and a pending or unavailable
CI surface that reaches `ci_timeout` ends `NEEDS_HUMAN` — a missing CI result is
never read as green. The decision wait then polls the provider surface on
`decision_poll_interval` through an activity and still applies only a durable,
digest-bound approval record. An approval that reaches `MERGE_READY` promotes
the draft pull request to ready-for-review and records the promotion, using the
adapter's `ReadyForReview` capability; a promotion failure ends `NEEDS_HUMAN`
rather than claiming a merge-ready change whose pull request the merge would
refuse.

At `REVIEW` the workflow does not trust a raw signal or the tier recorded
before implementation. Triage records a provisional tier; after the child
passes every gate the enforceable tier is recomputed from the captured patch.
A tier the policy permits to act unattended is approved by a
`system:risk-policy` transition that records the policy digest. Every other
tier waits for a current approval bound to the exact artifact digest, approved
head, spec hash and policy digest, or the approval timer.

An approval or rejection is a durable, single-use record made by a
provider-verified human with the policy's required repository permission. The
approval core writes it before the signal is sent, and the workflow applies it
only through an activity that re-checks it against the durable change and
triage records. The requester and the sponsor cannot approve their own change;
the sponsor is an operator-configured provider account identifier (a forge or
chat login), because a free-form owner label could not be compared with the
provider-verified actor. A configured sponsor that is not a provider account
identifier fails closed when an approval is evaluated.
A CLI actor, a service token, a bot account or an unverified actor cannot
satisfy a human-required tier. A later commit, spec or policy change, an
expiry, a withdrawal or a permission loss invalidates the record. A direct
Temporal signal without a record changes nothing. A cancellation still uses
the lifecycle action core; a bare action record can never approve or reject a
change.

An approval takes the change to `MERGE_READY`, not to completion. The workflow
then evaluates the merge gate from durable truth and a fresh provider read: the
enforceable risk tier and its policy digest, the current provider-verified
approvals, the captured artifact digest, the published pull request and its
exact head, the pull request's base branch and base revision, and the
provider's mergeability answer. A gate that does not hold stops the change in
the state its outcome names (`MERGE_READY`, `BLOCKED`, `NEEDS_HUMAN` or
`REVIEW` for rework) and never dispatches a merge.

When every gate condition holds, the required status is set to success through
the durable outbox and one merge operation is dispatched with a deterministic
operation id. The receipt is written before the provider call, so a lost or
ambiguous answer is reconciled by operation id instead of blindly retried. A
provider-verified merge records the merge commit and moves the change to
`MERGED`. A merge the lifecycle did not dispatch — including a provider
`PreExisting` receipt — is recorded as an external merge: deploy is blocked, a
revert is required, a failing status and audit entry are written, and the
change stops at `BLOCKED`. A definitive refusal returns the required status to
failure with the recorded reason rather than leaving the gate green.

With a deploy surface configured, the verified merge continues into the deploy
and rollback phase described below: the deploy dispatches the verified merge
commit, the factory observes the deployed revision and generation itself, and
only that observation completes `DEPLOYED`. The automatic deploy runs only
when the policy's `auto_deploy` list contains the change's enforced risk tier;
otherwise the change stops at `MERGED` and waits for the audited operator
`factory lifecycle deploy` action. With no deploy target configured, the change
stops at `MERGED` (an active, not terminal, state) and no signed bundle is
written.

An approval wait that exceeds `approval_timeout` is recorded as `NEEDS_HUMAN`,
never as approval. Cancelling the workflow records `CANCELLED` with what was
observed. A cancellation during the merge phase is reconciled with a
disconnected context before it is recorded: a verified merge becomes `MERGED`,
an observed external merge becomes `BLOCKED`, an unresolved in-flight operation
stays `RECONCILING`, and a cancellation with no external effect becomes
`CANCELLED`. The child run's sandbox cleanup path runs under the child
workflow, and the child's durable manifest remains the authoritative record of
the run.

A cancellation during a deploy or rollback is reconciled by the operation that
was actually in flight. A verified deployment is recorded and completes only
through its own verification; an unresolved deploy is `BLOCKED` for operator
reconciliation. A cancellation while the rollback runs reconciles the rollback
record by its own operation id, not the failed deploy id: a verified rollback
waits in `RECONCILING` for the linked revert or deploy block and then completes
`ROLLED_BACK`, a failed rollback records the `ROLLBACK_FAILED` incident with its
alert, and an unresolved rollback is `BLOCKED`.

`dry_run = true` records the merge operation the lifecycle intended to dispatch
— the gate decision, the operation receipt and the audit entry — and makes no
external mutation: no provider merge call, no required-status success and no
merge alert. The change stays at `MERGE_READY` with a dry-run receipt. Merging
therefore requires both `enabled = true` and `dry_run = false`. The same switch
applies to the deploy and rollback phase: a dry-run deployment records the
intended operation and dispatches nothing.

The signed merge executor is optional and disabled by default. When
`[forge.merge_executor] enabled = true` is configured, the first-party forge
adapter still publishes and still supplies the pre-merge candidate read the
gate verifies, while only the merge effect is delegated to the signed executor
endpoint. The endpoint is authenticated with the operator-held HMAC key file,
must use https unless it is an explicit loopback address, and is never retried
blindly: a lost answer is reconciled by the deterministic operation id. A
disabled section reads no key file and adds no external surface.

Action records live beside the change evidence:

```
.factory/changes/actions/<change-id>/<action-id>.json       durable action record
.factory/changes/actions/<change-id>/<action-id>.consumed   single-use marker
```

Approval and triage records live beside the change and its evidence:

```
.factory/changes/triage/<change-id>.json                    provisional/enforced tier, policy and spec digests
.factory/changes/specs/<change-id>/spec-v<N>-<digest>.json  versioned, deterministic spec artifact
.factory/changes/approvals/<change-id>/<approval-id>.json    durable approval record
.factory/changes/approvals/<change-id>/<approval-id>.consumed     single-use marker
.factory/changes/approvals/<change-id>/<approval-id>.invalidated  withdrawal/expiry/staleness marker
```

#### Risk policy and approvals

Risk is computed by the factory from operator configuration and the captured
patch. A forge label, a pull-request title, a payload field or the author is
never an input: the tier cannot be lowered from outside this policy.

The `[policies]` table is decoded by the configuration parser even while the
lifecycle is disabled, so a malformed table is still a startup error; only the
semantic validation and use of the policies are gated on the lifecycle being
enabled.

```toml
[policies.standard]
ceiling             = "low"                 # highest tier that may act unattended
approvals           = { low = 0, human-approval = 1, high = 2 }
auto_merge          = ["low"]               # tiers permitted to act without a human
auto_deploy         = []                    # tiers permitted to deploy unattended
docs_allowlist      = ["docs/", "*.md", "README.md"]
test_allowlist      = ["*_test.go", "tests/", "testdata/"]
always_human_paths  = ["handbook/"]         # added to the built-in always-human classes
required_permission = "write"
approval_lifetime   = "24h"

[policies.standard.work_types.docs]
tier = "low"

[policies.standard.work_types.feature]
tier          = "human-approval"
requires_spec = true

[policies.standard.scopes.default]
ceiling = "low"
```

`auto_deploy` is the deploy phase's autonomy list. After a verified merge, the
phase deploys automatically only when the change's enforced tier is listed in
`auto_deploy`; any other tier stops at `MERGED` and requires the audited
operator action `factory lifecycle deploy <change> --confirm`. A listed tier
above the ceiling is a configuration error. The list is empty in the shipped
example, so a new deployment deploys nothing unattended until the operator
names the tiers they trust.

The change selects a policy by name from its operator mapping
(`[forge.mapping].risk_policy`). Tiers are ordered `low`, `human-approval`,
`high`. `low` may take the unattended path only when the policy also lists it
and the tier is at or below the scope's ceiling. A per-scope ceiling may only
narrow the policy ceiling. An undeclared work type, a missing or invalid policy,
a path outside the docs/test allowlist, an unreadable or empty captured patch,
or a run whose verification did not pass all fail closed to a human decision.

CI and deploy configuration, authentication and identity, payments and billing,
migrations, the policy/approval code, the verification gates and the evidence
helpers are always `high`: they need a human even when every deterministic gate
passes. The list is built in; `always_human_paths` can add to it, never remove
from it. An always-human class wins over every allowlist: `*.md` in the docs
allowlist does not make `.github/README.md`, `deploy/README.md` or
`internal/identity/README.md` low risk, and an operator-declared class such as
`handbook/` keeps `handbook/security.md` high. An allowlist entry that
duplicates an always-human class is a configuration error because it could
never apply.

Feature and high-risk work get a versioned spec artifact under the durable
artifact root. Its content is deterministic from the work item identity, work
type, verification profile, policy name and policy digest, with acceptance
criteria derived from the configured gate ids and the policy rules. The spec
digest is recorded at triage; an approval for a tier that requires a spec must
bind that hash, so a changed spec invalidates the approval. When a change is
re-tiered after the gates to a tier that newly requires a spec (a maintenance
change whose captured patch touches `deploy/` or `.github/workflows/`, for
example), the post-gate evaluation writes a deterministic versioned spec for
the enforced tier and records its digest before an approval can bind it. The
post-gate artifact is derived only from the durable triage record, the captured
artifact digest, the approved head and the enforced decision: a retried
evaluation derives the same digest instead of minting a new version.

The policy that is in force is re-resolved when a decision or auto-approval is
applied. If an operator edits the named policy and the worker is restarted
before that approval is applied, the digest no longer matches the triage
snapshot, the approval is invalidated as stale, the refusal is recorded in the
change audit trail, and the change stays at `REVIEW`.

An approval record binds the verified human actor and account type, the
provider-verified repository permission, the decision, the artifact digest, the
approved head, the spec hash, the policy digest, the tier, the channel, the
decision time, the expiry, the deployment target and a nonce. It is single use:
the workflow consumes it once, and a replay applies nothing. A decision recorded
before its artifact exists is held as `early` and is never applied to a
different artifact. The nonce is generated by the approval core when the
provider adapter does not supply one and is stored with the record as evidence
of which request the provider answered; the apply path does not re-verify it,
because the durable record and the signal id are the authority.

At `REVIEW` the timer records `NEEDS_HUMAN`, never approval, and it appends a
`dead-man` entry to the change audit trail so the missing decision is visible.
An approval that has expired ends the wait at `APPROVAL_EXPIRED`. A decision
that was withdrawn, superseded, lost its permission, is bound to a stale
artifact or spec, or is refused for any other reason does not end the wait: it
stays at `REVIEW` until a current approval arrives or the timer ends it at
`NEEDS_HUMAN`. A rejection records `REJECTED` with the decision in the change
history. Applied, pending, refused and expired decisions are all recorded in
the change audit trail with their actor, digests, channel and outcome; accepted
approvals are re-checked for expiry, invalidation and current permission before
they count toward the required total.

The CLI is read-only for approvals:

```bash
./bin/factory describe change <change-id>
# Change, status, work type, risk policy (with digest), provisional and
# enforced tier, spec version/digest, patch path count, and every approval
# with its current/stale/expired/withdrawn state.

./bin/factory get changes
# One row per change with its work type, tier and approval state summary.
```

There is deliberately no `factory lifecycle approve` or `reject` command. A
human decision comes from the provider-verified forge or chat surface; the
console and the CLI can only read it.

#### Operator recovery actions

`factory lifecycle` is the authenticated action surface for work the lifecycle
workflow cannot finish on its own. It reuses the same durable action core as the
workflow: store transitions for reopen, supersede and abandon, and the lifecycle
activity set for merge, deploy, rollback and reconciliation. There is no second
authorization model.

Every mutating command requires `--confirm` and is refused while
`[lifecycle] enabled = false`. Before it acts, the command appends an
`ATTEMPTED` entry to the change's own audit trail
(`changes/<id>.audit.jsonl`); after it finishes it appends `SUCCESS` or `FAILED`
with the error. The actor is `--actor`, else `$FACTORY_ACTOR`, else the current
OS user. It is **local operating-system attribution, not authentication**: the
value is recorded in the audit entry's `actor` field with source `cli`, channel
`cli`, `verified: false` and `actor_verified: false`, and the provider-verified
`actor_id` field stays empty. A self-declared `--actor` or `$FACTORY_ACTOR` is
an operator label for the local audit trail; it cannot manufacture a verified
identity, and no new authentication system is involved.

| Command | What it does | Durable rule |
| --- | --- | --- |
| `factory lifecycle reopen <change> --reason <text> --confirm` | Returns a terminal change to `READY` as an audited operator transition. | Only a terminal, reopenable state. A superseded change is not reopened. |
| `factory lifecycle supersede <change> --by <change-or-rev> --reason <text> --confirm` | Marks a terminal change replaced and invalidates its pending approvals. | Only a terminal change that is not already superseded. |
| `factory lifecycle abandon <change> --reason <text> --confirm` | Closes a change that will not ship. | Never a merged or deployed change; cancel or roll back instead. |
| `factory lifecycle cancel <change> --reason <text> --confirm` | Cancels the change's Temporal workflow, which reconciles any in-flight merge or deploy before recording `CANCELLED`. | An active (non-terminal) change only. |
| `factory lifecycle merge <change> --confirm` | Evaluates the merge gate and dispatches the verified merge. | Requires `MERGE_READY` and a satisfied gate bound to the captured artifact and policy; refused when `dry_run = true`. |
| `factory lifecycle deploy <change> --confirm` | Starts a deployment or recovers signed evidence. | A new deployment requires `MERGED`, a verified merge and a rollback target. With evidence enabled, `DEPLOYED` and `MERGED_NO_DEPLOY` only retry signing and forge writeback. |
| `factory lifecycle retry-deploy <change> [--operation <id>] --confirm` | Reconciles the recorded operation before redispatch. Terminal recovery retries only evidence signing and configured forge writeback. | A new attempt requires proof that the target never applied the operation. Failed deployments require rollback. |
| `factory lifecycle rollback <change> [--operation <id>] --reason <text> --confirm` | Rolls a recorded failed deployment back to the prior revision. | Requires an active deploy state (`DEPLOYING`, `POST_DEPLOY_VERIFY` or `RECONCILING`). Uses the recorded deployment receipt and the target's rollback class. A forward-only migration is never restored automatically. |
| `factory lifecycle force-rollback <change> [--operation <id>] --reason <text> --confirm` | Rolls back a deployment whose operation was already verified (a deliberate operator rollback). | Same active deploy states as `rollback`. A `DEPLOYED` change is a completed deployment and a `ROLLBACK_FAILED` change is already an incident: neither can be force-rolled back. Restore the prior revision through the deploy target's own procedure and record the result as a new change, or reopen the change as a new audited activation. Still refuses a migration class that does not permit an automatic rollback. |
| `factory lifecycle reconcile <change> --kind <merge\|deploy\|rollback> --operation <id> --confirm` | Resolves an ambiguous external operation by its durable operation id and records the classified outcome. | Requires `RECONCILING` with `dry_run = false`. Recovery may redispatch the same operation or publish evidence. `--kind rollback` names the rollback operation id (not the failed deploy id) and records a verified rollback, the failed incident or the bounded unresolved outcome. |
| `factory lifecycle verify-evidence <change> [--public-key <path>]` | Resolves the change's signed bundle and verifies it offline with the configured public key ring. | Read-only; fails closed without a key. Prints the same verdict as `factory evidence verify`. |

With evidence enabled, `deploy` and `retry-deploy` on a `DEPLOYED` or
`MERGED_NO_DEPLOY` change recover only the signed bundle and configured forge
writeback. They use the current evidence configuration and retain the original
deployment. Check signing keys, prior verification keys and provider access
before retrying. In an active deployment, `retry-deploy` can finish a verified
receipt without redispatch. Resolve a linked rollback first.

Rollback accepts `--revert <commit>` or `--deploy-block <id>` to record the
linked revert or durable deploy block that a `ROLLED_BACK` completion requires;
without one, a verified rollback stays in rework and says so. The factory
validates the shape only: a lowercase commit sha and a bounded block id. It
cannot verify that the revert exists on the base branch or that the block id
names a durable provider block, so the record is labelled
`attestation: "operator-attested"` and the completion audit carries
`linked_completion_attestation: "operator-attested"`. It is never presented as
factory-verified. The rollback's restored revision, by contrast, is verified
from the factory's own target observation.

`factory describe changes <id>` prints the lifecycle state and stage, the
approval states, the merge, deploy and rollback receipts, the reconciling
operation, the dead-man derivation and the copyable actions valid in the current
state, followed by the change audit trail. `factory get changes` adds a
`DEAD-MAN` column.

Dead-man behavior is identical to the console: the signal is derived from the
durable `updated_at` and the configured bounds. A `REVIEW`/`MERGE_READY` wait
uses `[lifecycle] approval_timeout`, an in-flight `MERGING` uses 15 minutes, and
`DEPLOYING`, `POST_DEPLOY_VERIFY` and `RECONCILING` use
`[lifecycle] deploy_timeout`. An expired or stale-only approval at `REVIEW`
raises the signal immediately. The derivation is a finding, not a paging
delivery, and `describe` labels it that way.

Approvals stay on the provider-verified path. No command in this group can
approve or reject a change, and none creates an `ApprovalRecord`.

### CLI and scheduled intake

The CLI and scheduler normalize the work item, create the change at `INTAKE`, advance it through `TRIAGED` and `READY`, and
start `ChangeLifecycleWorkflow` on the lifecycle task queue. Intake is
**disabled by default**, and enabling it requires the lifecycle workflow, so the
direct `factory run` path is unchanged while either section is off.

```toml
[forge]
enabled = false

[forge.webhook]
source                          = "github"
bind                            = "127.0.0.1:8090"   # non-loopback requires tls = true
secret_file                     = "/etc/factory/forge/webhook.secret"
tls                             = false
replay_window                   = "5m"
max_body_bytes                  = 1048576
requests_per_minute             = 60
read_only_clone_credential_file = "/etc/factory/forge/git-clone.token"

[forge.mapping]
repository           = "https://github.com/acme/service"
base_branch          = "main"
revision             = "0123456789abcdef0123456789abcdef01234567"
harness              = "opencode2"
verification_profile = "default"
scope                = "default"
deploy_target        = "staging"
environment          = "staging"
risk_policy          = "default"
sponsor              = "platform-owner"

[forge.sources.github]
kind         = "github"
api_key_file = "/etc/factory/forge/api.token"
```

The payload describes a work item and never selects execution. A payload that
names a repository, revision, harness or executable is ignored and the operator
mapping wins, with the attempt recorded in the change audit detail and in the
forge ingress audit. A payload that names a base branch, environment, scope,
risk tier, gate or verification profile, deploy target or host path is refused
as a whole; the field names are recorded in the ingress audit. The sponsor is
the operator-configured owner recorded at intake — an accountability record,
never an approval. It must be a provider account identifier (a forge or chat
login, not an email address or display name): the approval path compares it
with the provider-verified actor to exclude self-approval, and a sponsor it
cannot compare fails closed. A scheduled or automation submission with no
configured sponsor fails closed. A provider channel also requires a provider-verified
requester: an unverified account starts no change even when the provider
reports write permission. The CLI and schedule channels are the explicit
operator exception.

The listener verifies `HMAC-SHA256` over
`<timestamp>.<delivery id>.<raw body>` with a bounded replay window in both
directions, a body cap enforced before decode, a per-source request rate and a
constant-time comparison. The timestamp and the `X-ESF-Delivery-ID` header are
inside the MAC, so replaying an old body with a refreshed timestamp or
presenting a genuine body under a rewritten delivery id fails. A replayed
provider delivery id is refused; a second distinct delivery of the same
work-item revision converges on the existing change. A delivery id recorded
without its intake record is a crash between the claim and the durable change:
the claim is released and the submission retried, so a provider retry is not
refused forever as a replay.

Every accepted or duplicated delivery and every refusal after the request-rate
gate (oversize body, missing header, bad timestamp or signature, invalid
payload, replay, actor refusal) is written to `.factory/forge/audit.jsonl`, and
an accepted submission is also written to the change's own audit trail. An
accepted submission whose ingress audit write fails is reported as retryable
rather than silently losing the entry. Two refusals are deliberately bounded:
a rate-limit refusal writes no audit line, and a method refusal writes one only
while the request-rate budget allows. The trail is size-bounded: when an entry
would push the current generation past 4 MiB, it rotates to `audit.jsonl.1`
(replacing the previous generation), so an unauthenticated rejection flood
cannot exhaust the disk while recent evidence is retained.

The HMAC key, the source API key and the read-only clone credential are read
through the shared owner-only secret reader. The clone credential is for private
repository preparation only; merge and deploy credentials are a different
authority, are not part of the connector's credential set, and are never staged
into a sandbox. The webhook TLS certificate and key are validated at startup
through the same shared loader the listener serves: the private key must be an
owner-only file and not a symlink, the pair must parse together, and the
certificate must be current.

Inspect the configuration without revealing a secret:

```bash
./bin/factory intake status
```

Submit from the CLI (there is deliberately no repository, revision, harness or
gate flag):

```bash
./bin/factory intake submit --work-item WI-42 --work-item-revision rev-7 \
  --title "Fix the flaky retry test" --body "The helper loops forever."

# Scheduled/automation intake records [forge.mapping].sponsor as the owner.
./bin/factory intake submit --scheduled --work-item nightly-deps \
  --work-item-revision 2026-12-07 --title "Nightly dependency refresh"
```

Signed webhook intake is excluded from 1.0.0. The GitHub adapter supports
delivery only. With no registered provider `forge.Source`, the webhook
listener refuses startup. CLI and scheduled intake use the operator source. The ingress, deduplication, actor-permission and sweep contracts
are already enforced by the connector, and `factory intake status` reports the
source-adapter state. The reconciliation sweep (`internal/forge.Sweeper`) lists
work items modified since a durable cursor minus a lookback. A transient
failure keeps the window open for the next sweep; a permanent refusal (invalid
payload, selector attempt, read-only or unverified actor, missing sponsor) is
recorded in the sweep result and audit entry but does not hold the cursor, so
one refused work item cannot stall reconciliation forever. The sweep is invoked
by a provider adapter/scheduler surface, not by a separate command.

Intake never reports a workflow it did not start. A duplicate delivery to a
running lifecycle workflow stays idempotent; if the deterministic lifecycle
workflow id already belongs to a closed execution while the change is `READY`,
intake records `FAILED` on the change and reports the failure instead of a
successful start.

### Forge and Teams delivery surfaces

The delivery adapters publish the lifecycle's review surface and read provider
facts back. All of them are **disabled by default**; a disabled section reads
no credential or key file and validates nothing. Enabling any adapter requires
both `[lifecycle] enabled = true` and `[forge] enabled = true`, because the
lifecycle is started by connector intake.

```toml
[forge.github]
enabled               = false
api_base_url          = "https://api.github.com"
token_file            = "/etc/factory/forge/api.token"   # absolute, owner-only, 0600
repository_permission = "write"
status_context        = "esf/change-lifecycle"
request_timeout       = "30s"
max_attempts          = 3
retry_base_backoff    = "1s"
retry_max_backoff     = "30s"
max_response_bytes    = 1048576

[forge.ci]
enabled          = false
provider         = "github-actions"
check_context    = "esf/verified"
signing_key_file = "/etc/factory/forge/ci-result.key"    # absolute, owner-only
max_clock_skew   = "5m"

[forge.outbox]
enabled        = false
max_attempts   = 5
base_backoff   = "1s"
max_backoff    = "1m"
drain_interval = "30s"       # scheduled retry of a failed status write
#                             zero selects the 30s default; negative is invalid

[chat.teams]
enabled                 = false
tenant_id               = "00000000-0000-0000-0000-000000000000"
app_id                  = "00000000-0000-0000-0000-000000000000"
endpoint                = "https://smba.trafficmanager.net/teams/"
credential_file         = "/etc/factory/teams/bot.token"       # absolute, owner-only
inbound_credential_file = "/etc/factory/teams/ingress.token"   # absolute, owner-only
signing_key_file        = "/etc/factory/teams/card.key"        # absolute, owner-only
links_file              = "/etc/factory/teams-links.json"      # absolute, owner-only
replay_window           = "5m"
card_expiry             = "1h"
conversation_id         = "19:example@thread.tacv2"
```

`forge.github.enabled` requires `forge.outbox.enabled`; the required status is
only ever written through the durable outbox. `forge.ci` requires
`forge.github` and a configured `check_context`. `chat.teams` requires
`forge.github`, because a Teams identity alone can never authorize a change: the
linked GitHub login's repository permission is always resolved through the forge
adapter. Credential files are absolute, owner-only, and must be distinct from
each other and from every scoped identity token; startup refuses a configuration
that reuses one.

`[forge.mapping] repository` is the clone URL repository preparation uses. The
forge adapter only ever sees the provider `owner/name` slug derived from it,
and startup cross-checks the URL's host against the `[forge.github]
api_base_url` endpoint. When the preparation path is not itself a provider URL
(a local mirror, for example), set `[forge] repository_slug = "owner/name"`;
when the mapped repository does parse as a provider URL the override must agree
with it:

```toml
[forge]
enabled = true
# Optional: explicit owner/name for a preparation path that is not a
# provider URL. Never a substitute for the clone URL.
repository_slug = "acme/service"
```

Publication builds the review commit on the host. The sandbox commit recorded
in the run manifest exists only inside the disposable clone, so the factory
fetches the captured baseline from the mapped remote and applies the stored
`changes.patch` in a temporary workspace. The run manifest records the patch
digest and the git tree object id at capture, before the patch is written
through the redactor; publication requires the applied tree object id to equal
the captured tree and the stored patch to hash to the capture-time digest. The
tree proof is by content-addressed object id, so a tree-identical change
publishes even when diff text would differ between hosts (index abbreviation,
binary encoding). A stored patch that contains a redaction marker, a capture
that redaction altered, a run without the capture-time proof, a tree or digest
mismatch, an unappliable patch, a moved review target or a refused push fails
closed into `NEEDS_HUMAN`; the redacted refusal reason is recorded on the
durable review target and no unredacted patch is stored. Publication then
creates a deterministic factory-authored commit, pushes the deterministic
review branch with `forge.github.token_file` as the forge-write credential, and
records the published head. The sandbox head is kept as `captured_head`
evidence, and approval, provider CI, status and merge bind to the published
head.
Publication is idempotent per change and revision: the same change and operator
revision converge on the same deterministic branch and commit, while a later
revision publishes a new review target and record. The worker host must have
`git` on `PATH`; publication runs git on the host, never in a sandbox.
The publication git child is isolated from the host configuration: inherited
`GIT_*` variables are dropped and `GIT_CONFIG_NOSYSTEM`,
`GIT_CONFIG_GLOBAL=/dev/null`, `HOME` and `XDG_CONFIG_HOME` are pinned into the
temporary workspace, so a global `url.insteadOf`, filter, diff driver or
credential helper cannot redirect the push or run a host command.

The draft pull request body and the evidence comment name the exact artifact
digest and the run-evidence digest available at publication; the final
signed-bundle digest is written back to the evidence block after signing
(ADR 0013), and a configured writeback failure fails completion, except for
the documented pre-publication `VERIFICATION_FAILED`/`CANCELLED` limit below
(no published change exists to update there; the signed bundle is still
recorded and the limit is audited). A failed
status writeback stays in the outbox and never changes factory truth, and the
lifecycle worker retries it on `[forge.outbox] drain_interval` (default 30s)
instead of waiting for the next publication. A lifecycle with no forge adapter
publishes nothing; a human-required tier then ends `NEEDS_HUMAN` at the
approval timer unless the policy permits the unattended path.

The Teams card lifetime is the adapter's configured `card_expiry`; the
lifecycle passes no expiry of its own. A recorded Teams decision that could not
be signaled is re-signaled when the ingress retries, so a transport failure
does not lose an accepted decision.

Provider reviews become authority only when the provider verifies a human
account and the forge adapter resolves the required repository permission; a
bot, a read-only collaborator, an unverified review, a review for another head,
a superseded decision and a comment are all refused. A Microsoft Teams decision
is verified by the Teams adapter for tenant and human identity and then resolved
against the forge permission; `repository_permission_verified` from Teams is
never trusted. Forge comments, labels and reactions are evidence only.
The inbound Teams surface uses `chat.Teams.VerifyAndRecordAction` with
`RecordChatDecision` in its callback. The activity checks the binding against
the durable triage record and resolves the linked login's repository permission.
The adapter consumes the card after successful recording. Retry the identical
action on a transient permission or signal failure within the card lifetime.
Each card allows one decision. A different actor or choice requires a new card.
When no separate Teams
ingress service is deployed, the operator can deliver one verified card action
with the CLI:

```bash
./bin/factory teams decision --change <change-id> --request ./teams-action.json
```

The request file carries the inbound credential, so keep it owner-only and
delete it after use. `--signal=false` records the durable decision only and
leaves the workflow's decision poll to apply it.

Provider-review refusals (bot, read-only, unverified, wrong head, superseded,
comment) are recorded in the change audit trail as `REFUSED` evidence,
idempotently per review and reason. A refused approval record is not re-applied
on every decision poll, so the audit trail does not accumulate duplicate
`REFUSED` entries.

CI results enter through the operator/CI surface, never an automatic provider
pull: the operator or CI job signs the result with `[forge.ci].signing_key_file`
and submits it with `factory ci ingest`; the lifecycle reads the stored record
back with `ReadCIResult` for the exact head. An unsigned, unattributable,
stale, wrong-provider, wrong-repository, wrong-check or conflicting result is
refused and stored nowhere.

```bash
./bin/factory ci ingest --change <change-id> --result-file ./ci-result.json
# or the explicit flags:
./bin/factory ci ingest --change <change-id> --provider github-actions \
  --run-id 12345 --commit <published-head> --conclusion success \
  --actor octocat --observed-at 2026-12-07T12:00:00Z --signature <hmac-hex>
```

The signature is HMAC-SHA256 over the canonical JSON result (provider,
repository, run id, commit, check context, conclusion, actor, actor kind and
observed time, in that order); `forge.SignCIResult` is the reference signer. The
lifecycle dispatches one verify-gated merge when the gate holds. With no deploy
target configured it stops at `MERGED`; when a deploy target is enabled it
continues into the deploy phase described below.

**Upgrade note.** The publication, CI-wait and promotion commands use the
Temporal workflow version gate `change-lifecycle-forge-delivery` (current
version 2). A lifecycle execution started before this change replays its
earlier path and publishes nothing; a new execution publishes. When upgrading a
running deployment, disable the lifecycle or let in-flight lifecycle workflows
drain before rolling the new binary — a mixed-version worker pool can replay a
new workflow task on a binary that does not have these commands and fail the
execution with a nondeterminism error. Do not enable forge delivery for a
change that started before the upgrade.

The merge-phase cancellation commands (`ReconcileMergeCancellation` and the
disconnected-context follow-ups) are likewise only emitted by a binary that
has this change. Drain in-flight lifecycle workflows before a mixed-version
rollout for the same reason. The dry-run path is selected by
`LifecycleWorkflowInput.dry_run`, which older executions do not carry, so it
adds no command to their replay.

### Deploy, rollback, and deployment receipts

Deploy is **off by default**. Every target lives under `[deploy.<name>]` with
`enabled = false` in the shipped example, and this change enables no target.
While deploy is disabled (or no target is configured at all) a verified merge
ends at `MERGED`, no deploy adapter is built and no deploy credential file is
read.

A target is the only authority that selects where a change ships. The forge
mapping's `deploy_target` and `environment` must name the same configured
target and environment; a payload can never select either. A target declares
one explicit completion class:

- `deployed-and-verified` — the target has a deploy step. The deploy runs after
  a verified merge, and the change completes `DEPLOYED` only when the factory's
  own status read observes the dispatched revision, a deployment generation
  that advanced past the recorded prior generation, and a healthy target.
- `merged-with-no-deploy-step` — the target has no deploy step. The change
  completes `MERGED_NO_DEPLOY` and is never dispatched to.
- `rolled-back` — recorded by the lifecycle after a verified rollback, not
  configured.

A target with a deploy step also declares a rollback class (`safe`,
`forward-only` or `unsafe`), the full HTTP surface, and explicit capabilities:

```toml
# [deploy.staging]
# enabled          = false
# environment      = "staging"
# completion_class = "deployed-and-verified"
# rollback_class   = "safe"
# # The operator records the current deployment before enabling the target.
# prior_revision   = "0123456789abcdef0123456789abcdef01234567"
# prior_generation = 41
# endpoint         = "https://deploy.example.com"
# deploy_path      = "/v1/deploy"
# status_path      = "/v1/status"
# rollback_path    = "/v1/rollback"
# token_file       = "/run/credentials/factory-worker.service/deploy.token"
# request_timeout  = "30s"
# max_attempts     = 3
# retry_base_backoff = "1s"
# retry_max_backoff  = "30s"
# max_response_bytes = 1048576
# poll_interval    = "2s"
# poll_timeout     = "2m"
# [deploy.staging.capabilities]
# idempotency_key          = true
# operation_status         = true
# post_deploy_verification = true
# rollback                 = true
```

Validation is fail-closed. An enabled target requires `[lifecycle].enabled`,
an absolute owner-only credential file, `https` unless the host is an explicit
loopback address without userinfo/query/fragment, valid paths, idempotency-key
acceptance, an operation-status query and an independent post-deploy
observation; a safe rollback class also requires the rollback capability. A
target with no deploy step must not configure an endpoint or credential. A
mapped target that is missing, disabled or bound to another environment is a
configuration error.

The deploy path writes a durable deployment receipt **before** dispatch under
`<data_dir>/changes/deploy/` (one record per change and deterministic operation
id). The receipt binds the target, environment, dispatched revision, artifact,
evidence and policy digests, approver, prior revision and generation, external
deploy id, observed revision/generation/health, rollback class, status, failure
class and timestamps. A 2xx answer is never success: only the factory's own
observation completes the deployment.

The automatic post-merge deploy observes the policy: it dispatches only when
the change's enforced risk tier is listed in `[policies.<name>].auto_deploy`.
Any other tier stops at `MERGED` with the reason recorded, and the audited
operator action is required:

```bash
./bin/factory lifecycle deploy <change-id> --confirm
```

Failure handling:

- The prior-deployment baseline is re-read under the per-target lock and must
  match the baseline the deploy phase prepared against. If another change
  deployed in between, the prepared operation is superseded: it is refused and
  never overwrites a deployment it did not name. The target's current-state
  read must also match that baseline; an unreadable or empty observation is
  **unverified**, never "no newer deployment", and the change ends `BLOCKED`.
- The deploy is refused before dispatch when no current prior deployment (the
  recorded receipt or the operator baseline) records the rollback target, when
  the merge evidence is missing or stale, when the target is not configured, or
  when the adapter lacks a required capability. The change ends `BLOCKED` with
  the typed failure class and no external call.
- A lost or ambiguous answer enters `RECONCILING` and is reconciled by
  operation id. A target with no record of the operation permits one bounded
  re-dispatch of the same id; anything else waits for operator reconciliation.
- A timeout or a target that stays pending is a bounded `BLOCKED` state with a
  recorded block; it is never `DEPLOYED`.
- A failed deploy with a `safe` class restores the recorded prior revision.
  The rollback is verified independently and the change stays in rework
  (`RECONCILING`) until a durable linked revert commit or deploy block is
  recorded; only then does it become `ROLLED_BACK`. The `factory lifecycle
  rollback` command records that link; the activity is `RecordDeploymentRevert`.
- A `forward-only` or `unsafe` migration is never auto-rolled back. It ends
  `NEEDS_HUMAN` (or `ROLLBACK_FAILED` when the rollback itself failed) with the
  migration outcome recorded. A failed rollback is an incident: it writes an
  alert audit entry, publishes a failing required status when a forge adapter is
  configured, and blocks completion.
- Deploys are single-flight per target through an owner-only advisory file lock
  that also serializes separate worker processes. A duplicate event or a worker
  restart resumes from the receipt and reconciles; it never dispatches a second
  effect. `dry_run = true` records the intended operation and receipt and makes
  no HTTP call.

Deploy never enables production and adds no promotion flow. Environment choice
is an operator decision; local conformance evidence is not production
qualification. The deploy credential is separate from the forge write, CI and
identity credentials, is read only through the shared owner-only reader, and is
seeded into the redactor so it cannot be persisted into evidence, a workflow
result or a log. Configuration validation enforces that separation: an enabled
deploy target's `token_file` must not reuse the forge webhook or clone
credential, the forge-write token, a CI or Teams credential, the evidence
signing key, another enabled deploy target's token file, or an identity token
file.

**Upgrade note.** The deploy phase is inserted after the verified merge and
gated with the Temporal workflow version `change-lifecycle-deploy` (version 3).
An execution that started before this change replays its merge-only path and
stops at `MERGED`. Disable the lifecycle or let in-flight lifecycle workflows
drain before rolling a mixed-version worker pool.

### Signed change evidence, verification, retention, and export

Every lifecycle completion can publish one signed, portable evidence bundle.
Evidence is **off by default** and requires the lifecycle:

```toml
[lifecycle]
enabled = true

[evidence]
enabled               = true
signing_key_file      = "/etc/esf/evidence-signing-key.pem"
key_ref               = "factory-evidence-2026-12"
public_key_files      = ["/etc/esf/evidence-public-keys.pem"]
verification_key_file = ""
retention_days        = 365
```

Generate the factory-held Ed25519 key once and keep it owner-only:

```bash
sudo install -d -m 0700 /etc/esf
sudo openssl genpkey -algorithm ed25519 -out /etc/esf/evidence-signing-key.pem
sudo chmod 600 /etc/esf/evidence-signing-key.pem
sudo openssl pkey -in /etc/esf/evidence-signing-key.pem -pubout \
  -out /etc/esf/evidence-public-keys.pem
sudo chmod 644 /etc/esf/evidence-public-keys.pem
```

The private key is read through the shared owner-only reader. It never enters a
sandbox, a workflow payload, a log line or a bundle, and this binary never
prints it. The worker refuses to start when `[evidence]` is enabled and the key
is missing, group/world-readable, a symlink, not PEM-encoded, or not Ed25519
PKCS#8. When a public-key ring is configured it must contain the signing key's
public half; that is the cross-check that the bundle will verify offline.

The bundle is written after the durable terminal transition at
`<storage.data_dir>/changes/evidence/<change-id>.json`, and its digest, path and
signing time are recorded on the change. It links:

- the change identity, work item, task hash, approved spec hash, captured
  artifact digest, baseline and result commits, and the enforced risk policy;
- deterministic gate commands and results and the authenticated CI results for
  the reviewed head;
- the provider-verified human approval records, the verified merge operation,
  and the deploy and rollback receipts with the factory's own observations;
- per-stage timestamps from `INTAKE` through the terminal state, explicit
  non-claims, and the post-redaction digests of the immutable attached records.

An approval auto-granted by policy, a service or CLI decision, an AI review and
a deploy adapter's 2xx are never represented as completion: the approvals
section carries only provider-verified human records, and a deploy record is
written only from the factory's independent observation. A missing key fails
the change at preflight (while it is still `READY`); an incomplete projection or
a failed bundle write fails the workflow instead of claiming completion. The
final digest is written back to the published pull request's evidence block.

**Evidence limit for pre-capture terminal states.** A change can reach a
terminal state before the post-gate artifacts exist: deterministic
verification can fail before `REVIEW`, or the workflow can be cancelled while
the implementation run is in flight. Those outcomes are `VERIFICATION_FAILED`
and `CANCELLED`. For them the factory does not fail the workflow after its
durable terminal transition. If a complete bundle can be built, it is signed
and recorded, and only the pull-request writeback is unavailable because no
review surface was published; that limit is recorded as a durable `PARTIAL`
evidence audit entry. If the capture is too incomplete to build a bundle, no
bundle is written and the durable audit records a `SKIPPED` evidence entry with
the reason. Neither entry claims a signed bundle, and every other terminal
state still requires its bundle or fails the workflow.

Verify a bundle offline, with no factory, Temporal, Cube or provider access:

```bash
./bin/factory evidence verify /var/lib/esf/factory/changes/evidence/chg-123.json \
  --public-key /etc/esf/evidence-public-keys.pem
# optionally recompute every attachment digest under the artifact root:
./bin/factory evidence verify /var/lib/esf/factory/changes/evidence/chg-123.json \
  --public-key /etc/esf/evidence-public-keys.pem --attachments /var/lib/esf/factory
```

`--public-key -` reads the ring from stdin. Verification fails closed on a
tampered field, a tampered attachment, an unknown signature version or an
unknown key. `verification_key_file` / `public_key_files` are the configured
keys the read-only console and `factory lifecycle verify-evidence <change>` use.
The standalone `factory evidence verify` command still requires an explicit
`--public-key`, deliberately: an auditor can verify on a host that has neither
the factory nor its configuration.

**Key backup, rotation, revocation.**

- Back up the private key offline (encrypted) or in the operator secret manager.
  The bundle is not a key backup.
- Rotation: generate a new key, give it a new `key_ref`, and point
  `signing_key_file` at it. Keep every old public key in `public_key_files`;
  each bundle records the key id that signed it, so verification selects the
  right key. The console reports which key verified a bundle.
- Revocation: remove the revoked public key from the ring and stop using its
  private key, then record the revocation in operator policy. Retiring a public
  key makes the bundles it signed fail as signed by an unknown key, so retire
  only after their retention period. Old signatures remain valid mathematically;
  revocation is a verifier-side trust decision.

**Retention and export.**

Retention is a preview/apply plan, never an automatic delete:

```bash
# List bundles older than the configured retention age with sizes.
./bin/factory retention preview --kind change-evidence

# Delete exactly the previewed bundles; the digest binds the plan.
./bin/factory retention apply --kind change-evidence \
  --plan-digest <digest-from-preview>
```

`--older-than-days` overrides the policy for one run. Apply rechecks every
candidate and refuses a changed file or a missing/stale digest. It deletes only
the signed bundle files; the change record and the per-run evidence stay under
their own retention. `factory retention preview` (without `--kind`) keeps the
older behavior of listing interrupted atomic-write temp files only.

`factory storage usage` reports `changes_bytes`, `evidence_bytes`,
`evidence_bundles` and `capture_bytes` (the `patch-capture.json` records)
separately so evidence growth is visible without a manual walk.

Export is operator-controlled: copy the signed bundle plus the files named in
its `attachments` list to the customer-owned store. The factory performs no
automatic export and no evidence deletion without the explicit apply above.
The console exposes a change's evidence summary (path, digest, signing key and
verification verdict) over the same read-only evidence store; an unverified
bundle is shown as unverified, never as valid.

**Non-claims and boundaries.**

- Local conformance is not production qualification. The bundle records what
  this factory observed; it is not an independent security attestation and its
  deployment section is the adapter's recorded observation, not a live health
  check.
- The v1 bundle requires the deployment receipt's revision to equal the
  provider's verified merge commit. The deploy phase dispatches that verified
  merge commit, so a provider that creates a new merge commit (a squash or
  rebase merge) is covered; a receipt that contradicts the merge record still
  fails the projection closed.
- A lifecycle with no deploy target stops at `MERGED`, which is not a terminal
  completion state and produces no bundle. A terminal success bundle requires a
  configured deploy target. A target with no deploy step completes
  `MERGED_NO_DEPLOY`, which is terminal and is bundled.
- The rc.5 staging run demonstrated a GitHub change and an offline-verified
  bundle with conformance and automatic approval. Repeat with a real task,
  verified human approval, authenticated CI and workload health on the candidate.
  Track Teams independently.
- Automatic workflow evidence applies only to changes started after it is enabled. The
  replayable `evidence_enabled` workflow input carries the decision, so an
  execution started while it was disabled replays its earlier completion
  commands. Operator recovery with `deploy` or `retry-deploy` uses the current
  evidence settings and can sign and write back without another deployment.
  Drain in-flight lifecycles before a mixed-version worker rollout,
  as with the other lifecycle version insertions.

### Enabling the lifecycle end to end (disabled-by-default rollout)

Everything above is off until an operator turns it on. The order matters
because each surface validates the one below it: the delivery adapters require
the lifecycle and forge intake, CI requires the forge adapter, Teams requires
the forge permission path, and evidence requires a terminal lifecycle.

1. **Write the policy before anything runs.** Add `[policies.<name>]` and the
   work types, then run `factory config validate`. A missing or invalid policy
   fails closed to a human decision; it never opens the unattended path.
2. **Provision the identity files.** Enable `[identity]` with absolute,
   owner-only operator, pipeline and read-only token files and a provider
   account identifier as `automation_sponsor`. Verify with
   `factory identity status`.
3. **Enable `[lifecycle]` with `dry_run = true`** and restart the worker. The
   lifecycle poller starts on its own task queue (`factory-lifecycle`), which
   must differ from `temporal.task_queue`. Run one CLI or schedule intake
   through triage, gates, approval and the dry-run merge before enabling a real
   merge.
4. **Configure forge intake and the mapping.** `[forge.webhook]`,
   `[forge.mapping]` and `[forge.sources]` supply the repository, revision,
   harness, verification profile, scope, deploy target, environment and risk
   policy. The CLI and schedule channels work with the operator source; the
   signed webhook additionally needs a provider *intake* source adapter, which
   this binary does not yet register.
5. **Configure forge delivery and the outbox.** `[forge.github]` requires
   `[forge.outbox]`. Configure the staging repository's branch protection to
   require the `[forge.github] status_context` and to allow the factory's merge
   for policy-permitted tiers before enabling a real merge. Run
   `factory intake status` and `factory doctor` and resolve every failure.
6. **Configure CI if the pipeline reports separately.** `[forge.ci]` requires
   `forge.github` and a `check_context`; sign each result with the configured
   key and submit it with `factory ci ingest`. A missing result at
   `[lifecycle] ci_timeout` ends `NEEDS_HUMAN`, never success.
7. **Configure Teams only after the forge permission path works.** Register the
   Teams app, record the tenant and app ids, write the owner-only links file
   that maps each Teams user to a GitHub login, and set the destination
   `conversation_id`. A Teams identity alone never approves: repository
   permission is resolved through the forge adapter.
8. **Record the deploy baseline before the first deploy.** For every target
   with a deploy step, set `prior_revision` and `prior_generation` to the
   current deployment, declare the completion and rollback classes and the
   adapter capabilities, and keep `enabled = false` until the merge path is
   proven. A deploy with no recorded rollback baseline is refused before
   dispatch.
9. **Provision the evidence key.** Generate the Ed25519 key, keep the private
   half owner-only, retain the public ring (including old keys), and enable
   `[evidence]`. A missing or unusable key fails the change at preflight while
   it is still `READY`.
10. **Prove the path in staging.** Run one low-risk change with the real
    provider writes and `dry_run = false` only after the dry-run change is
    recorded as intended. Verify the merge receipt, the deployment receipt,
    and `factory evidence verify <bundle> --public-key <path>`; then verify a
    high-risk change cannot merge without a provider-verified approval.
11. **Keep production separate.** Production deploy enablement and promotion
    are follow-up work with their own approval and baseline. Local conformance,
    the fake-adapter lifecycle acceptance and a staging run do not qualify a
    production deployment.

Restart the lifecycle worker after any configuration change; a mixed-version
worker pool across a workflow-command change is a nondeterminism failure, so
disable the lifecycle or drain in-flight executions before upgrading. The
lifecycle-disabled path (`factory run`, `apply`, review timeout and legacy
`DONE`) stays unchanged while any of these sections is off.

### Operator access to a live sandbox

`factory attach` and `factory preview` are **default closed**. Enable them with
`[sandbox] allow_attach = true` / `allow_preview = true`; every use is audited
in `audit/actions.jsonl`. Neither resumes a suspended sandbox implicitly.

```bash
./bin/factory attach <run-id> -- ls -la /workspace/repository
./bin/factory preview <run-id> --port 3000
```

### Result states

| State | Meaning |
| --- | --- |
| `SUCCEEDED` | Every mandatory gate passed, patch collection completed, and sandbox cleanup was verified |
| `AGENT_FAILED` | The agent exited non-zero or timed out |
| `VERIFICATION_FAILED` | The agent claimed success; a deterministic gate disagreed |
| `INFRASTRUCTURE_FAILED` | Infrastructure, patch collection, or cleanup failed |
| `INVALID_REQUEST` | Rejected by policy; no sandbox was created |
| `PAUSED` | Waiting on a human review gate; the run resumes or times out |
| `CANCELLED` | The workflow was cancelled |

## 5. Inspecting a run

```bash
./bin/factory status <run-id>          # manifest if finished, live query otherwise
./bin/factory status <run-id> --json
./bin/factory status <run-id> --watch  # stream condition transitions
./bin/factory describe run <run-id>    # manifest + conditions + inventory + audit
./bin/factory logs   <run-id>          # artifact listing + agent output tails
```

Artifact layout:

```
.factory/runs/<run-id>/
  task.json                 the request as accepted (+ task_hash)
  baseline.json             source, requested revision, resolved SHA, branch, status
  git-before.txt            what the agent started from
  changes.patch             THE DELIVERABLE
  patch-capture.json        captured patch digest + tree object id (pre-redaction proof)
  git-after.txt             post-run sha and status
  run.json                  the manifest
  cleanup.json              destroy outcome, verification, remaining sandboxes
  agent/{prompt.txt,stdout.log,stderr.log,result.json}
  hardening/egress-probe.json    what the sandbox could actually reach
  hardening/behavior.json        the behavior scan of the agent's output
  hardening/patch-scan.json      the behavior scan of the collected patch
  hardening/gate-integrity.json  whether the tree modified the gates it runs
  verification/{result.json,<gate>.stdout,<gate>.stderr}
```

Quick triage:

```bash
R=.factory/runs/<run-id>
jq '{factory_result,agent_result,verification_result,cleanup_result}' $R/run.json
jq '.steps[] | {id,exit_code,passed,error}' $R/verification/result.json
jq '.hardening' $R/run.json          # boundary, behavior, gates, alerts
cat $R/changes.patch
```

`factory status` prints the hardening record too, including an explicit
`not measured` / `not scanned` when a control is disabled, so a clean run is
distinguishable from an unmonitored one.

## 5b. Factory console (read-only dashboard)

`factory console` serves an embedded, read-only dashboard over the durable
evidence: overview, dispatch command composer, runs and patches, changes,
review queue, lifecycle/deploy/evidence views, security, operations and redacted
settings. It never submits a run, approves a review, cancels a workflow or
performs a lifecycle action. The lifecycle page renders each operator action as
a copyable CLI command (see the [console guide](console.md)).

```sh
make console-build
openssl rand -hex 32 > ~/.config/esf/console.token && chmod 600 ~/.config/esf/console.token
./bin/factory console --read-token-file ~/.config/esf/console.token \
  --tls-cert-file ~/.config/esf/tls/console.crt \
  --tls-key-file ~/.config/esf/tls/console.key
```

The listener is loopback-only by default; non-loopback binds require the read
token. Native TLS enforces a TLS 1.2 floor and HSTS, refuses a world-readable
key, and throttles repeated failed bearer attempts. A reverse proxy (nginx or
Tailscale serve/funnel) works too. See the [console guide](console.md).

## 6. Cancelling a run

```bash
./bin/factory cancel <run-id>          # stop one run
./bin/factory halt --harness opencode2 # dry run: list what would stop
./bin/factory halt --harness opencode2 --yes
./bin/factory halt --scope payments --yes
```

`halt` filters on the harness, scope and repository recorded in the run's
workflow memo, and is a **dry run** unless `--yes` is passed: stopping many runs
at once is a containment action with real cost.

Cancellation is durable: the workflow's cleanup runs from a **disconnected
context**, so the microVM is destroyed even though the workflow was cancelled.
This is covered by an integration test.

If the product command is unavailable, the workflow can still be cancelled
directly:

```bash
temporal workflow cancel --address 127.0.0.1:7233 \
  --namespace default --workflow-id factory-run-<run-id>
```

## 6a. Hardening: boundary, behavior, and containment

The factory measures the sandbox boundary instead of assuming it, scans agent
output for out-of-bounds behavior, and stops a run that crosses either line. See
[ADR 0007](adr/0007-defense-in-depth.md) for why each control exists.

```toml
[hardening]
# The factory refuses to start unless every egress policy denies public
# internet, or you acknowledge the risk here. Preparation runs inside the
# sandbox, so a setup phase usually needs a network path.
acknowledge_open_egress = true

# Measure, per run, what the sandbox can actually reach. Absent means enabled.
egress_probe = true
egress_canary_url = "https://example.com/"
metadata_probe_url = "http://169.254.169.254/latest/meta-data/"
require_non_root = false

# Scan agent output and quarantine a run that trips the threshold.
behavior_monitor = true
trip_severity = "HIGH"
# trip_rules_file = "/etc/factory/trip-rules.json"

allow_gate_self_modification = false

# alert_webhook_url = "https://hooks.example.org/esf"
# alert_webhook_token_file = "/run/credentials/factory-worker.service/alert-token"
alert_timeout = "5s"
```

Check the posture before running anything:

```bash
./bin/factory doctor        # prints the hardening posture and every warning
./bin/factory threats       # aggregate hardening evidence across runs
./bin/factory threats --json --limit 0
```

Terminal states that mean "stopped, not built":

| State | Meaning | Operator action |
| --- | --- | --- |
| `EGRESS_UNVERIFIED` | The sandbox reached the internet although the policy denied it, reached the cloud metadata endpoint, or ran as uid 0 under `require_non_root`. | Fix the template or the egress policy. Do not re-run until `factory doctor` is clean. |
| `QUARANTINED` | The behavior monitor found indicators of out-of-bounds activity. | Read `hardening/behavior.json`; treat the sandbox as compromised and rotate anything it could reach. |
| `GATE_TAMPERED` | The tree modified a build or test script that judges it. This can happen with no trace in the patch (`git update-index --assume-unchanged`, a committed tamper), which is why the check reads the tree. | Review the tree by hand; do not accept the gate result. |
| `BLOCKED` | The agent reported it could not satisfy the task. | Not a security event: fix the task or the missing prerequisite. |
| `REJECTED` | Every gate passed but a human reviewer rejected the change. | Rework with `factory run --change <id> --parent-run <run-id>`. |

The agent's stop signal is `blocked.json` in the factory metadata directory
(`/workspace/.factory/blocked.json`), containing `{"reason": "..."}` or plain
text. Document it in the task text you give an agent, so it knows the honest
exit exists.

## 7. How cleanup works

1. The sandbox ID is recorded as soon as it is created.
2. Cleanup is registered **before** creation, so every exit path is covered:
   success, agent failure, verification failure, timeout, cancellation.
3. `DestroySandbox` is retried up to 8 times with backoff — destroy is
   idempotent, and a leaked microVM is far more expensive than a retry.
4. After destroying, the activity **independently verifies** the sandbox is gone
   by listing live sandboxes, rather than trusting the destroy call.
5. The outcome is written to `cleanup.json` and to `run.json`.
6. The manifest is written **after** cleanup, so it always contains the result.

### Detecting leaked sandboxes

```bash
./bin/factory sandboxes
```

The command exits non-zero when any sandbox carries `origin=factory`. Every
factory sandbox is tagged with `origin`, `run_id`, `harness`, and `creator`, so a
leak is attributable to a specific run. The `sandbox_leaks_total` metric counts
them.

## 8. Rotating credentials

No Cube credential is required on this deployment (authentication is disabled).
If it is enabled:

```bash
# .env (gitignored) or the deployment environment
CUBE_API_KEY=<new-value>
```

Then restart the worker. `CUBE_API_KEY` is never logged — `cube.Config.String()`
renders it as `set(redacted)` — and is never written to any artifact.

For an agent provider credential, the factory supports two mechanisms:

| Mechanism | Config | Notes |
| --- | --- | --- |
| Environment allowlist | `pass_env = ["MY_TOKEN"]` | The variable is forwarded to the agent process only if its name is listed |
| Provisioned provider file | `provider_files = { "<sandbox path>" = "<host path>" }` | Opt-in. The file is copied into the sandbox so the agent can authenticate. |
| CubeEgress vault | `credential_mode = "cube_egress"`, `api_key_file = "..."` | Recommended. HTTPS header injection keeps the real key outside the microVM and applies runtime default-deny egress. |

Both are operator configuration. Neither is reachable from a request. When a
provider file is configured, its contents are also registered with the redactor,
so they cannot be persisted into evidence.

> The agent can read environment values and provisioned provider files.
> The `cube_egress` mode keeps those credentials in the proxy and requires
> CubeEgress and its CA in the selected template. Review both the selected
> egress policy's `allow_out` and `sandbox.runtime_allow_out`. The agent
> retains destinations from both lists after repository preparation. A
> mirror allowed for setup remains reachable at runtime. For model-only
> access, preinstall packages, leave both lists empty and verify the applied
> rules and CubeEgress audit log on the target.

To rotate a provisioned provider file, replace the host file and restart the
worker; the new contents are staged on the next run and re-registered with the
redactor.

To rotate a CubeEgress-managed key, update the worker's secret source and
restart the worker. Existing sandboxes retain their per-run policy until they
are destroyed; new runs receive the rotated value.

## 8a. Service identity and audit attribution

The lifecycle attributes every operator action to a verified actor and records
it durably. `[identity]` configures the scoped service credentials the identity
layer authenticates for the connector surfaces; the role boundaries are
enforced centrally. The local lifecycle CLI is attributed through the same
actor type but its source is `cli` and it is not token-authenticated, exactly
like the direct-run `factory review` path. The section is disabled by default. When it is disabled, no identity file is read
and the direct-run `factory review` path keeps its current local OS-actor
behavior.

```toml
[identity]
enabled              = true
operator_token_file  = "/etc/factory/identity/operator.token"
pipeline_token_file  = "/etc/factory/identity/pipeline.token"
read_only_token_file = "/etc/factory/identity/read-only.token"
automation_sponsor   = "platform-owner"
```

Generate each token and keep it in an owner-only regular file. The role comes
from the configuration slot, never from the file contents or a request:

```bash
install -d -m 700 /etc/factory/identity
openssl rand -hex 32 > /etc/factory/identity/operator.token
chmod 600 /etc/factory/identity/operator.token
```

A token file must be an absolute path, a regular file without symlinks, mode
`0600` (nothing readable by group or other), at least 32 characters from the
ASCII bearer token alphabet, and distinct from every other role's token. The
files are read through the same bounded, owner-only reader as the other
secrets; duplicate paths or duplicate values are rejected at startup.

| Role | May do | May not do |
| --- | --- | --- |
| `operator` | answer the direct-run review gate, submit, read, merge, deploy, roll back, cancel, reopen, supersede, reconcile | satisfy a human-required lifecycle approval |
| `pipeline` | submit, read the work it submitted | answer any review or approval gate, act on another principal's change |
| `read-only` | read lifecycle state and evidence | submit or mutate anything |

A lifecycle approval is a provider-verified forge or Teams decision. No service
token, including the operator token, can satisfy a human-required tier, and
there is deliberately no lifecycle `approve` or `reject` CLI command.

`automation_sponsor` is the owner recorded for scheduled and automation intake.
It is a recorded owner, never an approval, and enabling identity requires it.
It must be a provider account identifier, for the same reason
`[forge.mapping].sponsor` must be one.

Inspect the configuration without revealing a secret:

```bash
./bin/factory identity status
# Identity:
#   [ok]   operator   /etc/factory/identity/operator.token
#   [ok]   pipeline   /etc/factory/identity/pipeline.token
#   [ok]   read-only  /etc/factory/identity/read-only.token
#   [ok]   automation sponsor: platform-owner
```

`factory identity status` exits non-zero when an enabled section is incomplete.
`factory doctor` reports the same roles and fails closed when a configured file
is missing, unreadable, group-readable, too short, not a bearer token, or a
duplicate of another role.

Audit entries written by the identity-aware sink record the stable `actor_id`,
`actor_source` (`cli`, `forge`, `webhook`, `system`, `service`), the `verified`
flag, the delivery `channel`, the artifact and policy digests, and a
deterministic `action_id`. The legacy `actor` field keeps its best-effort
OS-attribution meaning, and audit lines written before this existed still read
back unchanged. Change-scoped entries for pre-activation work live beside the
change document at `<storage.data_dir>/changes/<change-id>.audit.jsonl`; every
write is redacted.

These credentials are control-plane material. They are never part of task
configuration, never added to `pass_env` or `provider_files`, and never staged
into a sandbox. Rotate a token by replacing its file and restarting the worker.

## 9. Adding a new agent harness

Add a block to `factory.toml` and restart the worker.

```toml
[harnesses.codex]
type        = "generic"
executable  = "codex"
args        = ["exec", "{{model_args}}", "--full-auto"]
model_flag  = "--model"
model       = "gpt-5.6-luna"
timeout     = "45m"
packages    = ["git"]
prompt_mode = "stdin_file"
pass_env    = ["OPENAI_API_KEY"]
```

| Field | Meaning |
| --- | --- |
| `type` | `opencode`, `pi`, `prime`, `claude`, `codex` (built-in safe adapters), or `generic` |
| `executable` | Operator-owned program name — never caller-supplied |
| `args` | Fixed argument vector. `{{model_args}}` expands to the model flag + model, or disappears |
| `model_flag` | The agent's model-selection flag |
| `packages` | Extra OS packages for this harness |
| `prompt_mode` | `stdin_file` (default, no interpolation) or `argv` |
| `pass_env` | Host variables allowed through to the agent. Nothing else passes |
| `binary` | Host path to a standalone binary to push into the sandbox |
| `catalog_cache` | Host path to a model catalog, staged to make model resolution offline |
| `provider_files` | In-sandbox path → host path, staged for agent authentication |

Notes:

- `{{model_args}}` is required to appear **after** the subcommand for CLIs like
  `opencode2 run --model X`. A fixed insertion point cannot express both shapes.
- The factory installs `sandbox.base_packages` (default `git`,
  `ca-certificates`) in every sandbox regardless of harness, because repository
  preparation needs them.
- The harness is selected by **name** (`--agent codex`). A request cannot name an
  executable.
- Dynamic placeholders must be complete argv elements and are rejected inside
  a shell `-c` program. Use `{{model_args}}` for model selection.

Verify with `./bin/factory doctor`, which lists registered harnesses.

For the Prime harness (standalone Rust runtime, full operator contract and
evidence mapping), see [harness-prime](harness-prime.md).

## 10. Adding a verification profile

```toml
[verification.strict]
name = "strict"

[[verification.strict.steps]]
id          = "fmt"
argv        = ["gofmt", "-l", "."]
mandatory   = true
timeout     = "2m"

[[verification.strict.steps]]
id          = "build"
argv        = ["./build.sh"]
mandatory   = true
timeout     = "10m"

[[verification.strict.steps]]
id          = "unit-tests"
argv        = ["go", "test", "./..."]
mandatory   = true
timeout     = "20m"
dir         = "backend"      # relative to the repository root

[[verification.strict.steps]]
id          = "lint"
argv        = ["golangci-lint", "run"]
mandatory   = false          # advisory: recorded but does not gate
```

Rules:

- **Always a structured `argv`.** There is no shell-string form, by design.
- `mandatory` defaults to `true`. An opt-out gate is the surprising case.
- `dir` must be relative and must not contain `..`.
- The factory result is `PASSED` only when **every mandatory step exits zero**.
- Output is captured per gate and redacted before storage.

Run a profile with `--verification strict`.

## 10a. Sandbox environment setup

Some toolchains cannot be expressed as OS packages — a language runtime's
dependencies, for example. `sandbox.setup_script` is factory-owned shell code
that runs after `base_packages` and **before** the repository is cloned, so it
can prepare the image but cannot touch the checkout.

```toml
[sandbox]
base_packages = ["git", "ca-certificates", "python3-pip"]
setup_script = """
set -eu
export DEBIAN_FRONTEND=noninteractive
python3 -m pip install --break-system-packages -q setuptools pytest pydantic PyYAML jsonschema
echo sandbox-setup-ok
"""
```

It is OPERATOR configuration and must never contain task-derived text. Anything
that needs the checkout (such as `pip install -e .` for a src-layout Python
project) belongs in a verification gate, which runs after the clone.

## 10b. Verification that mutates the working tree

The deliverable patch is captured **immediately after the agent runs** and
before any gate executes. If a gate rewrites a tracked file — a build step
regenerating a lockfile, for example — the factory does not fold that into the
patch. It records the drift separately and warns:

```
WARNING: a verification gate modified the working tree.
         The deliverable patch is captured BEFORE verification, so that
         change is not in changes.patch.
         Evidence: <run-id>/verification/post-verification.patch
```

The manifest carries `verification_mutated_tree` and `post_verification_patch`.
If a gate routinely mutates the tree, make it side-effect free or move the
mutation into the build step — the factory will keep telling you.

## 11. Resource limits

Configured under `[limits]`:

| Setting | Default | Enforced |
| --- | --- | --- |
| `agent_timeout` | 30m | Agent command timeout and activity deadline |
| `verification_timeout` | 15m | Whole verification activity context, plus per-gate timeouts |
| `total_timeout` | 90m | Durable workflow timer for execution; cleanup runs afterwards |
| `sandbox_idle_timeout` | 60m | Cube idle timeout |

A runaway agent cannot consume unlimited resources: it is bounded by the agent
timeout, the activity timeout, and the sandbox idle TTL independently.

## 12. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `ERR_PROXY_CONNECTION_FAILED` / connection refused on `:4000` | Wrong Cube port, or Cube not running | `curl http://127.0.0.1:4000/health`; check `systemctl status cube-sandbox-cube-api` |
| `template not found` | Template id changed or was deleted | `cubemastercli tpl list`; update `cube.template_id` |
| `template is required` | `cube.template_id` unset | Set `CUBE_TEMPLATE_ID` or the config file |
| `git: command not found` during `repo.prepare` | `sandbox.base_packages` was emptied | Restore `["git", "ca-certificates"]` |
| Agent exits 1 with `Model unavailable` | The agent's provider is not authenticated inside the sandbox | Provision a credential (`pass_env` or `provider_files`); see §8 |
| `INFRASTRUCTURE_FAILED` at `cube.create` | Cube API unreachable or the template is not READY | `factory doctor` |
| `factory sandboxes` exits non-zero | A sandbox leaked | Inspect the `run_id` metadata and the run's `cleanup.json` |
| Worker idle, run never starts | Task queue mismatch, or no worker running | Compare `temporal.task_queue` in config with the worker log; `factory worker` |

## 13. Development commands

```bash
make build              # factory + discovery binaries into ./bin
make test               # unit tests (no Cube, no Temporal)
make lint               # gofmt, go vet, shellcheck
make verify             # lint + test + cube-smoke

make temporal-up        # Temporal + PostgreSQL + UI, loopback only
make temporal-status
make temporal-hello
make temporal-down

make cube-smoke         # prove the host can use the existing CubeSandbox
make cube-netprobe      # discover the deployment's egress behaviour
make cube-agent-spike   # prove a coding agent runs inside a microVM
make cube-sandboxes     # leak check

make integration-test   # Cube + Temporal integration suites
make factory-doctor
make factory-worker
make factory-run-demo   # the Phase 1 acceptance test
```
