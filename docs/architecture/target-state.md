# Target State

The architecture the factory implements as of the forge-native change factory,
and the seams that keep speculative execution a later addition rather than a
redesign. Phase 2 is the forge-native change factory; speculative execution
remains a later quality and cost capability.

---

## 1. Shape

```
         Work item / CLI / signed webhook
                  cmd/factory
                       │
                       ▼
              Forge connector
          internal/forge (normalize)
                       │
                       ▼
        ChangeLifecycleWorkflow      ← factory-lifecycle queue
   internal/factory (states, policy, approvals)
                       │
                       ▼
        SoftwareChangeWorkflow        ← the existing verified run
              go.temporal.io/sdk/client
                       │
                       ▼
                Factory Worker
         internal/factory (activities)
                       │
       ┌───────────────┼───────────────┐
       ▼               ▼               ▼
  Repository       Agent            Verifier
   Provider        Harness
internal/repository  internal/agentharness  internal/verification
       │               │               │
       └───────────────┼───────────────┘
                       │
                       ▼
                Sandbox Provider
             internal/sandbox (interface)
                       │
                       ▼
                  CubeSandbox
          internal/sandbox/cube (SDK adapter)
                       │
                       ▼
                  isolated microVM
             ┌──────────────────────────┐
             │  Debian 12, own kernel   │
             │  /workspace/repository   │
             │  coding agent            │
             │  build + test tools      │
             └──────────────────────────┘
                       │
                       ▼
     Merge / deploy / rollback adapters
   internal/forge, internal/deploy (receipts)
                       │
                       ▼
   Signed change evidence bundle
   internal/evidence (canonical JSON + Ed25519)
```

Durable data, split by owner:

| Store | Holds | Survives |
| --- | --- | --- |
| Temporal | Lifecycle and run workflow state, retries, timers, history | Worker restart, host reboot |
| Factory artifact store (`internal/factoryartifacts`) | Patches, logs, verification evidence, manifests, change records, triage/spec, approvals, merge/deploy/rollback receipts, signed bundles | Sandbox destruction, process restart |
| CubeSandbox | Nothing durable the factory depends on | — |

**The Cube microVM remains ephemeral.** No artifact the factory needs is stored
only inside a sandbox. The factory's own records are authoritative for merge,
deploy and rollback; a provider response is reconciled against a receipt, not
trusted as the record.

## 2. Package boundaries

| Package | Responsibility | Must not |
| --- | --- | --- |
| `internal/sandbox` | Sandbox lifecycle abstraction, `argv` quoting, fake provider | Import Cube types |
| `internal/sandbox/cube` | Cube SDK adapter, config, error classification | Expose SDK types past its boundary |
| `internal/agentharness` | Harness registry, provisioning, invocation, output capture | Decide policy, know about Temporal |
| `internal/repository` | Repository policy, acquisition into a sandbox, diff extraction | Execute on the host |
| `internal/verification` | Structured-argv gates, pass/fail from exit codes only | Accept a shell string |
| `internal/factoryartifacts` | Durable byte storage with path validation | Know about runs, states or manifests |
| `internal/console` | Read-only HTTP/JSON views and the embedded SPA | Mutate a run, change, approval or configuration |
| `internal/forge` | Work-item connector, GitHub reference adapter, CI ingester, status outbox, merge executor | Perform a deploy or decide approval authority |
| `internal/chat` | Microsoft Teams signed-card approval adapter | Resolve repository permission itself |
| `internal/deploy` | Deploy contract and generic HTTP adapter; observed revision/generation | Treat a 2xx as deployment success |
| `internal/evidence` | Canonical signed bundle and offline verification | Import policy or factory state |
| `internal/factory` | Policy, run identity, lifecycle state machine, workflows, activities, CLI wiring | Contain vendor SDK types |

The dependency graph is acyclic and points inward:
`factory → {forge, chat, deploy, evidence, sandbox, agentharness, repository,
verification, factoryartifacts, cube}`.
No lower layer imports `factory`.

## 3. The workflow

```
SoftwareChangeWorkflow(ctx, RunRequest) (RunManifest, error)

  ValidateRequest        ← operator policy; no sandbox exists yet
        ↓
  CreateSandbox          ← one microVM per run
        ↓
  PrepareSandbox         ← factory base packages, then harness provisioning
        ↓
  PrepareRepository      ← clone or bundle; check out the exact revision
        ↓
  RunAgent               ← agent executes INSIDE the microVM
        ↓
  RunVerification        ← deterministic gates, structured argv
        ↓
  CollectArtifacts       ← patch, post-run SHA, git-after
        ↓
  DestroySandbox         ← always, from a disconnected context
        ↓
  FinalizeResult         ← durable manifest, written AFTER cleanup
```

Properties the implementation guarantees:

1. **No I/O in workflow code.** Network, filesystem and process calls are all in
   activities. This is what makes Temporal replay deterministic.
2. **Cleanup on every exit path** — success, agent failure, verification failure,
   timeout, cancellation — via `workflow.NewDisconnectedContext`, and verified by
   an independent `List` rather than trusting the destroy call.
3. **Cleanup precedes finalization**, so `run.json` always contains the cleanup
   result. A manifest reporting "cleanup never attempted" would not be auditable.
4. **Retries are typed.** Deterministic operations get `MaximumAttempts: 1`;
   infrastructure gets 5 attempts with backoff; the agent gets **exactly 2**, and
   Temporal's attempt number is written into `agent/result.json` so a retry is
   visible evidence rather than a silent repeat.
5. **The model never decides the result.** `SUCCEEDED` requires every mandatory
   gate to exit zero.

### The change lifecycle workflow

`ChangeLifecycleWorkflow` runs on its own Temporal task queue
(`factory-lifecycle`) and treats the sequence above as one implementation
activation. Its stages are:

```
Intake → Triage (provisional risk tier, spec) → Implementation run
       → deterministic gates → enforceable risk tier
       → REVIEW (provider-verified approval or policy auto-approval)
       → MERGE_READY → MERGING (verified merge) → MERGED
       → DEPLOYING → POST_DEPLOY_VERIFY → DEPLOYED
       → signed change evidence bundle
```

The lifecycle workflow performs no I/O. Every external read (provider review,
CI result, deployment status), every external write (publication, status,
merge, deploy, rollback, evidence) and every durable record is an activity.
The merge gate and the deploy/rollback path use deterministic operation ids and
durable receipts so a lost response is reconciled instead of retried blindly.
Exits other than the successful terminals are recorded as recovery terminals
such as `NEEDS_HUMAN`, `BLOCKED`, `ROLLBACK_FAILED`, `APPROVAL_EXPIRED`,
`REJECTED` or `CANCELLED`.

## 4. Result model

States (`internal/factory/model.go`):

| State | Meaning |
| --- | --- |
| `REQUESTED` | Accepted |
| `RUNNING` | In flight |
| `INVALID_REQUEST` | Rejected by policy before any sandbox existed |
| `INFRASTRUCTURE_FAILED` | Cube unreachable, provisioning failed, clone failed |
| `AGENT_FAILED` | The agent exited non-zero or timed out |
| `VERIFICATION_FAILED` | The agent claimed success; a deterministic gate disagreed |
| `SUCCEEDED` | Every mandatory gate passed |
| `CANCELLED` | The workflow was cancelled |

Three outcomes are recorded **separately** and are never collapsed:

```
agent_result        = SUCCESS | FAILED | TIMED_OUT | CANCELLED | ERROR | SKIPPED
verification_result = SUCCESS | FAILED | SKIPPED | ERROR
cleanup_result      = SUCCESS | FAILED | ERROR | SKIPPED
```

The canonical example the design exists to express:

```json
{ "agent_result": "SUCCESS",
  "verification_result": "FAILED",
  "factory_result": "VERIFICATION_FAILED" }
```

### Change lifecycle states

Runs and changes have separate state machines. A change that carries a
lifecycle record is governed by:

| Class | States |
| --- | --- |
| Pre-activation | `INTAKE`, `TRIAGED`, `SPEC_REVIEW`, `READY` |
| Active | `IMPLEMENTING`, `VERIFYING`, `REVIEW`, `MERGE_READY`, `MERGING`, `MERGED`, `DEPLOYING`, `POST_DEPLOY_VERIFY` |
| Reconciling | `RECONCILING` |
| Successful terminal | `DEPLOYED`, `MERGED_NO_DEPLOY`, `ROLLED_BACK` |
| Recovery terminal | `ROLLBACK_FAILED`, `VERIFICATION_FAILED`, `NEEDS_HUMAN`, `BLOCKED`, `REJECTED`, `APPROVAL_EXPIRED`, `SUPERSEDED`, `ABANDONED`, `CANCELLED`, `FAILED` |

The run-derived legacy `Status` (`OPEN`, `IN_REVIEW`, `DONE`, `ABANDONED`) stays
on the record for compatibility, and `DONE` keeps its "human approved the
patch" meaning. The lifecycle record is authoritative when present. See
[ADR 0010](../adr/0010-change-lifecycle-and-shipping-authority.md) and the
[operator guide](../operator-guide.md#change-lifecycle).

## 5. Security boundaries

| Boundary | Enforcement |
| --- | --- |
| Task text | Untrusted. Delivered to the agent via a **stdin file redirect**; it never becomes part of a command string. |
| Repository URL | Operator allowlist of prefixes. `file://`, bare paths, and URLs with embedded credentials are rejected. |
| Revision | Required. Passed as a structured argv element, with `--end-of-options` for option-like values. |
| Agent executable | Operator `[harnesses.<name>]` configuration. A caller names a harness; it can never supply an executable or argument. |
| Verification | Structured `argv` only. There is no shell-string form. |
| Sandbox environment | Only variables named in `pass_env` are forwarded. Everything else on the host is dropped. |
| Cube management credentials | Never placed in a sandbox. The factory never requests an internal-CIDR allowlist entry. |
| Artifact paths | Validated against traversal; run IDs must be plain path segments. |
| Work-item payload | Untrusted context only. It can never select a repository, revision, harness, executable, verification profile, risk tier, deploy target or host path; the operator mapping wins or the delivery is refused. |
| Forge, CI, Teams, deploy and evidence credentials | Absolute owner-only files read through the shared private-file reader; never staged into a sandbox, a workflow payload, evidence or a log line, and distinct per authority. |
| Approval authority | Only a provider-verified human account with the policy's repository permission can create a human approval; CLI, service tokens, bots, labels and comments cannot. |
| Evidence signing key | Factory-held, owner-only Ed25519 private key; the public key ring is retained for offline verification and old-key rotation. |
| Evidence | Redacted on write: registered secret values plus credential-shaped patterns (bearer tokens, `sk-`, `ghp_`, `AKIA`, URL userinfo, `*_PASSWORD=`). |
| Temporal | Bound to `127.0.0.1` only. It is never publicly exposed. |

## 6. Evidence model

Per run, under `<data_dir>/runs/<run-id>/`:

```
task.json                 the request as accepted, with task_hash
baseline.json             kind, source, requested revision, resolved SHA, branch, status
git-before.txt            sha, branch, git status --porcelain
run.json                  the manifest (see below)
changes.patch             the deliverable
git-after.txt             post-run sha and status
cleanup.json              destroy outcome, verification, remaining sandbox count
agent/prompt.txt          exactly what the agent was asked
agent/stdout.log          redacted
agent/stderr.log          redacted
agent/result.json         harness, command line, exit code, timings, attempt
verification/result.json  per-gate argv, timings, exit codes, pass/fail
verification/*.stdout     redacted per-gate output
verification/*.stderr
```

`run.json` records identity, input, environment, timing, the three separate
outcomes, and artifact pointers. It also carries later-track extension fields
(`model`, `model_provider`, `tokens_in`, `tokens_out`, `inference_cost`,
`snapshot_id`, `clone_parent`, `candidate_id`, `strategy`, `evaluator_score`,
`review_findings`, `human_result`) so adding speculative execution does not
require rewriting the manifest.

Change-level evidence is separate and additive:

```
changes/<change-id>.json             authoritative lifecycle record
changes/<change-id>.audit.jsonl      append-only change audit trail
changes/triage/<change-id>.json      provisional/enforced tier, policy and spec digests
changes/approvals/<change-id>/       durable single-use approval records
changes/merge/, changes/deploy/      merge, deploy and rollback receipts
changes/evidence/<change-id>.json    canonical Ed25519-signed change bundle
```

The bundle is canonical JSON plus post-redaction attachment digests. A verifier
holding only the bundle, the factory public key and this repository can check
the whole approval-to-merge-to-deploy chain offline with
`factory evidence verify <bundle> --public-key <path>`. Redaction runs on every
write. The per-run evidence above is unchanged and remains the activation
record; the bundle links it and does not replace it.

## 7. Observability

OpenTelemetry, deliberately small. When `otel_endpoint` is empty the factory uses
no-op providers, so instrumented code paths are identical with or without a
collector — instrumentation cannot change behaviour between environments.

Trace shape, with all I/O inside activities:

```
factory.run
  validate
  cube.create
  sandbox.prepare
  repo.prepare
  agent.run
  verify.<profile>
  artifacts.collect
  cube.destroy
```

Attributes: `factory.run.id`, `factory.workflow.id`, `repository.name`,
`repository.revision`, `agent.harness`, `sandbox.provider`, `sandbox.template`,
`sandbox.id`, `verification.result`, `factory.result`. No credential is ever an
attribute.

Metrics: `factory_runs_total`, `factory_runs_success_total`,
`factory_runs_failed_total`, `factory_run_duration_seconds`,
`sandbox_create_duration_seconds`, `agent_duration_seconds`,
`verification_duration_seconds`, `sandbox_leaks_total`.

## 8. Later-track seams (speculative execution)

The current Phase 2 is the forge-native change factory. The seams below are
present and unimplemented; they support a later speculative-execution and
quality track, not this phase's delivery:

| Seam | Where | Later use |
| --- | --- | --- |
| `sandbox.Capabilities{Snapshot,Clone,Rollback,CloneMultiple}` | `internal/sandbox/types.go` | Detect support rather than assume it |
| `sandbox.Snapshotter` | `internal/sandbox/types.go` | Snapshot S0, clone N ways |
| `CandidateID`, `Strategy`, `CloneParent`, `SnapshotID` | `RunManifest` | Candidate identity and lineage |
| `EvaluatorScore`, `ReviewFindings` | `RunManifest` | Deterministic ranking, review stage |
| `ProviderFiles` | `HarnessConfig` | Per-harness credentials for Codex / Claude |
| `Network{AllowOut,DenyOut,AllowInternet}` | `sandbox.Spec` | Egress allowlist policy |
| Activities are already independent | `internal/factory/activities.go` | Fan-out in the workflow, not inside an agent |

The critical rule is already respected: **the factory owns parallelism and
infrastructure**. Agents operate only inside the Cube assigned to them and
never manage Cube infrastructure themselves.

## 9. Explicit non-goals for this phase

Not built, and not needed to satisfy the forge-native change factory:

React UI · Backstage · Coder · Kubernetes · OIDC · RBAC · Vault · OPA · Jira ·
GitLab / Azure DevOps integration · production deploy enablement and promotion ·
RAG · long-term memory · billing · model router · dashboards · snapshot fan-out ·
candidate ranking · reviewer agents · repair loops · a developer cockpit or
public general control API · SaaS billing and multi-tenancy.

Draft pull-request publication and the verified merge are **in** scope for the
configured forge adapter; production deploy enablement and promotion are not.
Local conformance and fake-adapter acceptance are not production qualification.
