# Factory architecture

ESF is a self-hosted agentic software factory built on
[CubeSandbox](https://github.com/TencentCloud/CubeSandbox) microVMs as the
isolated execution fabric. It began as a fork of
[Machinist](https://github.com/owainlewis/machinist); the inherited CLI, control
plane and web UI were removed in 0.6.2. The read-only operator console and the
forge-native change lifecycle described here are the only product surfaces; the
removed Machinist console is not part of them. See
[ADR 0008](adr/0008-remove-machinist.md).

## The vertical slice

```
     Work item (signed webhook, schedule, or CLI)
          ↓
   Change lifecycle workflow        internal/factory (factory-lifecycle queue)
          ↓
   Verified implementation run      SoftwareChangeWorkflow + CubeSandbox
          ↓
   Risk policy and approval         internal/factory policy + forge/Teams
          ↓
   Merge, deploy and rollback       internal/forge, internal/deploy
          ↓
   Signed change evidence bundle    internal/evidence
          ↓
     DEPLOYED / MERGED_NO_DEPLOY / ROLLED_BACK
```

One change in. One isolated Cube microVM per activation. One verified outcome,
with every step receipted and one portable evidence bundle out.

## The change lifecycle

The lifecycle is the product surface above the run. `factory intake` normalizes
a work item into a durable change (signed webhook, schedule or CLI), triage
records a provisional risk tier and spec, the existing verified run executes the
implementation in a microVM, the enforceable tier is recomputed from the
captured patch, and the change waits for a provider-verified human approval when
policy requires one. When every merge-gate condition holds, the factory
dispatches one verified merge; when a deploy target is configured it deploys the
merged revision, observes the result itself and rolls back only within the
target's declared migration class. A terminal change gets one signed evidence
bundle that an auditor can verify offline.

The CLI and schedule intake channels work with the operator source in this
binary. The signed webhook additionally needs a provider *intake* source adapter
registered for the configured kind; the GitHub adapter in this tree is the
delivery adapter, so the webhook refuses to start until that intake adapter
ships. See [ADR 0011](adr/0011-forge-connector-and-ingress.md).

Every shipping surface is **disabled by default**. `[lifecycle]`, `[forge]`,
the GitHub/CI/outbox/merge-executor adapters, `[chat.teams]`, the deploy targets
and `[evidence]` each read no credential and open no external surface until the
operator enables them. Production deploy enablement and promotion are follow-up
work; local conformance evidence is not production qualification. The
[operator guide](operator-guide.md) has the ordered enablement path.

This phase supersedes the deferred
[production-infrastructure plan](plans/2026-11-07-2254-feat-esf-production-infrastructure-plan.md)
on its product boundary. That plan's "ESF never merges" decision, its
deploy-and-release exclusion and its API/SDK-first product shape no longer
describe the product; its signed change-evidence direction, its top-level
work-item workflow with the existing run as a child, and its pull-request
acceptance surface are preserved.

## Why the boundaries are where they are

| Principle | How it is enforced |
| --- | --- |
| Agents are replaceable | `internal/agentharness.Harness`; a request names a harness, never an executable |
| Sandboxes are disposable | One microVM per run, destroyed on every exit path including cancellation |
| Workflow state is durable | Temporal; workflow code performs no I/O |
| Evidence is durable | `internal/factoryartifacts` on the factory host — never only inside a microVM |
| Deterministic tools decide | `internal/verification` reads exit codes only; the model never declares success |
| Risk is operator policy | `internal/factory/policy.go` reads the patch and the policy, never a forge label, title or author |
| Approvals are provider facts | A durable approval is written only from a verified forge or Teams human with the required repository permission |
| External effects are receipted | A deterministic operation id, a receipt written before dispatch, and a factory observation for every merge, deploy and rollback |
| Evidence is portable | One canonical Ed25519-signed bundle per terminal change, verifiable offline |
| Security from day one | Structured argv, allowlists, redaction, a microVM the agent cannot escape |
| Every run is reproducible | Exact revision, baseline SHA, task hash, harness, template and gate results recorded |

The distinction that matters most:

```
agent_result        = SUCCESS
verification_result = FAILED
factory_result      = VERIFICATION_FAILED
```

An agent saying it succeeded is never enough.

## Prerequisites

| Requirement | Notes |
| --- | --- |
| **An existing, running CubeSandbox** | Discovered, never installed or modified by this project |
| Go | `go 1.27.4` (auto-downloaded by `GOTOOLCHAIN=auto`) |
| Docker + Compose | For Temporal and PostgreSQL only |
| Git | For repository preparation inside sandboxes |
| A coding agent | `opencode2` with pinned `@opencode/cli` v2.4.5; **a model credential is required** (see below) |

## Setup

```bash
cp .env.example .env          # fill in placeholders
./bin/factory init            # or: make build && ./bin/factory init
make build
make factory-doctor           # validates config, Cube and Temporal
```

## Commands

```bash
# ── CubeSandbox ─────────────────────────────────────────────────────────────
make cube-smoke               # prove create/exec/destroy against the live install
make cube-netprobe            # discover the effective egress policy
make cube-agent-spike         # prove a coding agent runs inside a microVM
make cube-sandboxes           # leak check (exits non-zero if a sandbox leaked)

# ── Temporal ────────────────────────────────────────────────────────────────
make temporal-up              # Temporal + PostgreSQL + UI (loopback only)
make temporal-status
make temporal-hello           # prove a workflow actually executes
make temporal-down

# ── Build and test ──────────────────────────────────────────────────────────
make build
make test                     # unit tests: no Cube, no Temporal needed
make lint
make verify                   # lint + test + cube-smoke
make integration-test         # Cube + Temporal integration suites

# ── Run the factory ─────────────────────────────────────────────────────────
make factory-worker           # start the Temporal worker
make factory-run-demo         # the existing direct-run acceptance test, end to end

# ── Operate the lifecycle (disabled until configured) ───────────────────────
./bin/factory intake status
./bin/factory intake submit --work-item WI-42 --work-item-revision rev-7 \
  --title "Fix the flaky retry test" --body "The helper loops forever."
./bin/factory describe change <change-id>
./bin/factory lifecycle --help
```

## Running one task

```bash
./bin/factory run \
  --repo https://github.com/your-org/your-repo \
  --rev <exact-revision> \
  --task "Change the greeting from hello to hello factory" \
  --agent opencode2 \
  --verification default
```

It prints the run id and workflow id immediately, then on completion:

```
FACTORY RESULT: SUCCEEDED
AGENT RESULT:   SUCCESS
VERIFICATION:   PASSED
CLEANUP:        PASSED

Patch:
.factory/runs/run-…/changes.patch
```

`--local-path <dir>` packs a repository that exists on the factory host as a git
bundle, so the whole flow works offline and without touching a remote. That is
how the acceptance fixture runs.

Inspect a run:

```bash
./bin/factory status <run-id>
./bin/factory logs   <run-id>
```

## Evidence produced by every run

```
.factory/runs/<run-id>/
  task.json          the request as accepted, with a task hash and resolved resources
  baseline.json      source, requested revision, resolved SHA, branch, status
  git-before.txt     exactly what the agent started from
  changes.patch      the deliverable
  git-after.txt      post-run SHA and status
  run.json           the manifest: identity, environment, resources, conditions, three outcomes
  inventory.json     the exact environment document the agent was given
  cleanup.json       destroy outcome, independently verified
  audit/actions.jsonl  operator actions (attach, preview, review decisions)
  agent/             prompt, stdout, stderr, result (all redacted)
  verification/      per-gate result, stdout and stderr (all redacted)
```

Changes are stored beside the runs, not inside them:

```
.factory/changes/<change-id>.json   identity, activations, lineage, aggregates
.factory/changes/<change-id>.audit.jsonl  append-only change audit trail
changes/triage/<change-id>.json     provisional/enforced risk tier, policy and spec digests
changes/specs/<change-id>/          versioned, deterministic spec artifacts
changes/approvals/<change-id>/      durable single-use approval records and markers
changes/merge/, changes/deploy/     merge/deploy/rollback operation receipts
changes/evidence/<change-id>.json   signed change evidence bundle
```

The signed bundle is the change-level record. It links the work item, task and
spec hashes, baseline and result commits, gate and CI results, policy digest,
approvals, merge, deploy and rollback receipts, stage timestamps, non-claims and
attachment digests. It is written after the durable terminal transition and can
be verified with `factory evidence verify <bundle> --public-key <path>` on a
machine that has no factory, Temporal, Cube or provider access.

## Resources and the work item

Three ideas from Google's AX shape the factory layer (see
[ADR 0001](adr/0001-ax-inspired-resources.md)):

1. **Runs reference declared resources.** `[workspaces]`, `[models]`,
   `[egress]`, `[budgets]` and `[scopes]` are operator policy; a run names them
   and the resolved set with its digest lands in `run.json`. A scope can only
   narrow the global policy.
2. **A change owns identity.** Runs are activations of a durable change, so
   rework carries lineage and spend aggregates instead of starting from zero.
3. **The sandbox inventory is the harness contract.** Every agent starts with
   `/workspace/.factory/inventory.json` describing its repository, revision,
   workspace, egress policy and model — names and digests, never credentials
   and never the task text.

A run pauses for a human review gate when `[review] enabled = true`; the
sandbox is checkpointed while paused (recorded as `suspend_result`), preview
URLs are published (or `preview_result = SKIPPED` explains why they were not),
and a timeout is recorded as `timeout` rather than implied. Rejection notes are
redacted into the manifest and carried to the durable change as its rework note.
Attach and preview are default closed and audited.

The forge-native lifecycle does not reuse that run-level gate. It disables the
child run's review gate and applies its own provider-verified, digest-bound
approval at `REVIEW`; a `system:risk-policy` auto-approval is recorded for a
tier the operator policy permits to act unattended, and no human actor is
invented. The lifecycle can complete `DEPLOYED` only through its own verified
merge and deploy receipts.

## Security model in one table

| Trusted (operator) | Untrusted (task / repository) |
| --- | --- |
| Which repositories are allowed | The task text |
| Which harnesses exist, and their executables and arguments | A requested approved repository |
| Which sandbox template is used | A requested revision |
| Verification profiles | Repository content |
| Resource limits and credentials | |

A caller can name an approved repository at an approved revision with a task.
It can never name an executable, a host path, an environment variable, or a
credential. See `docs/adr/0006-control-plane-security-boundary.md`.

### Defense in depth at execution time

ADR 0006 governs what a caller may control. ADR 0007 governs what the agent may
reach once it runs:

| Control | Default | Stops |
| --- | --- | --- |
| `acknowledge_open_egress` | required for an open policy | An undeclared network posture |
| Per-run egress probe | on | A boundary that is requested but not in effect |
| Behavior monitor (`trip_severity = HIGH`) | on | Privilege escalation, credential access, recon, reverse shells, exfiltration |
| `blocked.json` stop signal | available | The pressure that produces out-of-bounds probing |
| Gate-integrity check | on | A tree that rewrites the gates judging it, even when the patch shows nothing |
| Review rejection | `REJECTED`, not `SUCCEEDED` | A human gate that does not gate |
| Alerts | recorded per run; delivered when configured | Silent security events |
| `factory cancel` / `halt` | available | A run that must be stopped now |

`factory threats` aggregates this evidence across runs; `factory doctor` reports
the posture. See [`adr/0007-defense-in-depth.md`](adr/0007-defense-in-depth.md).

## Documentation

| Document | Contents |
| --- | --- |
| [`upstream.md`](upstream.md) | Fork history, attribution and retained upstream notice |
| [`architecture/target-state.md`](architecture/target-state.md) | The architecture this project implements, and its later-track seams |
| [`adr/`](adr/) | Architecture decision records, including defense in depth (0007), Machinist removal (0008) and Harness2 PoC removal (0009) |
| [`operator-guide.md`](operator-guide.md) | Run, inspect, cancel, harden, extend, and troubleshoot |
| [`operator-guide.md#change-lifecycle`](operator-guide.md#change-lifecycle) | Lifecycle enablement, forge/CI/Teams/deploy/evidence configuration and operator actions |
| [`backlog/phase-2.md`](backlog/phase-2.md) | Deferred speculative-execution backlog (not the current Phase 2 scope) |
| [`adr/0010`](adr/0010-change-lifecycle-and-shipping-authority.md)–[`0013`](adr/0013-signed-change-evidence.md) | Lifecycle, forge connector, risk/approval and signed-evidence decisions |

## A required credential

The factory runs the coding agent **inside** the microVM. Sandboxes cannot reach
the factory host, so a host-local model endpoint is not usable from an agent run.
Production agent runs use CubeEgress to authenticate at the network boundary;
the real provider credential is not placed inside the sandbox.

That credential is operator-provisioned configuration, never task-controlled:

```toml
[harnesses.opencode2]
pass_env       = ["MY_PROVIDER_KEY"]                              # env allowlist
provider_files = { "<sandbox path>" = "<host path>" }             # opt-in staging
```

See the [Prime harness](harness-prime.md) for its operator configuration.

See the operator guide §8 for the trade-offs and rotation procedure. A missing
CubeEgress credential fails the network-lockdown activity before the agent can
run, and the sandbox is still destroyed.
