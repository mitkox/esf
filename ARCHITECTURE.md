# Architecture

The factory is a Temporal-coordinated, forge-native software production system.
A work item becomes a durable `Change`; the change lifecycle runs the existing
verified run as its implementation activation, applies deterministic gates and
operator risk policy, records a provider-verified human approval when policy
requires one, merges, deploys, verifies the deployment, and signs one portable
evidence bundle. Each run executes a coding agent in its own CubeSandbox
microVM, and the patch and execution evidence remain on the factory host.

```text
Work item → signed intake → change lifecycle → verified run → approval
          → merge → deploy → signed change evidence bundle
```

The `factory` CLI is the operator control plane and the direct-run security
boundary. A direct `factory run` accepts only an approved repository, an exact
revision and task text; it never accepts an executable, a host path or an
environment override.

The factory exposes no general-purpose mutable control-plane HTTP API and no
developer cockpit. Three narrow surfaces are separate:

- the read-only console (`factory console`), an embedded SPA plus a GET-only
  JSON API over the durable evidence store;
- the signed intake webhook, which serves exactly one configured tracker source
  and normalizes work items into changes when a provider intake adapter is
  registered (this binary registers none; the CLI and schedule channels use the
  operator source);
- the forge, CI, Teams and deploy adapters, which act only under operator
  configuration and only on a change whose durable lifecycle authorizes them.

## The factory layer

- `internal/factory/resources.go` resolves operator-declared resources
  (`[workspaces]`, `[models]`, `[egress]`, `[budgets]`, `[scopes]`) exactly once, in
  the validation activity. Workflow code never resolves a name, because a config change
  mid-run would break Temporal replay. Scopes narrow global policy, never widen it.
- `internal/factory/change.go` owns the durable work item. A run is an activation of a
  `Change`; aggregates are recomputed from the durable run manifests and never
  estimated.
- `internal/factory/lifecycle.go` defines the lifecycle record and the
  transition table. `internal/factory/lifecycle_workflow.go` drives one change
  from intake through a terminal outcome on its own Temporal task queue, with
  the implementation run as a child workflow and no I/O in workflow code.
- `internal/factory/policy.go` and `internal/factory/approval.go` compute risk
  from operator policy and the captured patch, and store durable, digest-bound,
  single-use approval records.
- `internal/factory/inventory.go` writes the harness contract document into the sandbox
  before the agent starts. The task text is delivered by stdin-file as before and is
  never copied into the inventory.
- `internal/factory/workflow.go` records conditions per step and, when review is
  enabled, pauses after the gates report, checkpoints the sandbox (capability-gated),
  waits for the `review-decision` signal or a timeout, then resumes before continuing.
- `internal/forge` owns the provider-agnostic work-item connector (signed
  webhook, schedule, CLI), the GitHub reference adapter, the authenticated CI
  ingester, the durable status-writeback outbox and the signed merge executor.
- `internal/chat` owns the Microsoft Teams approval adapter: a signed card
  action from a verified tenant user whose identity is linked to a provider
  account.
- `internal/deploy` owns the deploy contract and the generic HTTP deploy
  adapter. A deployment is complete only when the factory observes the matching
  revision, an advanced generation and a healthy target.
- `internal/evidence` owns the canonical, redacted, Ed25519-signed change
  evidence bundle and its offline verifier.
- `internal/console` serves the read-only operator views; no route mutates a
  run, change, sandbox, approval or configuration.
- `internal/sandbox/lifecycle.go` declares the optional `Suspender`, `Previewer` and
  `Stater` capabilities. The factory records `SKIPPED` with a reason when a provider
  lacks one, so evidence never claims a cost was saved when it was not.
- `internal/factoryartifacts` stores runs, changes, patches and evidence under
  `.factory/`. Evidence is durable on the factory host, never only inside a microVM.
- `internal/agentharness` resolves operator-registered harnesses; callers name a
  harness, never an executable.
- `internal/verification` executes the configured build and test gates and reads exit
  codes only; the model never declares success.
- `internal/repository` prepares the exact revision inside the sandbox.
- `internal/threatmon` quarantines out-of-bounds agent behavior at execution time.

The distinction that matters most:

```text
agent_result        = SUCCESS
verification_result = FAILED
factory_result      = VERIFICATION_FAILED
```

An agent saying it succeeded is never enough.

## Protected work orders

[ADR 0014](docs/adr/0014-industrial-work-orders.md) separates package
review from shipping. The specification compiler translates signed team
inputs and a planner proposal into a graph. A dedicated Temporal coordinator
reserves work after human authorization. Child workflows use a separate
execution queue. The coordinator seals measured results for a second human
decision. Attestation ends the order without a provider write.

V2 work orders are a library preview in this release. The library keeps its
own storage root, signature domain, workflow names and three logical queues
(coordination, execution and verification), and a versioned reference selects
every read, recovery and export path; a V2 order is never routed through a V1
reader. Activation is an explicit matrix (`disabled`, `shadow`, `protected`,
`drain`); the default installation stays inactive, and the chart refuses any
non-disabled `v2Mode` with the explicit lifecycle preview message. Project
spend is admitted and settled once under a project lock, and each human action
is authorized against its own subject through the private coordinator sockets.
V2 health reports stale dispatch, unfilled decisions, remaining authority,
unknown charges, orphan leases, dropped notifications and a stalled observer as
distinct codes without private content. Operators restore both order volumes
together and compare order anchors, balances, grants and owned guests with an
independently retained baseline before admission resumes; a missing order and
an older decision are detected separately. The `order v2 health` and
`order v2 restore` commands expose those read-only operator surfaces without
granting delivery authority. V2 discovery, planning, qualification, trial,
package review and feedback are library-only, and the exported worker and flow
entrypoints fail fast with `V2 lifecycle wiring is not available in this build;
V2 is a library preview` rather than starting workers or workflows. No
independent verification worker is deployed in this build.

The console stays a read-only projection. It shows the shared goal, current
decision, work, spend and evidence and never mutates an order or carries a
decision credential.

## Shipping authority

The factory decides whether a change may ship; the forge, CI system and deploy
platform still execute. Merge, deploy and rollback are dispatched through
provider-adapter boundaries with a deterministic operation id and a durable
receipt written before the external call. A provider's optimistic response is
never proof: an ambiguous answer enters `RECONCILING`, a merge is verified from
provider facts, and a deploy completes only from the factory's own observation.
A failed rollback is an incident, not a retry.

Every shipping surface is disabled by default: `[lifecycle]`, `[forge]`, the
GitHub/CI/outbox/merge-executor adapters, `[chat.teams]`, the deploy targets and
`[evidence]`. Enabling the lifecycle is a deliberate operator action with
policy, credential, rollback-baseline and signing-key prerequisites; the
workflow never enables a target itself. Production deploy enablement is outside
this phase, and local conformance is not production qualification.

## sf execution boundary

`cmd/turn-executor` and `internal/turnexec` expose a private named-profile turn
API over the existing Cube adapter. sf owns workflow ordering, workspaces, asks,
connector grants and acceptance. This service owns only a fresh VM per turn,
immutable binary checkpoint references, replayable bounded output, ownership
leases, bound permission decisions and verified cleanup. It does not create a
second Temporal workflow. Active records fail closed after service restart;
provider metadata reconciles lost create responses without repeating execution.

Profiles are operator-owned and have immutable digest receipts. Compiled turns
also require an exact policy digest. API clients cannot choose commands, host
paths, templates or secrets. See `docs/sf-turn-executor.md` for supported
constraints, deployment, cost evidence and retained live qualification limits.

## History

ESF began as a fork of [Machinist](https://github.com/owainlewis/machinist). The
inherited `machinist` CLI, local control plane, SQLite store, managed worker and
web UI were removed in 0.6.2; the factory architecture above is the only
supported product surface. The read-only operator console (`factory console`)
was added later on top of the same durable evidence and is not the removed
Machinist UI. See [ADR 0008](docs/adr/0008-remove-machinist.md) and
[docs/upstream.md](docs/upstream.md).

The experimental Harness2 improvement implementation was removed before 1.0.0
because it never reached production qualification; ordinary factory runs,
verification, review and the console are unchanged. See
[ADR 0009](docs/adr/0009-remove-harness2-poc.md) and the
[1.0.0-rc.1 release notes](docs/release-v1.0.0-rc.1.md).

The forge-native change lifecycle, its shipping adapters and the signed change
evidence bundle are recorded in ADRs
[0010](docs/adr/0010-change-lifecycle-and-shipping-authority.md),
[0011](docs/adr/0011-forge-connector-and-ingress.md),
[0012](docs/adr/0012-risk-tiered-autonomy-and-approval-binding.md) and
[0013](docs/adr/0013-signed-change-evidence.md).
