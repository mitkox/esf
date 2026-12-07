# ADR 0012 — Risk-tiered autonomy and approval binding

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Factory engineering

## Context

The factory now accepts work items from a forge, a schedule or the CLI and runs
them through a lifecycle. The previous review gate answers a paused run with
best-effort operating-system attribution; it has no authenticated identity, it
pauses the sandbox, and a timeout finishes the run as successful. That gate
cannot decide whether production code may merge.

Two facts make the decision non-transferable:

- A work item is an untrusted claim. Its title, body, labels, work type and
  author are all chosen outside the factory. A low-risk label must not be able
  to lower the risk of a patch that edits production code.
- The patch does not exist at intake. Risk inferred before implementation is
  provisional; the enforceable risk must be computed from what was actually
  captured after the deterministic gates.

This ADR records how the factory computes risk from operator policy, how it
turns that tier into an approval requirement, and how an approval is bound to
the exact artifact it judged. It does not record a merge or deploy design:
those paths are not reachable in this change, and the lifecycle is disabled by
default.

## Decision

### 1. Risk tiers are a closed vocabulary

The tier is one of `low`, `human-approval` or `high`, in that risk order. An
unknown tier is invalid; there is no default tier, no case folding and no alias.

- `low` may follow the policy's unattended path, and only when the policy also
  lists it.
- `human-approval` needs at least one provider-verified human approval.
- `high` covers the path classes that are always human, and any work type the
  operator declares high.

The tiers are computed in `internal/factory/policy.go`. A missing, invalid or
unknown policy or work type fails closed to `human-approval` with at least one
required approval; a fail-closed decision is never turned into an unattended
one by a later step.

### 2. The policy is operator configuration, outside the change

A policy is a named `[policies.<name>]` section. A change selects one policy by
name from its operator mapping (`risk_policy`); the change, its payload, its
labels and its author can never select, widen or lower the policy.

| Setting | Meaning |
| --- | --- |
| `ceiling` | Highest tier that may follow an unattended path. Default `low`. |
| `approvals` | Provider-verified human approvals required per tier. Defaults: `low = 0`, `human-approval = 1`, `high = 2`. |
| `auto_merge`, `auto_deploy` | Tiers the policy permits to act without a human. A listed tier above the ceiling is a configuration error. |
| `docs_allowlist`, `test_allowlist` | The only path classes that may take the unattended path. An empty list makes every path human. |
| `always_human_paths` | Extra always-human path classes. Operator entries can only add to the built-in classes. |
| `sensitive_environments` | Environments that always need a human. `production` and `prod` are always included. |
| `required_permission` | Provider-verified repository permission an approval needs. Default `write`. |
| `approval_lifetime` | How long a recorded approval stays current. Default `24h`. |
| `work_types` | Declared work types with a baseline tier and optional spec requirement. An undeclared work type fails closed. |
| `scopes` | Per-scope `ceiling` overrides. A scope may only narrow the policy ceiling. |

Built-in always-human classes cover CI and deploy configuration
(`.github/`, `.gitlab/`, `Jenkinsfile`, `deploy/`, `infra/`, `terraform/`,
`charts/`, container files), authentication and identity, payments and billing,
migrations, the risk/approval/policy code itself, the deterministic verification
package and the evidence helpers. A changed path in one of those classes is
`high` risk and always needs a human.

Configuration is validated when it is loaded and the lifecycle is enabled. A
disabled lifecycle reads and validates no policy, so the direct-run path is
unchanged.

### 3. Provisional and enforceable tiers

Triage runs before the workflow starts. It resolves the policy, records the
provisional tier and work type durably, and writes a versioned spec artifact
when the work type or the tier requires one. The spec is deterministic JSON
derived from the work item identity, work type, verification profile, policy
name and policy digest, with acceptance criteria built from the configured
profile's gate ids and the policy rules. It is not model-generated. Its digest
is recorded so an approval and the eventual change evidence can bind it.

After the child run passes every mandatory gate, the enforceable tier is
recomputed from the captured patch artifact, the work type, the scope, the
environment and the captured verification result. The evaluator parses the
unified diff itself and handles added, deleted, renamed, copied and binary
paths; both sides of a rename are evaluated. It never reads an agent claim, a
forge label, a pull-request title or an author field. An unreadable, malformed
or empty captured patch fails closed, as does a run whose verification did not
pass.

The captured-path rule is:

1. A path inside the operator's docs or test allowlist does not raise the
   provisional tier.
2. Any other path is at least `human-approval`.
3. A built-in or operator-declared always-human path class is `high`.

The enforced decision, its artifact digest, approved head, spec digest, policy
digest and changed paths are recorded durably on the change's triage record and
the tier on the lifecycle record.

### 4. An approval is a durable, digest-bound, single-use record

`internal/factory/approval.go` stores one JSON record per decision under
`<artifact-root>/changes/approvals/<change-id>/`, with a `.consumed` marker and
an `.invalidated` marker beside it. Every file is owner-only and written
atomically.

The record binds:

- the provider-verified human actor (`identity.Actor`, forge source, verified),
- the provider account type (only `User`; a bot account is refused even when
  verified),
- the repository permission and whether the provider verified it,
- the decision (`approve` or `reject`),
- the artifact digest, approved head, spec hash and policy digest,
- the enforceable tier, the deployment target, the channel and the nonce,
- the decision time, the record time and the expiry.

An approval is accepted only when all of those values match the durable triage
record for the current change. The requester and sponsor recorded at intake
cannot approve their own change. A CLI actor, a service token, a system actor or
an unverified actor cannot create or satisfy a human-required approval: the
approval core refuses them before it writes anything, and the apply path
re-checks the actor and permission before it consumes the record.

A decision recorded before its artifact exists is stored as `early`. It is
never applied to a different artifact; a new decision is required once the
artifact exists. A later commit, spec change, policy change, expiry, withdrawal,
supersession or permission loss invalidates the record: the apply path records
the invalidation and the workflow does not consume it.

The record is written before the signal that carries its id. The workflow
applies an id only through an activity that re-resolves it against the durable
stores; a raw signal without a record changes nothing. The approval store
follows the same append-then-consume pattern as the lifecycle action store, but
a bare action record can no longer authorize a review decision: actions can
cancel, approvals decide.

### 5. The workflow decides from the enforced tier

- A tier whose enforced decision permits the unattended path is approved by a
  `system:risk-policy` transition. The policy digest and the enforced tier are
  in the transition reason and in a recorded approval summary. No human actor is
  invented, and no human approval record is created.
- Any other tier waits at `REVIEW` for a current approval or the approval
  timer. The timer records `NEEDS_HUMAN`, never approval. An expired or
  invalidated decision presented to the workflow records `APPROVAL_EXPIRED`.
  A rejection records `REJECTED`. A stale or mismatched approval is refused and
  leaves the change at `REVIEW` until the timer ends it at `NEEDS_HUMAN`.
- When policy requires more than one approval, only distinct verified humans
  count; each accepted record is single-use.

Approval still stops the change at `MERGE_READY`. This workflow performs no
merge and no deploy, so an approved change is never reported as merged or
deployed.

### 6. The read surface is read-only

`factory describe change` and `factory get changes` read the same durable
records and show the work type, provisional and enforced tier, policy name and
digest, spec version and digest, patch path count and every approval with its
derived state (`current`, `early`, `stale`, `expired`, `withdrawn`,
`permission-lost`, `refused` or `consumed`). The read path creates no files. No
CLI approve or reject command exists: a human decision comes from the verified
forge or chat surface, never from the CLI.

## Consequences

- Risk is decided by operator policy and the captured patch, and the decision is
  reproducible from durable evidence.
- Approval authority is explicit, attributable and bound to one artifact; the
  workflow cannot be moved by a label, a comment, a token or a replayed signal.
- The lifecycle stays disabled by default. Enabling it requires a policy and a
  human approval path; a missing policy blocks the unattended path instead of
  failing open.
- The first provider implementation (forge and Teams adapters) is a later unit.
  Until that adapter exists, an operator cannot create a production approval
  through the CLI, which is the intended boundary rather than a gap to route
  around.
- Local conformance and workflow tests prove the policy, binding and tenant of
  this decision. They do not prove a production forge, a production chat
  approval or a production deployment, and this ADR makes no
  production-qualification claim.
