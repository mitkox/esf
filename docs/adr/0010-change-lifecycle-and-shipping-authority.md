# ADR 0010 — Change lifecycle and shipping authority

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Factory engineering
- **Implementation:** Landed in `internal/factory/lifecycle.go`,
  `internal/factory/lifecycle_workflow.go`, the lifecycle activity set and
  `cmd/factory/lifecycle.go`. The lifecycle stays disabled until the operator
  configuration enables it (ADR 0011, `docs/operator-guide.md`).

## Context

The factory's durable unit of work is a `Change`, and runs are activations of
it. Existing changes carry a four-value `Status` (`OPEN`, `IN_REVIEW`, `DONE`,
`ABANDONED`) derived from the latest run manifest. That model ends at a patch:
a human approves or rejects the patch, and everything after it — merge, deploy,
rollback — lives in another history.

The product now carries a change from a forge or tracker work item through
verification, approval, merge, deploy and rollback. Intake, triage and spec
review happen before any implementation activation exists, so the existing
record cannot represent a change that is already real but has not run yet.
Existing changes, their run artifacts and their evidence must stay readable
across the upgrade.

The earlier product boundary that "ESF never merges" was written when the
factory owned only the verified patch. It no longer describes the product: the
factory now triggers and verifies merge, deploy and rollback, and records the
authoritative receipts for each.

## Decision

### 1. A separate lifecycle record is authoritative

`Change` gains an optional, additive lifecycle record. When present, its state
is the change's authoritative state. The legacy `Status` stays on the record as
the value derived from the run manifest, and `DONE` keeps its original meaning:
a human approved the patch. `DONE` is not the new completion state, and a
lifecycle record is never written with `IN_REVIEW` or `DONE`.

The run finalization path continues to update `Status` from the manifest but
never writes the lifecycle record. A lifecycle child run therefore cannot
overwrite the lifecycle with a run-derived state. A change with no lifecycle
record is a legacy change: it is read through `Status`, reports as legacy, and
receives no lifecycle behaviour retroactively.

The lifecycle classes are:

| Class | States | Terminal |
| --- | --- | --- |
| Pre-activation | `INTAKE`, `TRIAGED`, `SPEC_REVIEW`, `READY` | No |
| Active | `IMPLEMENTING`, `VERIFYING`, `REVIEW`, `MERGE_READY`, `MERGING`, `MERGED`, `DEPLOYING`, `POST_DEPLOY_VERIFY` | No |
| Reconciling | `RECONCILING` | No |
| Successful terminal | `DEPLOYED`, `MERGED_NO_DEPLOY`, `ROLLED_BACK` | Yes |
| Recovery terminal | `ROLLBACK_FAILED`, `VERIFICATION_FAILED`, `NEEDS_HUMAN`, `BLOCKED`, `REJECTED`, `APPROVAL_EXPIRED`, `SUPERSEDED`, `ABANDONED`, `CANCELLED`, `FAILED` | Yes |

Transitions are table-driven. An edge not in the table is refused, and a
refused edge leaves the stored record unchanged. Work type, risk tier, sponsor,
source, approvals, merge, deploy, rollback and evidence are optional fields on
the lifecycle record; a record written by a newer binary may carry a state this
binary does not know, and that state is preserved and surfaced as unknown rather
than dropped.

### 2. A change may exist before its first activation

Intake, triage and spec review precede implementation, so the store accepts a
change with zero activations while its lifecycle is in a pre-activation state.
The original safety property is unchanged: an active or terminal state with no
activation would claim work that never ran, so it is still refused. A
pre-activation record also cannot jump straight into implementation, because
that would create the same false claim.

### 3. Reopen and supersede are audited operator transitions

Successful terminal states are reopenable. Recovery terminal states are
reopenable except `SUPERSEDED`, which is replaced by the newer change and must
not be revived. Reopen returns the change to `READY`; supersede records the
superseding change and revision and invalidates every approval that is still
current.

Both transitions require a verified actor and a reason, preserve the prior state
and reason, and append to the change's transition history. The history is
append-only: an audited operator action adds an entry rather than rewriting the
past.

### 4. The factory holds shipping authority; the platforms still execute

The factory decides whether a change may ship. It does not become the forge,
the CI system or the deployment platform. Merge, deploy and rollback are
performed by the configured adapters, and each external mutation carries a
receipt that the factory reconciles. A provider's optimistic response is never
treated as proof: deploy completion requires an observed revision and
generation, an ambiguous response enters `RECONCILING`, and a deploy is refused
before dispatch when neither a current prior deployment receipt nor the
operator-recorded baseline names a rollback target.

This supersedes the "ESF never merges" boundary. It does not move the acceptance
surface: developers still accept and approve work in the forge or chat surface,
and CI and deploy systems still execute their pipelines. What changes is that
the factory now owns the lifecycle record, the gate decisions and the receipts
for those steps, so the work item, artifact, approval, merge, deployment and
rollback are one traceable history.

## Alternatives considered

| Alternative | Rejected because |
| --- | --- |
| Put the lifecycle in a new database | Adds an operational dependency before the product needs one, and splits the change from the run evidence it must remain beside. |
| Rewrite the run manifest to carry lifecycle state | Breaks existing evidence, decode tolerance and replay compatibility for no gain; the manifest must stay authoritative for one execution. |
| Derive lifecycle state from run manifests | A manifest cannot represent intake, spec approval, an ambiguous merge or a rollback receipt. Derived state cannot be authoritative for external effects. |
| Reuse `ReviewDecision` as the approval | It is best-effort operating-system attribution, not persisted, and not bound to an artifact digest or a verified actor. |
| Keep the "never merges" boundary | Leaves the organization with two histories and makes every autonomous change a repeated human workflow. |
| Treat the lifecycle as a console-only projection | A view cannot gate a merge or survive a workflow replay; the durable record must exist before any adapter acts. |

## Consequences

**Positive**

- Existing changes and evidence remain readable, and `DONE` keeps its documented
  meaning for them.
- One lifecycle covers every work type and every change can be represented from
  intake onward, including before its first activation.
- Every state change is attributable and every exceptional transition is
  auditable.
- Merge, deploy and rollback become part of one recorded history instead of a
  separate forge and CI narrative.
- A provider outage or lost response has a defined state (`RECONCILING`,
  `BLOCKED`) instead of being silently treated as success.

**Negative / accepted**

- The record carries two state notions during the compatibility period. The
  console reports the lifecycle state and keeps the legacy value beside it, and
  legacy-only records look exactly as they did.
- A lifecycle record written by a newer binary can contain a state this binary
  cannot transition; it is read-only until a binary that knows it takes over.
- Reopening a change does not erase the incident or the rollback evidence; it
  returns the change to `READY` with the prior state preserved.
- Shipping authority raises the operational bar: merge and deploy credentials,
  rollback targets and policy configuration become prerequisites, and the
  lifecycle stays disabled until an operator enables it.

## References

- ADR 0001: AX-inspired resources, lifecycle and change identity.
- ADR 0005: factory artifact model.
- ADR 0011: forge connector, delivery adapters, merge, deploy and rollback.
- ADR 0012: risk-tiered autonomy and approval binding.
- ADR 0013: signed change evidence and offline verification.
- `docs/operator-guide.md`: change lifecycle states and compatibility.
- `docs/console.md`: how the read-only console displays lifecycle state.
