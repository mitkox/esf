# ADR 0011 — Forge connector and ingress boundary

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Factory engineering

## Release scope

For 1.0.0 the operator source supports CLI and scheduled intake. The signed
webhook boundary below requires a provider Source that has yet to ship. See the
[acceptance criteria](../release-v1.0.0.md) for the exclusion and deadline.

## Context

The factory now begins above the verified run: a forge or tracker work item must
become a durable change before any implementation activation exists. That intake
surface is the first place an external system can ask the factory to do work, so
it is also the first place where a caller might try to choose *what* the factory
executes.

The existing control boundary is one-directional: a task selects only task
text, an approved repository and an exact revision (ADR 0006). The new phase
adds forge-native intake from a signed webhook, a scheduled trigger and the
CLI. Without a single contract, each channel would grow its own validation and
the weakest one would become the real boundary. The recorded failure class that
motivates this ADR is a documented boundary that was not enforced in code.

## Decision

### 1. One connector contract, three channels

`internal/forge` defines the untrusted work item, the operator mapping, the
normalized change request and one `Normalize` function. The signed webhook, the
schedule and the CLI all call it; no channel bypasses it and none adds
channel-specific authority.

A source adapter declares capability flags (`ResolveActor`, `ListWorkItems`)
instead of assuming every provider supports every operation. The webhook
listener is bound to exactly one configured source key, so a request cannot
select a different provider, and a source kind this binary does not implement
fails closed at listener start.

### 2. The payload cannot select execution authority

The payload contributes work-item facts only: identifier, revision, requester,
title, body and work type. Execution resources come exclusively from
`[forge.mapping]`:

| Payload field | Behavior |
| --- | --- |
| `repository`, `revision`, `harness`, `executable` | Ignored and recorded in the change audit detail and the forge ingress audit; the operator mapping wins |
| `base_branch`, `environment`, `scope`, `risk_tier`, `gate_profile`, `verification_profile`, `deploy_target`, `host_path` | The whole delivery is refused with a `SelectorError` naming the fields |

The distinction is deliberate. A payload commonly *mentions* a repository or a
revision as context, and ignoring it is safe. A payload naming the values that
bound approval and deployment authority is not a context field; accepting it
silently would make the operator mapping advisory.

The human sponsor is operator configuration. It is recorded at intake as an
accountability fact and is never an approval. A scheduled or automation intake
fails closed when no sponsor is configured.

### 3. The signed ingress is narrow and transport-first

The webhook verifies `HMAC-SHA256` over the canonical string
`<timestamp>.<delivery id>.<raw body>` (the timestamp is Unix seconds and the
delivery id is the `X-ESF-Delivery-ID` header value) with a constant-time
comparison, a bounded replay window (past and future), a body cap enforced
before decode, and a per-listener request-rate bound. The timestamp and the
delivery id are covered by the MAC, so replaying an old body with a refreshed
timestamp or presenting a genuine body under a rewritten delivery id does not
verify.

A non-loopback bind without TLS is refused by the shared
`internal/httpsecurity` rule. The HMAC key is read through
`internal/secretfile`; the listener reports its bind and signature state
without printing the key. The listener's certificate and key are loaded through
`internal/httpsecurity.LoadTLSConfig` (the same loader that serves the shared TLS
listeners): the private key must be an owner-only file and not a symlink, the
pair must parse together, and the certificate must be current. Every accepted,
duplicated or post-rate-gate refused delivery (oversize body, missing header,
bad timestamp or signature, invalid payload, replay, actor refusal) is recorded
in a forge-scoped audit trail, because a refused request has no change to attach
an audit entry to. Two refusals are deliberately bounded: a rate-limit refusal
costs no audit line, and a method refusal is written only while the
request-rate budget allows. The trail is size-bounded: when an entry would push
the current generation past 4 MiB, the trail rotates to
`audit.jsonl.1` (replacing the previous generation), so an unauthenticated
rejection flood cannot exhaust the disk and the most recent evidence is
retained. An accepted submission whose ingress audit write fails is reported as
retryable rather than silently dropping the evidence; a CLI or schedule retry
then converges as a duplicate, and a webhook retry is answered with the
documented replay status.

Deduplication has two independent indexes:

- a delivery index, so a replayed provider delivery id is refused;
- a work-item revision index, so two distinct deliveries of the same revision
  converge on one change instead of starting two lifecycles.

A delivery index entry with no matching work-item revision index is a crash
between the delivery claim and the durable change. Every channel releases that
stale claim and retries the submission; a replay refusal (409 for the webhook)
is produced only when the intake record exists.

A reconciliation sweep lists work items modified since a durable cursor minus a
lookback and runs them through the same path. Permanent refusals (an invalid
payload, a selector attempt, a read-only or unverified actor, a missing sponsor)
are classified and recorded in the sweep result and audit entry but do not hold
the cursor, so one permanently refused work item cannot stall reconciliation
forever. A transient failure (a store, dedupe or Temporal error) keeps the
window open so the next sweep retries it. Successful items converge through the
revision index.

### 4. Actor permission is resolved by the provider

The requester is resolved through the source adapter, and the provider's write
permission on the mapped repository decides whether intake proceeds. A provider
channel additionally requires a provider-verified actor: a read-only
collaborator, an unverified account or an unresolved requester starts no change
and leaves a failed audit entry. The operator channel (CLI and schedule) is the
explicit exception — the operator already holds the host configuration and
credential files, so the provider cannot verify them and the channel never
claims a provider-verified human. The payload's account-type claim is evidence
for that resolution, never authority.

### 5. Credentials are separated by authority

Intake may hold a read-only clone credential for private repository
preparation. Merge and deploy credentials are a different authority owned by
the shipping path and are not fields on the intake credential set; a sandboxed
agent can never reach them through the connector. The clone credential and the
webhook HMAC key are distinct paths, and neither may reuse a scoped identity
token file.

### 6. Intake is default-off and sits below the lifecycle

`[forge] enabled = false` is the default. A disabled section validates nothing
and reads no secret file. Enabling intake requires `[lifecycle] enabled = true`:
intake creates the change at `INTAKE`, advances it through `TRIAGED` and
`READY`, and starts `ChangeLifecycleWorkflow` on the lifecycle task queue. While
the lifecycle is disabled no workflow starts and the direct `factory run`
contract is unchanged.

A workflow-start failure is recorded on the change as a `FAILED` lifecycle
transition with the redacted reason and a failed audit entry. Intake never
reports a workflow it did not start. The deterministic lifecycle workflow id
makes a duplicate delivery idempotent while the prior execution is running, but
the Temporal client also returns the existing handle for an already-closed
execution; intake observes the execution status, and a closed prior run while
the change is `READY` is recorded as `FAILED` and reported as a failure instead
of a successful start.

### 7. Delivery surfaces are provider-fact only and default-off

The lifecycle's outbound half is wired through capability-declaring adapters
that live below `internal/factory`: the GitHub forge adapter, the authenticated
CI ingester, the durable status-writeback outbox, the signed merge executor and
the Microsoft Teams chat-approval adapter. Every adapter is configured in its
own disabled-by-default section (`[forge.github]`, `[forge.ci]`,
`[forge.outbox]`, `[forge.merge_executor]`, `[chat.teams]`). A disabled section
reads no credential or key file; an enabled one requires both the lifecycle and
intake to be enabled.

The lifecycle publishes its review surface before any wait: a draft branch and
pull request idempotent per change and revision, the required status in
`pending`, and an evidence comment naming the artifact digest and run-evidence
digest. Provider responses are facts, not authority. A review becomes a durable
`ApprovalRecord` only when the provider verifies a human account, the review
binds the exact approved head, and the forge adapter separately resolves the
policy's required repository permission. Bot accounts, read-only collaborators,
unverified reviews, superseded decisions and reviews for another head are
refused. A Microsoft Teams decision is verified for tenant and human identity by
the chat adapter and then resolved against the forge permission; the Teams
adapter's `repository_permission_verified` flag is never trusted. Comments,
labels and reactions never authorize a transition.

The inbound Teams surface verifies the card with `chat.Teams.VerifyAction` and
then calls the lifecycle's `RecordChatDecision` activity. That activity
re-checks the card binding against the durable triage record and writes no
approval record until the forge adapter resolves the linked login's permission.
An operator or trusted ingress that does not run a separate service can deliver
one verified card action with `factory teams decision --request <file>`; the
command performs the same verification before it calls that activity.

Status writeback is a durable outbox: a write is enqueued before it is sent,
delivered in order per repository, commit and context, and bounded by retry
policy. A failed writeback never changes factory truth. The required status
stays `pending` while the gate does not hold. The merge gate sets it to
success through the same outbox only when every gate condition holds, and it
does so before the merge dispatch, so a branch protection rule that requires
the context can permit the verified merge instead of blocking it forever. A
definitive merge refusal returns the context to failure with the recorded
reason; a merge observed without a lifecycle operation publishes a failing
alert. The deploy phase (section 12) dispatches the verified merge commit. The
final signed-bundle digest is written back to the published evidence block by
ADR 0013's finalize activity, and a configured writeback failure fails
completion.

The merge effect itself is pluggable. A first-party adapter merges directly;
otherwise `[forge.merge_executor]` selects the generic signed HTTP executor.
The first-party adapter still publishes the review surface and still supplies
the pre-merge candidate read the gate verifies, so the executor is only the
merge transport. Its operator-held HMAC key is read from an owner-only file,
the endpoint must be https unless it is an explicit loopback address, and a
dispatch is never retried blindly: a lost answer is reconciled by the
deterministic operation id. Reconcile validates the full receipt binding
(change, artifact, policy, pull request, head and operation) before it records
a merge. `[lifecycle] dry_run = true` records the operation, receipt and audit
entry the lifecycle would have dispatched and makes no external mutation.

CI ingestion is an operator/CI surface, not an automatic provider pull: the
operator or CI system signs a result with the configured HMAC key and submits
it with `factory ci ingest` (a signed result document or the explicit result
flags). The ingester refuses an unsigned, unattributable, stale, wrong-provider,
wrong-repository, wrong-check or conflicting result and stores it nowhere, and
the lifecycle reads the stored record back with `ReadCIResult` for the exact
head. A CI wait that reaches its bound ends `NEEDS_HUMAN`; it is never read as
success.

### 8. Repository identity is normalized once, for delivery

`[forge.mapping] repository` is a clone URL, because that is what repository
preparation needs. Every forge contract call addresses the provider's
`owner/name` identifier instead. Publication is the one conversion point: it
parses the mapped clone URL, cross-checks its host against the configured
`[forge.github] api_base_url` endpoint, and stores the resolved provider slug
(with the provider host and the original clone URL as evidence) on the durable
publication and triage records. The clone URL is never passed to a forge
adapter. `[forge] repository_slug` is an optional explicit `owner/name` for a
preparation path that is not itself a provider URL; when the mapped repository
does parse as a provider URL the override must agree with it, and either way
its host must be the configured provider host. A value that cannot be resolved
fails publication closed instead of guessing.

### 9. Publication publishes a real commit

The run's `ResultingSHA` names a commit inside the disposable sandbox clone,
and the agent may not have committed at all, so it is evidence rather than a
review target. Publication builds the review commit on the host: it fetches the
run manifest's captured baseline from the mapped remote and applies the stored
`changes.patch` in a temporary workspace.

The manifest carries a capture-time integrity record: the sha256 of the patch as
the sandbox produced it, before storage redaction, and the git tree object id of
the captured working tree. Publication writes the applied index tree and
requires its object id to equal the captured tree. Object ids are
content-addressed, so the check is independent of diff text: index
abbreviation, binary encoding and `core.abbrev` cannot make a tree-identical
change look different, and an altered tree can never publish. The stored patch
must also hash to the capture-time raw digest, because `changes.patch` is
written through the redactor: a diff line matching a credential shape would
otherwise publish code the deterministic gates never saw while approvals, CI
and merge bound the altered digest. A patch containing a redaction marker, a
manifest recording that redaction altered the capture, a capture without the
proof fields, a tree or digest mismatch, an unappliable patch, a moved review
target or a provider push refusal fails closed: the redacted refusal reason is
recorded on the durable review target and the change ends in `NEEDS_HUMAN`. No
unredacted patch is stored.

Only then does publication create a factory-authored commit with a fixed
identity and a timestamp and message derived from the change, run and artifact
digest, push the deterministic review branch, and return the published head.
The published head is persisted on the triage record (the sandbox head is kept
as `captured_head` evidence) before any provider fact is recorded, so provider
review, CI, approval and merge all bind to a commit the provider can see.

The forge-write credential is read per publication from its absolute
owner-only file. It reaches the git child process only through an askpass
helper in the child environment: never as an argv element, a clone-URL
component, a workflow payload, an activity result, evidence or a log line, and
publication errors are scrubbed of it before they can be persisted. A local
temporary workspace is created 0700 and removed after publication. The child
git process is isolated from the host's git configuration: system and global
config are disabled (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`),
`HOME` and `XDG_CONFIG_HOME` point into the temporary workspace, and inherited
`GIT_*` variables are dropped. A global `url.insteadOf`, filter, diff driver or
credential helper can therefore neither redirect the credentialed push nor run
a host command.

### 10. Status writeback is drained on a schedule

A failed status writeback is retained in the durable outbox, but waiting for
the next publication to retry it would strand a required status indefinitely.
When the lifecycle poller and the outbox are both enabled it runs a bounded
drain on `[forge.outbox] drain_interval` (default 30s), calling the same
`DeliverDue` bounded retry policy the in-line publication drain uses. The loop
is tied to the worker context and is not started when the lifecycle, the forge
adapter or the outbox is disabled.

### 11. Upgrade gate: drain the lifecycle

The publication, CI-wait and promotion commands were inserted into the
lifecycle workflow after the review wait. They are gated with
`workflow.GetVersion("change-lifecycle-forge-delivery", DefaultVersion, 2)`:
an execution whose history predates this change replays its earlier path and
publishes nothing, while a new execution records version 2. Operators must
still disable the lifecycle or let in-flight lifecycle workflows drain before
upgrading a running deployment: a mixed-version worker pool can hand a new
workflow task to an old binary that has no such command, which Temporal treats
as a nondeterminism failure. Do not enable forge delivery for a change that
started before the upgrade.

The merge phase has no separate version marker: its gate, dispatch and
reconcile commands existed in the reviewed merge-gate history, and the
remediation only changes activity behavior and activity inputs on the normal
path. New commands are emitted only for dry-run executions (selected by
`LifecycleWorkflowInput.dry_run`, absent from older histories) and for a merge
phase cancelled after this change. Drain in-flight lifecycle workflows before a
mixed-version rollout for the same reason.

### 12. Deploy and rollback are receipted, and a 2xx is never success

The deploy adapter is a provider boundary like the forge and CI surfaces, so it
gets the same discipline. `internal/deploy` defines one `Deployer` contract
(`Deploy`, `Status`, `Rollback`) and declares its capabilities before a target
may be enabled: idempotency-key acceptance, an operation-status query and an
independent post-deploy observation; rollback is required for a target whose
rollback class permits automatic rollback. A target is disabled by default and
is never enabled by the binary.

- A deploy is allowed only after a verified merge, for the merged revision, and
  into the operator-configured environment. The mapping's `deploy_target` and
  `environment` select the target; no payload can.
- The lifecycle writes a durable deployment receipt **before** it dispatches.
  The receipt records the target, environment, dispatched revision, artifact,
  evidence and policy digests, approver, deterministic operation id, prior
  revision and generation, external deploy id, observed revision/generation,
  rollback class, status, failure class and timestamps.
- A 2xx response is not success. Only the factory's own independent observation
  of the matching revision, a generation that advanced past the recorded prior
  generation and a healthy target completes `DEPLOYED`. An adapter claim, a
  timeout or a lost response is never completion.
- A lost or ambiguous answer enters `RECONCILING` and is reconciled by operation
  id before any retry. A target with no record of the operation permits exactly
  one bounded re-dispatch of the same id; a second ambiguity is left for
  operator reconciliation.
- Deploy is refused before dispatch when no current prior deployment records the
  rollback baseline, when the rollback class is unsafe, when the target is not
  configured, when the merge evidence is missing, or when the adapter does not
  declare the required capability. The change ends `BLOCKED` with the typed
  failure class.
- A safe rollback restores the recorded prior revision and generation and is
  itself verified by the factory. A forward-only or unsafe migration is never
  auto-rolled back: it ends `NEEDS_HUMAN` or `ROLLBACK_FAILED` with the
  migration outcome recorded. A failed rollback is an incident: it ends
  `ROLLBACK_FAILED`, writes an alert audit entry and a failing required status,
  and blocks completion.
- A verified rollback does not complete the change on its own. The change stays
  in rework (`RECONCILING`) until a durable linked revert or deploy block is
  recorded; only then does it become `ROLLED_BACK`.
- A target with no deploy step completes `MERGED_NO_DEPLOY` explicitly and is
  never dispatched to. With no deploy surface configured at all, a verified
  merge keeps the earlier merge-only `MERGED` behavior; deploy is off by
  default.
- Deploys are single-flight per target through an owner-only advisory file lock
  that serializes separate worker processes. A worker restart resumes from the
  receipt and reconciles by operation id instead of dispatching a second effect.
- Deploy never enables production and adds no promotion flow. A deploy target's
  environment is an operator decision; local conformance evidence is not
  production qualification (R32).

The deploy phase is inserted after a verified merge and gated with
`workflow.GetVersion("change-lifecycle-deploy", DefaultVersion, 3)`: an
execution whose history predates the deploy phase replays the merge-only path.
Drain or disable in-flight lifecycle workflows before a mixed-version rollout.

## Consequences

- The connector contract is testable without a provider: the webhook, schedule,
  CLI, dedupe store, audit trail and sweep are exercised against fake sources.
- The GitHub reference adapter is implemented for delivery: publication, review
  and permission reads, the required status, the merge transport and the
  signed-bundle writeback. The intake `Source` adapter that resolves a provider
  actor and lists work items is **not** implemented by this binary. No provider
  intake source kind is registered, so `factory intake webhook` refuses to start
  for one until an adapter registers it; the CLI and schedule channels
  construct the operator source directly. This is a named gap in the first
  implementation, not a reason to bypass the connector contract.
- Link- and identity-bearing fields (risk tier, policy digest, approvals) are
  not accepted from intake at all: triage computes the tier and the provider
  decision path records the approval.
- Intake does not claim production qualification. It proves the contract,
  normalization, transport and dedupe behavior in unit and command tests. Live
  provider evidence remains a separate acceptance artifact.
- The lifecycle's delivery adapters are exercised against `httptest` provider
  fakes and fake provider-boundary adapters. A live GitHub/Teams/CI deployment
  is operator acceptance evidence, not claimed by unit tests.
- While the lifecycle is disabled no adapter is built and no lifecycle poller
  starts; the direct `factory run` contract is unchanged.
- While deploy is disabled no deploy adapter is built, no credential file is
  read, and a verified merge ends at `MERGED`. When deploy is configured, a
  change mapped to a target with no deploy step completes `MERGED_NO_DEPLOY`;
  no target is enabled by this change.
- No live forge, CI, Teams, deploy or evidence-key acceptance is claimed here.
  The first live staging change is a separate operator acceptance artifact, and
  the phase is incomplete until one low-risk change reaches `DEPLOYED` with an
  offline-verified bundle.

## Verification

`go test ./internal/forge/... ./internal/factory/... ./cmd/factory/...` covers
the negative ingress tests (bad signature, stale and future-dated timestamps,
refreshed timestamp on an old body, rewritten delivery id, replayed delivery,
stale-claim crash-window retry, oversize body before decode including a chunked
unknown-length body, rate bound before decode, method and rate refusal audit
bounding and rotation), payload authority refusal and execution-selector
ignoring with durable evidence, invalid-payload 400 mapping versus retryable
503, read-only and unverified actor refusal, duplicate convergence, scheduled
sponsor recording and fail-closed behavior, sweep recovery with transient
retry and permanent-refusal cursor advance, non-loopback plaintext refusal,
TLS material validation through the shared loader, lifecycle and forge gating,
start-failure and closed-prior-run recording, and credential separation.

`factory intake status` reports the bind, TLS mode, source adapter registration,
signature-secret validity, clone-credential validity, mapping and lifecycle
state without printing a secret.

`go test ./internal/factory/...` additionally covers the delivery wiring:
idempotent publication with the exact artifact and run-evidence digests in the
pull-request body and evidence comment, the pending required status, promotion
of a draft pull request before a merge, provider reviews mapped to durable
approvals only with a forge-resolved permission, bot/read-only/unverified/
stale-head/superseded/comment refusals, Teams decisions refused until the forge
resolves the linked login's permission, binding mismatches refused, CI
current/stale/unsigned/pending-timeout behavior, a failed writeback leaving
factory truth unchanged, the disabled-by-default configuration and credential
separation.

Merge coverage includes the full gate (policy, current approvals, artifact,
published head, base branch and base revision, mergeability), success-before-
dispatch status maintenance, a branch protection rule that requires the
context, the durable operation receipt written before the provider call,
operation-id reconciliation, the external-merge and `PreExisting` paths with
deploy block/revert evidence, dry-run recording with no provider call, and
cancellation reconciliation for a merge phase cancelled before dispatch, with a
lost answer, or after a verified merge.

Deploy coverage includes the disabled-by-default configuration and the
absence of any enabled target, the owner-only credential and endpoint/path
validation, the forge-mapping target/environment cross-check, the receipt
written before dispatch, a duplicate event converging on one receipt, a lost
response reconciled by operation id to one effect, a worker restart resuming
from the receipt without redeploying, a pending target ending `BLOCKED` rather
than `DEPLOYED` and a dispatch timeout never becoming success, an independent
observation mismatch refusing completion, a target with no deploy step
completing `MERGED_NO_DEPLOY`, dry-run recording with no HTTP call, the
single-flight per-target lock, the refusal before dispatch with no prior
baseline or no merge evidence, a safe rollback followed by rework until a
linked revert or deploy block, a forward-only migration ending `NEEDS_HUMAN`
with no automatic restore, and a failed rollback ending `ROLLBACK_FAILED` with
an alert and no completion.

It also covers the publication remediation: clone-URL-to-slug normalization
through a real intake URL value, the host-side apply/commit/push flow against a local
bare repository with capture-tree object-id verification and a credential that
never enters argv or an error, refusal of a redacted or unprovable capture with
the redacted reason recorded on the review target, a tree-identical
full-index capture being accepted, binary/mode/rename fixtures, convergence on
an existing deterministic branch and refusal to move a published one, git
diagnostic scrubbing, XDG global-config isolation, legacy review-target record
reads, drain-loop cancellation and disabled-start, published-head binding for
review, status, approval and CI, revision-keyed publication records, the
scheduled outbox drain, the configured Teams card expiry, Teams decision
re-signaling, idempotent refusal evidence, durable provider-review refusal
records, and the `GetVersion` gate for earlier histories.
