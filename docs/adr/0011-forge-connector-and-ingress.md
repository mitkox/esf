# ADR 0011 — Forge connector and ingress boundary

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Factory engineering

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
| `repository`, `revision`, `harness`, `executable` | Ignored and recorded in the change audit; the operator mapping wins |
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
`<timestamp>.<raw body>` (the timestamp is Unix seconds) with a constant-time
comparison, a bounded replay
window (past and future), a body cap enforced before decode, and a per-listener
request-rate bound. The timestamp is covered by the MAC, so replaying an old
body with a refreshed timestamp does not verify.

A non-loopback bind without TLS is refused by the shared
`internal/httpsecurity` rule. The HMAC key is read through
`internal/secretfile`; the listener reports its bind and signature state
without printing the key. Every accepted, refused or duplicated delivery is
recorded in a forge-scoped audit trail, because a refused request has no change
to attach an audit entry to.

Deduplication has two independent indexes:

- a delivery index, so a replayed provider delivery id is refused;
- a work-item revision index, so two distinct deliveries of the same revision
  converge on one change instead of starting two lifecycles.

A reconciliation sweep lists work items modified since a durable cursor minus a
lookback and runs them through the same path. The cursor advances only when
every item in the window succeeded, so a failed item is retried rather than
skipped; successful items converge through the revision index.

### 4. Actor permission is resolved by the provider

The requester is resolved through the source adapter, and the provider's write
permission on the mapped repository decides whether intake proceeds. A
read-only collaborator, an unverified account or an unresolved requester starts
no change and leaves a failed audit entry. The payload's account-type claim is
evidence for that resolution, never authority.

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
reports a workflow it did not start.

## Consequences

- The connector contract is testable without a provider: the webhook, schedule,
  CLI, dedupe store, audit trail and sweep are exercised against fake sources.
- A provider adapter (the GitHub reference adapter) is follow-up work. Until it
  registers its kind, `factory intake webhook` refuses to start: the ingress
  boundary exists, but no binary in this change can resolve a provider actor.
- Link- and identity-bearing fields (risk tier, policy digest, approvals) are
  not accepted from intake at all; later units compute or record them.
- Intake does not claim production qualification. It proves the contract,
  normalization, transport and dedupe behavior in unit and command tests. Live
  provider evidence remains a separate acceptance artifact.

## Verification

`go test ./internal/forge/... ./internal/factory/... ./cmd/factory/...` covers
the negative ingress tests (bad signature, stale timestamp, refreshed timestamp
on an old body, replayed delivery, oversize body before decode, rate bound
before decode), payload authority refusal and execution-selector ignoring,
read-only actor refusal, duplicate convergence, scheduled sponsor recording and
fail-closed behavior, sweep recovery, non-loopback plaintext refusal, lifecycle
gating, start-failure recording and credential separation.

`factory intake status` reports the bind, TLS mode, source adapter registration,
signature-secret validity, clone-credential validity, mapping and lifecycle
state without printing a secret.
