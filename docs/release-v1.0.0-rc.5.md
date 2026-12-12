# ESF 1.0.0-rc.5 — forge-native change factory

1.0.0-rc.5 is the release candidate after
[1.0.0-rc.4](release-v1.0.0-rc.4.md). It adds the forge-native change factory
as the next product phase and carries the review fixes from that delivery. The
direct `factory run` path is unchanged, and every lifecycle, forge, deploy, and
evidence section stays disabled until an operator enables it.

The binary, archive, chart, Python, and image versions stay **1.0.0**; the
distribution tag is **v1.0.0-rc.5** at commit
`7caa2deff7b15293ff4bab30bfed3fa6239df02a`. Runs produced by this build record
`factory_version = 1.0.0`. Production qualification remains incomplete; the
GA acceptance program is in [release-v1.0.0.md](release-v1.0.0.md).

## What changed

- **Intake:** one work-item contract, operator mapping, signed webhook
  validation, dedupe and reconciliation, CLI and scheduled intake, and durable
  lifecycle entry.
- **Risk and approvals:** deterministic risk tiers computed from the captured
  patch, versioned spec artifacts, digest-bound single-use approvals, policy
  snapshotting, and re-resolution before a decision is applied.
- **Forge delivery:** a GitHub adapter for branches, pull requests, required
  statuses, comments, review and permission reads; authenticated CI result
  ingestion; a durable ordered status outbox; and signed Microsoft Teams card
  approvals.
- **Merge gate:** approval, artifact, head, spec, policy, and base binding; a
  per-repository lock; a durable operation receipt before dispatch; moved-head
  and external-merge handling; and reconciliation.
- **Deploy and rollback:** a generic HTTP deploy contract, receipt before
  dispatch, independent revision and generation observation, safe rollback,
  forward-only handling, and recovery.
- **Evidence:** a signed `esf.change-evidence/v1` bundle, offline verification,
  key rotation, retention, and a console allowlist.
- **Operations:** read-only lifecycle console views and the audited
  `factory lifecycle` operator CLI. Approval and rejection remain provider
  decisions; the CLI has no command that can manufacture one.
- **Packaging and docs:** ADRs 0010–0013, updated architecture and operator
  guides, configuration migration, systemd and Helm packaging, and the
  lifecycle acceptance demo.

## Validation

- `go build ./...`, `go test ./...`, `go vet ./...`, `gofmt`, and
  `go test -race ./...` passed.
- Console tests and the embedded build passed; Cube smoke and factory doctor
  passed with zero leaked sandboxes.
- The existing lifecycle-disabled acceptance and the nine-scenario
  fake-provider lifecycle demo passed, and every demo bundle verified offline.
- The `ce-code-review` run for the delivery completed with verdict
  **Ready with fixes**; its confirmed findings were fixed in the final commits.
- A live staging acceptance passed on 2026-12-07: change
  `forge-75917175fce7cb3f4e30322ae07572cd` ran through Cube implementation,
  deterministic gates, GitHub PR
  [mitkox/esf-staging-acceptance#2](https://github.com/mitkox/esf-staging-acceptance/pull/2),
  merge commit `79f92c1ad5b59b64e4b3ac163226af718b1e3a5d`, a GitHub Actions
  deployment, independent revision and generation observation, and a signed
  evidence bundle whose offline verdict was `VERIFIED`. A first attempt
  exercised the observed-mismatch path and verified a safe rollback.

The release workflow rebuilt and attested the distribution assets from the
tagged commit. The published release has the four platform archives, checksums,
the release manifest, dependency inventory, and SBOM.

## Known gaps before GA

- The signed webhook intake has no registered provider `Source` adapter yet;
  CLI and scheduled intake work.
- The private-repository read-only clone credential is validated and
  documented but not wired into repository preparation.
- The GA acceptance program has not run: 24-hour VM and Kubernetes soak,
  restore/replay and migration drills, performance, per-image SBOM and
  vulnerability qualification, image and template publication, arm64 template,
  transitive-license review, model-backed agent acceptance, and the final
  independent release review.
- Retained review findings: cancelled-merge status demotion, a residual
  approval-consume atomicity window, outbox recovery after retry exhaustion,
  and missing lifecycle worker registration tests.

## Upgrade notes

- Nothing enables itself. Keep `[lifecycle]`, `[forge]`, `[forge.github]`,
  `[deploy]`, and `[evidence]` disabled until the operator has configured and
  validated them.
- The lifecycle worker uses a task queue separate from the direct-run queue.
  Drain direct-run work before changing the topology.
- The configuration schema remains 1. `factory config migrate` preserves
  comments and values, and `factory config validate` reports unsupported
  sections instead of silently ignoring them.
- An operator configuration that still names a removed harness or an
  unsupported section fails validation as before.

This candidate does not claim production qualification. The current GA
acceptance requirements and the promotion procedure are in
[release-v1.0.0.md](release-v1.0.0.md).
