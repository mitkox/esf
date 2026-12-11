# ESF 1.0.0 GA readiness and acceptance

This is the acceptance program for ESF 1.0.0. It replaces the 0.6.0
qualification guide for this release. The product changed substantially across
the 1.0.0 release candidates, so 0.5.0 measurements, upgrade paths, and
acceptance scenarios are historical only. They are not a baseline, comparison,
or migration source for 1.0.0.

## Candidate and baseline

| Item | Value |
| --- | --- |
| Candidate | `v1.0.0-rc.5` |
| Source commit | `7caa2deff7b15293ff4bab30bfed3fa6239df02a` |
| Binary and archive version | `1.0.0` |
| Product baseline | `v1.0.0-rc.5` |
| Qualification manifest | Required; schema `esf-qualification/v1` |

The product today is the forge-native change factory: a durable change
lifecycle, risk-tiered policy and approvals, GitHub delivery, a merge gate,
receipted deploy and rollback, signed change evidence, the lifecycle console
and CLI, and the existing direct-run factory. The acceptance below tests that
product. It does not re-run a 0.5.0 feature set.

Every comparison uses the `v1.0.0-rc.5` baseline:

- performance compares the 1.0.0 build with rc.5 on the same host and fixture;
- restore, replay, and upgrade drills start from rc.5 state;
- the migration drill moves rc.5 to 1.0.0, not 0.5.0 to 1.0.0;
- live acceptance starts from a current staging repository and the current
  lifecycle configuration.

## Acceptance program

The qualification manifest must bind every gate to the candidate commit and
must name `baseline_release: v1.0.0-rc.5`. The verifier rejects a final-release
manifest whose baseline is not an RC of the same release, so a 0.5.0 baseline
cannot pass.

### 1. Source and release set

- Clean checkout at the tagged commit.
- Two builds of `esf_factory_1.0.0_*` compare byte for byte.
- Checksums, release manifest, dependency inventory, and CycloneDX SBOM match
  the candidate.
- Exported-tree secret scan reports no leaks.
- The four platform archives contain `LICENSE`, `README.md`,
  `factory.example.toml`, and `factory`; no removed components remain.

### 2. Direct-run and lifecycle-disabled compatibility

- A conformance run passes all deterministic gates and verifies cleanup.
- With the lifecycle disabled, direct `run`, `apply`, review approval, review
  rejection, review timeout, and the legacy `DONE` meaning are unchanged.
- Existing change and run records remain readable.

### 3. Lifecycle and forge acceptance

- Intake from the CLI, schedule, and a signed webhook creates one normalized
  change; duplicate and out-of-order deliveries converge.
- Triage, risk policy, spec artifacts, and digest-bound approvals behave as
  configured; stale, expired, withdrawn, replayed, or wrong-revision approvals
  never authorize a merge.
- Publication creates a real GitHub branch, pull request, required status, and
  evidence comment; the lifecycle reads the provider decision and permission.
- The merge gate binds the approved artifact, head, policy, and base; a moved
  head or a current rejection blocks the merge.
- A verified merge records the provider-readback commit and completion.
- Deploy dispatches to the configured target, and completion requires the
  adapter to observe the deployed revision, an advanced generation, and a
  healthy state. A lost or ambiguous response reconciles to one effect.
- A safe rollback restores the prior revision and generation; a forward-only or
  unsafe rollback ends with the operator and records the migration outcome.
- The signed evidence bundle verifies offline and records explicit non-claims.

The live staging acceptance already run for rc.5 is the reference example:
GitHub PR `mitkox/esf-staging-acceptance#2`, merge commit
`79f92c1ad5b59b64e4b3ac163226af718b1e3a5d`, deployment
`8357574724`, and an offline-verified bundle. Keep that record; GA repeats it
from the 1.0.0 candidate.

### 4. Kubernetes and Helm

- Kind or an equivalent conforming cluster.
- The Helm chart deploys the factory worker and, when configured, the lifecycle
  worker on separate task queues.
- Production probes pass with the configured agent payload and credentials.
- One direct run and one lifecycle change complete through the deployed worker.
- A 24-hour Kubernetes soak records no unexpected failures and no unreconciled
  sandboxes.

### 5. Soak

Both targets must run for at least 24 continuous hours:

| Target | Required evidence |
| --- | --- |
| VM | `duration_seconds >= 86400`, `unexpected_failures: 0`, `unreconciled_sandboxes: 0` |
| Kubernetes | Same fields from the Helm deployment |

The soak exercises repeated factory runs and lifecycle transitions, records
start and finish times, and checks sandbox cleanup on a fixed cadence.

### 6. Restore, replay, and migration

- Restore the artifact root, console state, and Temporal state from a backup of
  the rc.5 baseline.
- Replay retained rc.5 histories with the 1.0.0 build and verify old run and
  change records remain readable.
- Run new work after restore.
- Drain admissions, upgrade rc.5 to 1.0.0, and repeat the read and replay
  checks.
- Restore the baseline snapshots and verify rollback to rc.5.

### 7. Performance

- Run at concurrency 1, 4, and 8 with at least 30 batches per concurrency.
- Both targets record zero unexpected failures and zero unreconciled sandboxes.
- Candidate p95 duration and peak worker RSS are at most 120% of the rc.5
  baseline for the same host, fixture, and configuration.

The historical [v0.5.0 benchmark record](../release/benchmarks.md) is not a
baseline for this gate.

### 8. Security, SBOM, and licenses

- Source and image scans report no Critical or High findings on ESF-built
  artifacts.
- Each inventory image has an immutable digest, a per-platform SBOM, and
  vulnerability evidence.
- The Cube template has a qualified ID, snapshot hash, and matching recipe
  hash.
- Transitive licenses are reviewed and retained.

### 9. Agent acceptance

- A pinned, model-backed harness runs a real task through Cube with the
  production credential path.
- The run succeeds, the deterministic gates pass, cleanup verifies, and no
  credential reaches the sandbox.
- The accepted harness set matches the configured product today; removed
  harnesses are not claimed.

### 10. Independent review

- A read-only independent review covers the candidate file set and the
  qualification evidence.
- Critical and High findings are closed or explicitly retained with owner and
  expiry.
- The review is recorded separately from this acceptance result.

## Manifest and promotion

The qualification manifest is `esf-qualification/v1` with:

- `release`, `baseline_release`, `commit`, and `inventory_sha256`;
- checksums for every release asset and every evidence file;
- all ten gates present; only `passed` is accepted;
- soak and performance target data as described above;
- image digests, per-platform SBOMs, and security evidence;
- the template identity and recipe hash;
- `transitive_licenses: reviewed`.

`scripts/verify-release-inventory.py --require-qualified` validates the
manifest. The `Attest production qualification` workflow then attests the
companion manifest from a successful unpublished release run and an evidence
run. Promotion requires `ESF_PROMOTION_RUN_ID` and
`ESF_QUALIFICATION_RUN_ID`, the same source commit, and the attested rc.5
assets. Tag `v1.0.0` only on that commit and let the `Release` workflow promote
the qualified rc.5 archives without rebuilding them.

## Current status

Updated 2026-12-11. This is a readiness record, not a qualification claim.

| Area | Status |
| --- | --- |
| Source, tests, console, Cube smoke, release workflow | Passed for rc.5 |
| Live staging GitHub acceptance | Passed (record retained separately) |
| VM 24-hour soak | In progress; evidence not yet committed |
| Kubernetes/Helm | Worker deployed and one run passed; production probes need the agent payload |
| Performance | Not run |
| Restore, replay, migration | Not run |
| Security, SBOM, licenses | Failing: CI reports GO-2026-7037 in Go 1.27.4 and PYSEC-2026-4403/4404/4405/4406 in orjson 3.13.0; per-image and license evidence also outstanding |
| Agent acceptance | Blocked by the missing `opencode2` payload on the local host |
| Signed webhook intake | Blocked: no production `Source` adapter; CLI and scheduled intake work |
| Independent final review | Not run |

The 0.5.0 release guide and benchmark record remain in the repository as
history. Do not use them to qualify 1.0.0.
