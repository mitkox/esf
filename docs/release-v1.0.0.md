# ESF 1.0.0 GA readiness and acceptance

This is the acceptance program for ESF 1.0.0. It replaces the 0.6.0
qualification guide for this release. The product changed substantially across
the 1.0.0 release candidates, so 0.5.0 measurements, upgrade paths, and
acceptance scenarios are historical only. They are not a baseline, comparison,
or migration source for 1.0.0.

## Candidate and baseline

| Item | Value |
| --- | --- |
| Proposed distribution | `v1.0.0-rc.7`, subject to freeze and release approval |
| Candidate commit | Unassigned until the reviewed master tree passes CI |
| Baseline commit | `7caa2deff7b15293ff4bab30bfed3fa6239df02a` |
| Embedded version | `1.0.0` in RC and stable binaries. RC filenames carry the prerelease suffix. |
| Product baseline | `v1.0.0-rc.5` |
| Qualification manifest | Required; schema `esf-qualification/v1` |

The product today is the forge-native change factory: a durable change
lifecycle, risk-tiered policy and approvals, GitHub delivery, a merge gate,
receipted deploy and rollback, signed change evidence, the lifecycle console
and CLI, and the existing direct-run factory. The proposed candidate adds
[protected work orders](industrial-work-orders.md) as a separate opt-in
path that ends at human attestation. Complete the [site exercises](order-qualification.md)
before enabling it. Track them separately from release qualification.

A V2 lab qualification result from `scripts/esf-v2-lab-qualification.sh` and
the [v2-lab-qualification record](v2-lab-qualification.md) is only a dedicated
host-pilot gate record; it is not ESF 1.0.0 release qualification, does not
cover the listed deferrals (including this release program), and never
authorizes merge, deployment or release. Missing, failed or unproven mandatory
R21 gates keep lab qualification not passed and protected admission closed.

Every comparison uses the `v1.0.0-rc.5` baseline:

- performance compares the 1.0.0 build with rc.5 on the same host and fixture;
- restore, replay, and upgrade drills start from rc.5 state;
- the migration drill moves rc.5 to 1.0.0, not 0.5.0 to 1.0.0;
- live acceptance starts from a current staging repository and the current
  lifecycle configuration.

## Acceptance program

The qualification manifest must bind every gate to the candidate commit and
must name `baseline_release: v1.0.0-rc.5`. The verifier requires the exact baseline commit
above, a later distribution on a different commit and the expected candidate
Release dispatch ID.

### 1. Source and release set

- Clean checkout at the tagged commit.
- Two builds of all eight candidate files compare byte for byte.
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

- Exercise CLI and scheduled intake. Duplicate and out-of-order deliveries
  converge on one normalized change. Signed webhook intake is excluded.
  Verify that the missing provider Source prevents listener startup. The
  forge maintainer tracks [#101](https://github.com/mitkox/esf/issues/101). The exclusion
  expires at 1.0.1 delivery or 2027-01-31, whichever comes first.
- Exercise a supported repository and the pinned model agent. Exclude private
  cloning until a distinct read-only credential and an actual clone are proven.
  Record separate live observations for Teams or additional harnesses if claimed.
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
- Safe rollback restores the prior revision with an advanced generation.
  Verify the matching revert or durable deploy block before completion.
  Escalate unsafe and forward-only cases and retain the migration outcome.
- The signed evidence bundle verifies offline and records explicit non-claims.

The live staging acceptance already run for rc.5 is the reference example:
GitHub PR `mitkox/esf-staging-acceptance#2`, merge commit
`79f92c1ad5b59b64e4b3ac163226af718b1e3a5d`, deployment
`8357574724`, and an offline-verified bundle. That exercise used conformance
and automatic approval. Repeat with authenticated CI, a provider-verified
human decision and independent workload health. Reconcile the previous
incomplete rollback before reusing its target.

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

Use the [paired measurement procedure](../release/benchmarks.md). Retain the
individual durations, actual worker RSS samples, worker identity, cleanup
observations and source hashes. Reject interruptions or identity changes.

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
- Close all Critical and High product findings. Record each permitted
  scope or dependency decision with an owner, deadline and supporting evidence.
- The review is recorded separately from this acceptance result.

## Manifest and promotion

Keep the ten input gates pending in the frozen inventory. The companion
`esf-qualification/v1` carries the measurements and verdicts. The
[verifier](../scripts/release_qualification.py) requires a unique evidence
record for every gate, supporting observation, platform SBOM and security
assessment. Record candidate and baseline commits, release, distribution,
candidate run ID, inventory digest and every asset and evidence checksum.
Bind the independent review to the evidence index excluding its own report.
Reconcile the raw scanner outputs and private workload submission lists with
the [measurement records](../release/benchmarks.md#image-reports-and-independent-review).

1. After review and successful master CI, obtain approval for an annotated RC
   tag. Pushing that tag publishes the prerelease. Verify its eight assets.
   Dispatch **Release** at the same tag with the exact same version. Compare
   every file byte for byte and retain that dispatch ID and artifact expiry.
2. Run **Candidate images** with matching tag and ref. Publishing to GHCR
   needs separate permission. Pin factory and intake on Linux amd64 and arm64,
   the Cube template on Linux amd64 and each external platform image. Retain
   SBOMs and scans for all eleven image/platform pairs across the six entries.
3. Complete the matrix and independent assessment. Sanitize records and obtain
   publication approval before uploading an evidence commit. Keep raw histories,
   credentials and operator logs private. Dispatch **Verify reviewed qualification
   data** at the same RC tag with `candidate_run_id` and the full
   `evidence_commit`. Only regular evidence blobs and the manifest are read.
4. Dispatch **Attest production qualification** at that RC tag with the same
   candidate ID and the producer's `evidence_run_id`. Verify the signer,
   source ref, commit and subjects independently. Verify the original RC files
   with the unpacked companion and candidate run ID.

```sh
python3 scripts/verify-release-inventory.py --require-qualified \
  --qualification-manifest "$COMPANION/qualification-manifest.json" \
  --artifact-dir "$ASSETS" --distribution "$RC_TAG" \
  --candidate-run-id "$CANDIDATE_RUN_ID"
```

5. Obtain explicit stable approval. Set `ESF_PROMOTION_RUN_ID` to the Release
   dispatch and `ESF_QUALIFICATION_RUN_ID` to the attestation run. Tag
   `v1.0.0` only at the identical commit. Verify that every renamed archive
   retains its RC digest, that the evidence archive matches its manifest and
   that the new checksums and workflow attestations cover the public files.
   A changed source requires a new candidate and new measurements.

## December 12 readiness

**Hold 1.0.0.** The [rc.6 record](../release/qualification/v1.0.0-rc.6.md)
covers the preceding release candidate. Rebuild and repeat qualification
on the [proposed rc.7](release-v1.0.0-rc.7.md) commit. No frozen candidate
has passed the matrix.

| Area | Evidence and remaining work |
| --- | --- |
| Source and security | Published rc.5 checks are historical. Recheck the new toolchains, Python advisories, product scans, licenses and independent review on the release commit. |
| VM | The previous 24-hour fixture completed 714 direct runs with zero reported failures or unreconciled sandboxes. Repeat with lifecycle traffic and recorded worker identity. |
| Kubernetes | An earlier fixture run succeeded. Production readiness failed because the guest OpenCode executable digest was missing. Verify the mounted configuration, guest measurement, stable readiness and both pollers before starting the soak. |
| Agent and staging | The earlier GitHub run proves a fixture path. Real model, human decision, CI, healthy workload and completed rollback remain open. |
| Recovery and performance | Complete restored-state history replay, upgrade, rollback and paired performance on both targets. |
| Distribution | All image, template and companion evidence and release approvals remain outstanding. |
