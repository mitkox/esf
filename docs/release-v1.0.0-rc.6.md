# ESF 1.0.0-rc.6

This candidate targets operators testing the upgrade from [rc.5](release-v1.0.0-rc.5.md).
The [qualification record](../release/qualification/v1.0.0-rc.6.md) lists the
outstanding checks. Production use requires an attested companion for these
exact assets and a separate deployment decision.

## What changes

- The worker checks its configured queues against the Helm deployment before
  polling. The runtime includes Git, HTTPS roots and a shell for publication as
  a non-root user. Keep the root filesystem read-only and mount writable,
  executable temporary storage. Allow the worker to reach the approved Git
  origin, provider API, Temporal and Cube endpoints.
- Intake and ordered status delivery recover after interrupted writes.
  Approvals, provider permissions, CI context and policy are checked again
  before dispatch. A CLI operator cannot substitute for a required reviewer.
  Test a withdrawn decision, stale card and lost dispatch response before
  enabling automated delivery.
- A verified rollback becomes the next deployment baseline. Completion also
  requires a matching revert or durable deploy block. Reconcile ambiguous
  outcomes by operation ID before any retry. Malformed or mismatched historical
  receipts require investigation.
- The CLI and console verify signed evidence against the recorded change.
  Keep prior verification keys. Superseded bundles can be archived by digest
  under `changes/evidence/archive/`. The current retention preview omits
  archives. Account for them in backup and storage planning. Regenerate any
  old retention preview before applying it.
- Rebuild the guest template and remeasure executable hashes. Prime validates
  the full event stream before reporting success. See the [component record](../release/qualification/v1.0.0-rc.6.md)
  for versions and security limits.

## Upgrade and recovery

1. Drain admissions, outstanding external operations and both Temporal queues.
   Save the rc.5 binaries, images, chart values, configuration, keys, artifact
   root, console and database state together. Keep a restorable copy offline.
2. Restore to isolated storage. For PostgreSQL 19 select a fresh volume using
   `POSTGRESQL_DATA_VOLUME` and migrate with supported PostgreSQL tooling.
   Never attach a PostgreSQL 18 data directory to a 19 server. Check both
   Temporal databases and visibility before moving any worker.
3. Build a Linux amd64 Cube template with the pinned recipe. Match the guest
   digest in `[harnesses.opencode2].binary_sha256`. Test CubeEgress with the
   actual model endpoint and verify cleanup. Review the selected policy's
   `allow_out` and `sandbox.runtime_allow_out` together. Agents retain
   setup destinations on the policy list. Check that the mounted TOML
   and chart enable the same pollers on distinct queues.
4. Replay saved direct and lifecycle histories offline with retained payload
   keys. Verify existing changes, evidence and a new direct run with lifecycle
   disabled. Enable staging features individually and follow the
   [acceptance program](release-v1.0.0.md).
5. If checks fail, stop admissions and workers, reconcile provider effects
   and restore the matching rc.5 snapshots and credentials together. Verify
   queues, workload revision, deployment generation, signed evidence and
   sandbox cleanup before resuming. Database restore cannot undo an external
   merge or deployment.

## Scope and security

CLI and scheduled intake are in scope. Signed webhook intake lacks a provider
Source and refuses startup. The forge maintainer owns
[#101](https://github.com/mitkox/esf/issues/101) until
1.0.1 ships or 2027-01-31, whichever comes first. Private repository cloning
with a separate read credential remains unqualified. Optional harnesses and
Teams require their own live acceptance. The Cube template targets Linux amd64.
The CLI archives target Linux and macOS on amd64 and arm64.

Optional DSPy tools retain the [time-limited audit exceptions](../release/qualification/v1.0.0-rc.6.md#security).
Keep those tools disabled where their data exposure is unacceptable. The
exceptions cannot waive a Critical or High finding in an ESF-built artifact.
