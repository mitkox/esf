# Factory benchmarks and soak collection

## 1.0.0 collection procedure

This procedure describes the measurements required for [1.0.0
qualification](../docs/release-v1.0.0.md). No 1.0.0 results are recorded here.

Use Python 3.11 or newer on Linux. For each of `vm` and `kubernetes`, use
dedicated staging resources. Verify the release artifacts, running image,
template, credentials and worker readiness before measuring. Confirm that
the selected worker is the sole poller on its direct and lifecycle queues.
The collectors can check process identity but cannot infer queue ownership.
Keep unrelated workloads off the measured Cube service. Each cleanup check
requires `factory get sandboxes --json` to return `[]`. A live sandbox with
unknown ownership leaves the measurement incomplete. Investigate its
origin before any cleanup.

- Set `FACTORY` to an absolute path to the exact CLI binary running as the
  worker and `WORKER_PID` to that worker's Linux PID. The collectors compare
  the executable hashes, recheck the CLI digest each batch or observation,
  check the embedded release and commit, and detect PID reuse using the
  process start time and executable inode.
- Set `CONFIG` to the worker's explicit `--config` file and `DATA_DIR` to
  its `[storage].data_dir`. Use matching settings for the CLI and worker,
  without environment overrides of storage, queues or service endpoints.
  The collector checks the TOML file and storage directory, and does not
  read the worker's environment.
- On the VM, run as an authorized observer in the worker's PID namespace.
  On Kubernetes, arrange an authorized Python observer in the same PID
  namespace with the same storage and fixture mounts. The packaged worker
  image does not include Python. Both targets require access to
  `/proc/sys/kernel/random/boot_id` and the worker's `exe`, `stat`, `status`,
  `cmdline`, `root` and `cwd` under `/proc/$WORKER_PID`. If that access is
  unavailable, leave the measurements open. Keep the staging worker running
  throughout a collection and use a new output directory for each invocation.

### Paired runs

On each target collect first from `v1.0.0-rc.5` at
`7caa2deff7b15293ff4bab30bfed3fa6239df02a`, then from the frozen candidate.
Set `RC_TAG` and `RC_COMMIT` for the installed build each time. Use the same
host and boot, configuration, resource limits, template and fixture for
the pair. On Kubernetes, keep both builds on the same node. Set `FIXTURE`
to the absolute local path of the disposable `testdata/e2e-repo` fixture
and `FIXTURE_SHA` to its full commit hash. Register that exact canonical
directory in `[repositories].local_paths`. Mount it at the same path for
the CLI and worker.

```sh
python3 scripts/benchmark-factory.py \
  --factory "$FACTORY" --config "$CONFIG" --data-dir "$DATA_DIR" \
  --repository "$FIXTURE" --revision "$FIXTURE_SHA" \
  --target "$TARGET" --worker-pid "$WORKER_PID" \
  --distribution "$RC_TAG" --commit "$RC_COMMIT" \
  --batches 30 --output "$BENCH_DIR"
```

Each invocation submits 30 batches at each concurrency of 1, 4 and 8.
The collector reads individual run durations from the manifests and
samples the worker's `VmRSS` about every 100 ms while waiting. It writes
`results.json` only after all batches pass. Inspect private logs and
reconcile outstanding runs and sandboxes after any failure.

For a quick smoke test, omit `--target`, `--worker-pid`, `--distribution`,
`--commit` and `--batches`. This starts a local worker on an otherwise
unused queue, runs one batch at each level, then stops the worker. Smoke
results are excluded from qualification.

### Continuous soak

Observe the frozen candidate on each target, separately from benchmarking.
Use a staging workload that repeatedly completes both a direct run without
a change ID and a new lifecycle change reaching `DEPLOYED` or
`MERGED_NO_DEPLOY`. Start that work after observation begins. The collector
observes the resulting run and change records. It never submits work or
approves changes.

```sh
python3 scripts/collect-qualification-soak.py \
  --factory "$FACTORY" --config "$CONFIG" --data-dir "$DATA_DIR" \
  --target "$TARGET" --worker-pid "$WORKER_PID" \
  --distribution "$RC_TAG" --commit "$RC_COMMIT" \
  --cadence-seconds 300 --submitted-runs "$PRIVATE_DIR/submitted.json" \
  --output "$SOAK_DIR"
```

Choose a maximum gap that accommodates a complete cycle. With 300 seconds,
observations are scheduled every 270 seconds, leaving 30 seconds for
collection overhead. Complete both kinds of work within each interval,
including the final lifecycle transition. Leave the service quiet at
observation time for the cleanup check. Each sample records its actual
UTC time. The 24-hour clock starts at the first successful sample.

Have the workload record each direct and child run ID at submission time,
including submissions that fail before producing artifacts. Stop submitting
after the last pair of runs for the final interval. Before the final
observation, atomically rename the complete JSON array of unique IDs to the
previously absent `--submitted-runs` path. Keep the list private for review.
The collector requires an exact match to completed runs in this window and
exports only the submission count and the file's SHA-256 digest.

The collector checkpoints `results.json` with `interrupted` set to true.
Keep run directories intact throughout collection. The collector checks
manifests that arrive late for failures since collection started. Only
work completed within the current interval counts toward that sample.
Every observed run directory must have a final manifest before the
collector clears `interrupted` after 86,400 continuous seconds on both UTC
and monotonic clocks. After a restart, missed interval or failed run,
preserve the incomplete record privately and start a fresh measurement.

### Qualification evidence

Review the six completed `results.json` files for sensitive identifiers.
Compare each `worker_sha256` to the verified release binary for the
target's platform and commit. Retain the match in the private index.
Keep logs, raw histories, configuration, keys and private receipts outside
the evidence package. Give each reviewed file a distinct name under
`evidence/`, include its SHA-256 in the manifest and reference the four
benchmark files from `performance` and two soak files from `soak_24h`.
The VM and Kubernetes soak files must identify separate workers. Use
distinct direct run IDs and change IDs across both soaks.

For each target and concurrency, pool individual durations by build and
take nearest rank `ceil(0.95 * run_count)` in ascending order, counting
from one. Take the largest worker RSS sample in bytes across those batches.
Report `batches` and both `baseline_` and `candidate_` values for
`p95_duration_seconds` and `peak_worker_rss_bytes`. Both candidate values
must be at most 120% of their paired baselines. For each soak report
`duration_seconds` from the first to last observation. Both gates require
zero `unexpected_failures` and `unreconciled_sandboxes` for every result.
The verifier recomputes these summaries from the submitted observations.

### Image reports and independent review

For each inventory image and platform, list its SBOM files under
`images[name].sboms[platform]`. In `images[name].platforms[platform].security_evidence`,
list the assessment JSON first, followed by one or more scan reports.
Include each file under `evidence/` with its own checksum in the manifest.
The assessment uses these fields.

| Field | Required value |
| --- | --- |
| `schema` | `esf-image-assessment/v1` |
| `name`, `platform` | Inventory image key and platform such as `factory` and `linux/amd64` |
| `index_digest`, `digest` | Image index and platform manifest digests respectively, including `sha256:` |
| `sboms`, `scans` | Two maps from each report's relative path to its lowercase SHA-256 hex checksum. Exclude the assessment itself. |
| `status` | `completed` |
| `high`, `critical` | Measured nonnegative integer counts. Both must be zero for `factory`, `intake` and `cube_template`. |

The independent reviewer checks the subjects and counts against the
reports. Compute `reviewed_evidence_sha256` from the manifest's `evidence`
map after removing the paths listed in `supporting.independent_review.evidence`.
Hash the bytes from `json.dumps(index, sort_keys=True, separators=(",", ":")).encode()`
with SHA-256 and use lowercase hex. Record that digest and `reviewer` in
`supporting.independent_review` and in its first checksummed evidence file.
That file is an `esf-qualification-record/v1` with `kind` set to
`independent_review`, the candidate `distribution` and `commit`, written
`observations` and the reviewer's `verdict`. A passing packet requires
`verdict` and the manifest review `status` to both be `passed`. Reassess
any changed evidence before issuing a new review.

## v0.5.0 benchmark record

> **Historical:** these are v0.5.0 measurements. They are not a baseline or
> comparison for 1.0.0. The 1.0.0 performance baseline is `v1.0.0-rc.5`; see
> [the 1.0.0 GA acceptance program](../docs/release-v1.0.0.md).

Local measurements on 26 September 2026 use the pinned Go 1.27.1 and Vite
8.3.1 toolchains. The release archives came from `v0.5.0-test6`; they are
unqualified dry-run artifacts. Sizes are bytes unless stated otherwise.

| Item | Measured | Method |
| --- | ---: | --- |
| Linux/amd64 factory binary | 31,711,392 | Extracted stripped binary |
| Linux/amd64 Machinist binary | 13,578,400 | Extracted stripped binary |
| Linux/amd64 factory archive | 11,332,713 | `esf_factory` tar.gz |
| Linux/amd64 combined archive | 17,142,266 | `esf_combined` tar.gz |
| Factory archive saving | 33.9% | Relative to combined archive; target ≥25% |
| Initial frontend JavaScript, integrated unoptimized | 97.71 kB gzip | Vite build output recorded before route splitting |
| Initial frontend JavaScript, current | 77.03 kB gzip | Vite build output after route splitting |
| Initial frontend JavaScript reduction | 21.2% | Target ≥20%; remeasure from frozen RC inputs |
| Factory runtime image | 12,246,262 | Local `docker image inspect .Size` |
| Console runtime image | 6,619,613 | Local `docker image inspect .Size` |
| Managed-worker image | 70,083,856 | Local `docker image inspect .Size` |
| Optional intake image | 150,640,413 | Local `docker image inspect .Size` |
| Cube template image | 167,806,125 | Local `docker image inspect .Size`; not imported into a live Cube cluster |

### Local VM concurrency fixture

`scripts/benchmark-factory.py` ran the deterministic `testdata/e2e-repo`
fixture at revision `c73b463deadf2f30216635cf9d3c0672526685e2` on the same
host against CubeSandbox 0.7.2 and Temporal 1.32.0. Each trial asked the
conformance agent to change `hello` to `hello factory`; independent `build.sh`
and `test.sh` gates checked the patch. The old-template comparison used the
same factory binary, fixture, and host, but installed Git, CA certificates,
and pip during each run. The pinned template contains those tools already.

| Concurrent runs | Template | Batch wall time | P95 repository ready | P95 run duration | Worker peak RSS | Evidence per run |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Old | 10.12 s | 9.22 s | 9.92 s | 47.9 MB | 9.7 kB |
| 1 | Pinned | 1.30 s | 0.43 s | 1.10 s | 46.7 MB | 9.7 kB |
| 4 | Old | 16.95 s | 15.86 s | 16.77 s | 54.3 MB | 9.7 kB |
| 4 | Pinned | 2.21 s | 0.53 s | 1.96 s | 55.9 MB | 9.7 kB |
| 8 | Old | 21.97 s | 20.96 s | 21.70 s | 58.4 MB | 9.7 kB |
| 8 | Pinned | 2.31 s | 0.72 s | 2.06 s | 63.9 MB | 9.7 kB |

All 26 runs passed verification with one agent attempt and verified cleanup;
no factory-owned sandboxes remained after any batch. P95 uses nearest rank
within each 1-, 4-, or 8-run batch, so these are preliminary measurements.
The old template is a preparation comparison, not a pre-optimization ESF
version. Cube RSS, Kubernetes runs, output-limit behavior, repeated samples,
the 24-hour soak, and the full regression gate remain open. The production
release verifier therefore keeps the performance and soak gates closed.
