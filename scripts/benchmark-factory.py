#!/usr/bin/env python3
"""Measure a disposable factory fixture at 1, 4, and 8 concurrent runs."""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import math
from pathlib import Path
import subprocess
import time
import uuid

from qualification_measurements import CONCURRENCIES, WorkerProbe, check_run, check_sandboxes, worker_arguments


TASK = 'Change the greeting from "hello" to "hello factory". Update the tests appropriately so they pass.'


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def rss_bytes(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except FileNotFoundError:
        pass
    return 0


def timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def evidence_bytes(path: Path) -> int:
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())


def start_worker(factory: Path, config: Path, output: Path) -> tuple[subprocess.Popen, object]:
    worker_log = (output / "worker.log").open("w")
    worker = subprocess.Popen(
        [str(factory), "worker", "--config", str(config)],
        stdout=worker_log, stderr=subprocess.STDOUT,
    )
    for _ in range(300):
        if worker.poll() is not None:
            raise RuntimeError(f"factory worker exited during startup; see {output / 'worker.log'}")
        if "factory worker starting" in (output / "worker.log").read_text():
            return worker, worker_log
        time.sleep(0.1)
    raise RuntimeError(f"factory worker did not start; see {output / 'worker.log'}")


def batch(factory: Path, config: Path, repository: Path, revision: str,
          data_dir: Path, output: Path, worker: subprocess.Popen | WorkerProbe, count: int) -> dict:
    probe = worker if isinstance(worker, WorkerProbe) else None
    if probe:
        probe.check()
    processes = []
    started = time.monotonic()
    samples = []
    try:
        for _ in range(count):
            run_id = f"bench-{uuid.uuid4().hex[:20]}"
            with (output / f"{run_id}.log").open("x") as log:
                process = subprocess.Popen([
                    str(factory), "run", "--config", str(config),
                    "--run-id", run_id, "--local-path", str(repository),
                    "--rev", revision, "--task", TASK,
                    "--agent", "conformance", "--verification", "default", "--wait",
                ], stdout=log, stderr=subprocess.STDOUT)
            processes.append((run_id, process))

        while True:
            samples.append(probe.rss() if probe else rss_bytes(worker.pid))
            if not probe and worker.poll() is not None:
                raise RuntimeError("factory worker exited during the benchmark")
            if all(process.poll() is not None for _, process in processes):
                break
            time.sleep(0.1)
    finally:
        for _, process in processes:
            if process.poll() is None:
                process.terminate()
                process.wait()
    wall_seconds = time.monotonic() - started

    runs = []
    for run_id, process in processes:
        manifest_path = data_dir / "runs" / run_id / "run.json"
        if process.wait() != 0 or not manifest_path.exists():
            raise RuntimeError(f"{run_id} failed; see {output / (run_id + '.log')}")
        manifest = json.loads(manifest_path.read_text())
        if probe:
            check_run(manifest, run_id)
            if manifest["baseline_sha"] != revision or manifest["duration"] <= 0:
                raise ValueError(f"{run_id} has a different fixture revision or no run duration")
        conditions = {item["type"]: item for item in manifest["conditions"]}
        agent_message = conditions["AgentCompleted"].get("message", "")
        if (manifest["factory_result"] != "SUCCEEDED"
                or manifest["verification_result"] != "SUCCESS"
                or not manifest["cleanup_result"]["verified"]
                or "attempt=1" not in agent_message.split()):
            raise RuntimeError(f"{run_id} has a failed gate or repeated agent execution")
        start = timestamp(manifest["started_at"])
        ready = timestamp(conditions["SandboxReady"]["last_transition_time"])
        repository_ready = timestamp(conditions["RepositoryPrepared"]["last_transition_time"])
        runs.append({
            "run_id": run_id,
            "duration_seconds": manifest["duration"] / 1e9,
            "sandbox_ready_seconds": (ready - start).total_seconds(),
            "repository_ready_seconds": (repository_ready - start).total_seconds(),
            "evidence_bytes": evidence_bytes(manifest_path.parent),
            "agent_attempts": 1,
            "cleanup_verified": True,
        })
    check_sandboxes(factory, config, probe)
    return {
        "concurrency": count,
        "batch_wall_seconds": wall_seconds,
        "worker_peak_rss_bytes": max(samples),
        "worker_rss_bytes": samples,
        "unexpected_failures": 0,
        **({"worker_id": probe.metadata["worker_id"]} if probe else {}),
        "p50_sandbox_ready_seconds": percentile([run["sandbox_ready_seconds"] for run in runs], 0.50),
        "p95_sandbox_ready_seconds": percentile([run["sandbox_ready_seconds"] for run in runs], 0.95),
        "p50_duration_seconds": percentile([run["duration_seconds"] for run in runs], 0.50),
        "p95_duration_seconds": percentile([run["duration_seconds"] for run in runs], 0.95),
        "retained_evidence_bytes": sum(run["evidence_bytes"] for run in runs),
        "unreconciled_sandboxes": 0,
        "runs": runs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--batches", type=int, help="batches per concurrency, default 1 for smoke or 30 per RC")
    worker_arguments(parser, required=False)
    args = parser.parse_args()
    binding = (args.worker_pid, args.target, args.distribution, args.commit)
    if any(v is not None for v in binding) and not all(binding):
        parser.error("qualification needs --target, --worker-pid, --distribution and --commit")
    if args.batches is None:
        args.batches = 30 if args.target else 1
    if args.batches < (30 if args.target else 1):
        parser.error("at least 30 batches are required for qualification, or one for smoke")
    args.factory = args.factory.resolve(strict=True)
    probe = WorkerProbe(args) if args.target else None
    args.output.mkdir(parents=True, exist_ok=False)
    worker = None
    worker_log = None
    try:
        if not probe:
            worker, worker_log = start_worker(args.factory, args.config, args.output)
        result = {
            **({"schema": "esf-benchmark/v1", **probe.metadata} if probe else {}),
            "fixture_revision": args.revision,
            "batches": [
                batch(args.factory, args.config, args.repository, args.revision,
                      args.data_dir, args.output, probe or worker, count)
                for _ in range(args.batches) for count in CONCURRENCIES
            ],
        }
        (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({"output": str(args.output), "batches": len(result["batches"]) if probe else result["batches"]}, indent=2))
        return 0
    finally:
        if worker is not None:
            worker.terminate()
            try:
                worker.wait(timeout=30)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
        if worker_log is not None:
            worker_log.close()


if __name__ == "__main__":
    raise SystemExit(main())
