#!/usr/bin/env python3
"""Observe one continuously running worker and its dedicated staging workload."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time

from qualification_measurements import SOAK_STATES, WorkerProbe, check_run, check_sandboxes, worker_arguments


def utc_now():
    return datetime.now(timezone.utc)


class RunObserver:
    """Track finalizations independently of their workflow completion timestamps."""

    def __init__(self, data_dir, started):
        self.data_dir = data_dir
        self.started = started
        self.processed = {}
        self.pending = set()
        self.completed = set()

    def reconcile_submissions(self, path):
        # A request can fail before the worker creates its first artifact.
        # Only the workload knows the full set of submitted IDs.
        raw = path.read_bytes()
        ids = json.loads(raw)
        if (not isinstance(ids, list) or not all(isinstance(item, str) for item in ids)
                or len(ids) != len(self.completed) or set(ids) != self.completed):
            raise ValueError("submitted runs do not match completed manifests")
        return {"submitted_count": len(ids), "submitted_sha256": hashlib.sha256(raw).hexdigest()}

    def finished(self, end):
        runs = self.data_dir / "runs"
        if not runs.is_dir():
            return
        for directory in sorted(runs.iterdir()):
            run_id = directory.name
            path = directory / "run.json"
            try:
                info = path.stat()
            except FileNotFoundError:
                self.pending.add(run_id)
                continue
            # The artifact store publishes atomically, including activity retries.
            identity = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
            if self.processed.get(run_id) == identity:
                self.pending.discard(run_id)
                continue
            run = json.loads(path.read_text())
            completed = datetime.fromisoformat(run["completed_at"])
            if completed > end:
                self.pending.add(run_id)
                continue
            self.processed[run_id] = identity
            self.pending.discard(run_id)
            if self.started < completed:
                check_run(run, run_id)
                self.completed.add(run_id)
                yield run_id, run.get("change_id"), completed


def observe_work(observer, start, end):
    direct, changes = [], []
    for run_id, change_id, completed in observer.finished(end):
        fresh = start < completed
        if not change_id:
            if fresh:
                direct.append(run_id)
            continue
        if Path(change_id).name != change_id:
            raise ValueError("invalid change ID")
        change = json.loads((observer.data_dir / "changes" / f"{change_id}.json").read_text())
        lifecycle = change["lifecycle"]
        edge = lifecycle["history"][-1]
        earliest = start if fresh else observer.started
        if (change["change_id"] != change_id or change["last_run_id"] != run_id
                or not edge.get("from") or edge["to"] != lifecycle["state"]
                or not earliest < datetime.fromisoformat(edge["at"]) <= end
                or edge["to"] not in SOAK_STATES):
            raise ValueError(f"{change_id} lacks a successful lifecycle transition in this interval")
        if fresh:
            changes.append((change_id, edge["to"]))
    if not direct or not changes:
        raise ValueError("each interval needs fresh direct and lifecycle work")
    return {"run_id": direct[-1], "change_id": changes[-1][0], "transition": changes[-1][1],
            "direct_count": len(direct), "lifecycle_count": len(changes)}


def checkpoint(output, record):
    temporary = output / "results.tmp"
    temporary.write_text(json.dumps(record, indent=2) + "\n")
    temporary.replace(output / "results.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--submitted-runs", type=Path, required=True, help="workload's closing JSON array of submitted run IDs")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cadence-seconds", type=int, required=True, help="maximum interval between observations")
    worker_arguments(parser, required=True)
    args = parser.parse_args()
    if args.cadence_seconds <= 0:
        parser.error("--cadence-seconds must be positive")
    if args.submitted_runs.exists():
        parser.error("--submitted-runs must be created by the workload during this soak")
    args.factory = args.factory.resolve(strict=True)
    worker = WorkerProbe(args)
    args.output.mkdir(parents=True, exist_ok=False)
    record = {"schema": "esf-soak/v1", **worker.metadata, "cadence_seconds": args.cadence_seconds,
              "interrupted": True, "samples": []}
    checkpoint(args.output, record)
    previous = utc_now()
    observer = RunObserver(args.data_dir, previous)
    tick = time.monotonic()
    first_tick = None
    while True:
        # Leave ten percent of the declared maximum interval for observation.
        tick += args.cadence_seconds * 0.9
        time.sleep(max(0, tick - time.monotonic()))
        check_sandboxes(args.factory, args.config, worker)
        observed = utc_now()
        elapsed = time.monotonic()
        if not 0 < (observed - previous).total_seconds() <= args.cadence_seconds:
            raise ValueError("soak observation missed its cadence")
        work = observe_work(observer, previous, observed)
        record["samples"].append({"at": observed.isoformat(), "worker_id": worker.metadata["worker_id"],
                                  "unexpected_failures": 0, "unreconciled_sandboxes": 0, **work})
        if first_tick is None:
            first_tick, first_time = elapsed, observed
        if elapsed - first_tick >= 86400 and (observed - first_time).total_seconds() >= 86400:
            if observer.pending:
                raise ValueError(f"pending run manifests: {sorted(observer.pending)}")
            record.update(observer.reconcile_submissions(args.submitted_runs))
            record["interrupted"] = False
            checkpoint(args.output, record)
            return 0
        checkpoint(args.output, record)
        previous = observed


if __name__ == "__main__":
    raise SystemExit(main())
