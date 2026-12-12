"""Recompute the qualification summaries from sanitized target observations."""

from datetime import datetime, timedelta
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tomllib


TARGETS = ("vm", "kubernetes")
CONCURRENCIES = (1, 4, 8)
SOAK_STATES = ("DEPLOYED", "MERGED_NO_DEPLOY")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
PROC = Path("/proc")


def worker_arguments(parser, *, required):
    parser.add_argument("--target", choices=TARGETS, required=required)
    parser.add_argument("--worker-pid", type=int, required=required, help="already running factory worker")
    parser.add_argument("--distribution", required=required, help="release candidate tag")
    parser.add_argument("--commit", required=required, help="full expected release commit")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class WorkerProbe:
    """Observe an existing Linux worker in the collector's PID namespace."""

    def __init__(self, args):
        self.proc = PROC / str(args.worker_pid)
        self.process = self._identity()
        command = (self.proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
        _check("worker" in command[1:] and "--config" in command, "expected a worker with an explicit --config path")
        self.worker_config = self._worker_path(Path(command[command.index("--config") + 1]))
        storage = tomllib.loads(self.worker_config.read_text()).get("storage", {})
        data_dir = self._worker_path(Path(storage.get("data_dir", ".factory")))
        _check(data_dir.samefile(args.data_dir), "observed data directory differs from the worker config")
        self.config = args.config
        self.factory = args.factory
        binary = sha256(self.proc / "exe")
        _check(sha256(args.factory) == binary, "collector CLI and worker binaries differ")
        version = json.loads(subprocess.check_output([str(args.factory), "version", "--json"], text=True))
        _check(version["release"] == "1.0.0" and re.fullmatch(r"[a-f0-9]{40}", args.commit)
               and version["commit"] == args.commit, "worker release or commit mismatch")
        _check(re.fullmatch(r"v1\.0\.0-rc\.[1-9][0-9]*", args.distribution), "expected a 1.0.0 RC tag")
        host = sha256(PROC / "sys/kernel/random/boot_id")
        worker = hashlib.sha256(f"{host}:{args.worker_pid}:{self.process}".encode()).hexdigest()
        self.metadata = {
            "target": args.target, "worker_id": worker, "worker_sha256": binary, "host_id": host,
            "distribution": args.distribution, "commit": args.commit, "config_sha256": sha256(args.config),
        }
        self.check()

    def _worker_path(self, path):
        if path.is_absolute():
            return self.proc / "root" / path.relative_to("/")
        return self.proc / "cwd" / path

    def _identity(self):
        # The command in parentheses may contain spaces. starttime is field
        # 22, counted from field 3 after its closing parenthesis.
        start = (self.proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
        executable = (self.proc / "exe").stat()
        return start, executable.st_dev, executable.st_ino

    def check(self):
        _check(self._identity() == self.process, "worker changed during collection")
        _check(sha256(self.factory) == self.metadata["worker_sha256"], "collector CLI changed during collection")
        _check(sha256(self.worker_config) == sha256(self.config) == self.metadata["config_sha256"],
               "worker configuration changed or differs from the collector")

    def rss(self):
        for line in (self.proc / "status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                value = int(line.split()[1]) * 1024
                _check(self._identity() == self.process, "worker changed during collection")
                if value > 0:
                    return value
        raise ValueError("missing worker RSS observation")


def check_run(record, run_id):
    _check(record["run_id"] == run_id and record["factory_version"] == "1.0.0"
           and record["factory_result"] == "SUCCEEDED" and record["verification_result"] == "SUCCESS"
           and record["cleanup_result"]["verified"] is True, f"invalid, failed or unclean run {run_id}")


def check_sandboxes(factory, config, probe):
    if probe:
        probe.check()
    inventory = json.loads(subprocess.check_output(
        [str(factory), "get", "sandboxes", "--json", "--config", str(config)], text=True))
    _check(isinstance(inventory, list), "invalid sandbox inventory")
    for sandbox in inventory:
        metadata = sandbox.get("Metadata") if isinstance(sandbox, dict) else None
        _check(isinstance(metadata, dict) and metadata.get("origin"), "live sandbox with unknown ownership")
    _check(inventory == [], "dedicated qualification requires zero live sandboxes")
    if probe:
        probe.check()


def _check(condition, reason):
    if not condition:
        raise ValueError(reason)


def _text(record, key):
    value = record.get(key)
    _check(isinstance(value, str) and value.strip(), f"missing {key}")
    return value


def _positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _clean(record):
    for key in ("unexpected_failures", "unreconciled_sandboxes"):
        _check(type(record.get(key)) is int and record[key] == 0, f"invalid or nonzero {key}")


def _identity(record):
    return record["distribution"], record["commit"]


def _records(gate, directory, schema, builds):
    """Only open paths previously checked against the manifest's evidence hashes."""
    records = {}
    for ref in gate["evidence"]:
        record = json.loads((directory / ref).read_text())
        key = record["target"], _identity(record)
        _check(record["schema"] == schema and key[0] in TARGETS and key[1] in builds,
               f"{ref} does not match the expected schema, target and build")
        for field in ("worker_sha256", "config_sha256"):
            _check(SHA256.fullmatch(_text(record, field)), f"{ref} has an invalid {field}")
        _check(key not in records, f"duplicate measurement for {key}")
        records[key] = record
    _check(len(records) == len(TARGETS) * len(builds), f"incomplete {schema} measurements")
    return records


def _verify_soak(record, summary, runs, changes):
    worker = _text(record, "worker_id")
    cadence = record["cadence_seconds"]
    _check(_positive(cadence) and record.get("interrupted") is False, "invalid cadence or interrupted soak")
    first = latest = None
    for sample in record["samples"]:
        _check(sample["worker_id"] == worker, "worker changed during soak")
        _clean(sample)
        _check(sample["transition"] in SOAK_STATES, "unsuccessful lifecycle transition")
        run, change = _text(sample, "run_id"), _text(sample, "change_id")
        _check(run not in runs and change not in changes, "reused soak observation")
        runs.add(run)
        changes.add(change)
        at = datetime.fromisoformat(sample["at"])
        _check(at.utcoffset() == timedelta(0), "soak timestamp must be UTC")
        if first is None:
            first = at
        else:
            _check(0 < (at - latest).total_seconds() <= cadence, "gap in soak observations")
        latest = at
    _check(len(record["samples"]) > 1, "soak requires repeated direct and lifecycle work")
    _check(SHA256.fullmatch(_text(record, "submitted_sha256"))
           and type(record["submitted_count"]) is int and record["submitted_count"] >= 2 * len(record["samples"]),
           "missing or incomplete soak submission record")
    duration = (latest - first).total_seconds()
    _check(duration >= 86400 and summary["duration_seconds"] == duration,
           "soak is shorter than 24 hours or disagrees with the observed duration")
    _clean(summary)


def _benchmark(record, run_ids):
    worker = _text(record, "worker_id")
    durations = {c: [] for c in CONCURRENCIES}
    peaks = dict.fromkeys(CONCURRENCIES, 0)
    for batch in record["batches"]:
        c = batch["concurrency"]
        _check(type(c) is int and c in CONCURRENCIES, "unexpected concurrency")
        _check(batch["worker_id"] == worker, "worker changed during benchmark")
        _clean(batch)
        samples = batch.get("worker_rss_bytes")
        _check(isinstance(samples, list) and samples and all(type(s) is int and s > 0 for s in samples),
               f"concurrency {c} needs worker RSS samples")
        peaks[c] = max(peaks[c], max(samples))
        runs = batch["runs"]
        _check(isinstance(runs, list) and len(runs) == c, f"incomplete batch at concurrency {c}")
        for run in runs:
            run_id = _text(run, "run_id")
            _check(run_id not in run_ids, "duplicate benchmark run")
            run_ids.add(run_id)
            _check(run.get("cleanup_verified") is True and _positive(run.get("duration_seconds")),
                   "missing run duration or cleanup")
            durations[c].append(run["duration_seconds"])
    result = {}
    for c, values in durations.items():
        batches = len(values) // c
        _check(batches >= 30, f"concurrency {c} needs 30 batches per build")
        # Nearest rank over every individual run, never over batch percentiles.
        rank = (95 * len(values) + 99) // 100
        result[c] = batches, sorted(values)[rank - 1], peaks[c]
    return result


def verify_measurements(gates, directory, baseline, candidate):
    """Raise ValueError on an incomplete pair, failed observation or inaccurate summary."""
    soak, performance = gates["soak_24h"], gates["performance"]
    soaks = _records(soak, directory, "esf-soak/v1", (candidate,))
    benchmarks = _records(performance, directory, "esf-benchmark/v1", (baseline, candidate))
    _check(len({_text(s, "worker_id") for s in soaks.values()}) == len(TARGETS),
           "each soak target requires a distinct worker")
    soak_runs, change_ids, run_ids = set(), set(), set()
    for target in TARGETS:
        _verify_soak(soaks[target, candidate], soak["targets"][target], soak_runs, change_ids)
        before, after = benchmarks[target, baseline], benchmarks[target, candidate]
        for key in ("host_id", "fixture_revision", "config_sha256"):
            _check(_text(before, key) == _text(after, key), f"{target} mismatched {key}")
        old, new = _benchmark(before, run_ids), _benchmark(after, run_ids)
        for c in CONCURRENCIES:
            trial = performance["targets"][target][str(c)]
            _clean(trial)
            _check(type(trial["batches"]) is int and old[c][0] == new[c][0] == trial["batches"],
                   f"{target} concurrency {c} unpaired or incorrect batch count")
            for index, metric in enumerate(("p95_duration_seconds", "peak_worker_rss_bytes"), 1):
                a, b = old[c][index], new[c][index]
                _check(Decimal(str(b)) * 5 <= Decimal(str(a)) * 6,
                       f"{target} concurrency {c} {metric} regressed by more than 20%")
                for label, measured in (("baseline", a), ("candidate", b)):
                    reported = trial[label + "_" + metric]
                    _check(_positive(reported) and reported == measured,
                           f"{target} concurrency {c} {label} {metric} disagrees with raw measurements")
