"""Simulate worker observations in a private fixture without invoking ESF."""

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import qualification_measurements as measurements


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "output"
        self.factory = self.root / "factory"
        self.factory.write_bytes(b"fixture binary")
        self.config = self.root / "factory.toml"
        self.config.write_text(f'[storage]\ndata_dir = "{self.root}"\n')
        self.proc = self.root / "proc"
        self.worker = self.proc / "73"
        self.worker.mkdir(parents=True)
        (self.worker / "exe").hardlink_to(self.factory)
        (self.worker / "root").symlink_to("/")
        (self.worker / "cmdline").write_bytes(f"factory\0worker\0--config\0{self.config}\0".encode())
        (self.worker / "status").write_text("VmRSS: 512 kB\n")
        (self.worker / "stat").write_text("73 (factory) S " + "0 " * 18 + "200 0\n")
        boot = self.proc / "sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("test-boot")
        self.basic = ["--factory", str(self.factory), "--config", str(self.config),
                      "--data-dir", str(self.root), "--output", str(self.output)]
        self.fixture = ["--repository", str(self.root), "--revision", "c" * 40]
        self.binding = ["--target", "kubernetes", "--worker-pid", "73",
                        "--distribution", "v1.0.0-rc.6", "--commit", "a" * 40]
        self.now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.inventory = []

    def run_record(self, run_id, change_id="", result="SUCCEEDED"):
        path = self.root / "runs" / run_id / "run.json"
        path.parent.mkdir(parents=True)
        start = (self.now - timedelta(seconds=1)).isoformat()
        path.write_text(json.dumps({
            "run_id": run_id, "change_id": change_id, "factory_version": "1.0.0",
            "started_at": start, "completed_at": self.now.isoformat(), "duration": 1_000_000_000,
            "factory_result": result, "verification_result": "SUCCESS", "cleanup_result": {"verified": True},
            "baseline_sha": "c" * 40,
            "conditions": [{"type": "AgentCompleted", "message": "attempt=1 duration=1s"},
                           {"type": "SandboxReady", "last_transition_time": start},
                           {"type": "RepositoryPrepared", "last_transition_time": start}],
        }))

    def start_run(self, argv, **kwargs):
        self.run_record(argv[argv.index("--run-id") + 1])
        return SimpleNamespace(poll=lambda: 0, wait=lambda: 0)

    def invoke(self, script, args):
        def cli(argv, **kwargs):
            if argv[1:] == ["version", "--json"]:
                return json.dumps({"release": "1.0.0", "commit": "a" * 40})
            self.assertEqual(argv[1:], ["get", "sandboxes", "--json", "--config", str(self.config)])
            return json.dumps(self.inventory)

        with patch.object(sys, "argv", ["test", *self.basic, *args]), redirect_stdout(io.StringIO()), \
                patch.object(measurements, "PROC", self.proc, create=True), \
                patch("subprocess.check_output", side_effect=cli), \
                patch("subprocess.Popen", side_effect=self.start_run):
            self.assertEqual(script.main(), 0)
        return json.loads((self.output / "results.json").read_text())

    def test_existing_smoke_is_a_single_batch_per_level(self):
        module = load_script("benchmark-factory")
        worker = Mock(pid=73)
        worker.poll.return_value = None
        with patch.object(module, "start_worker", return_value=(worker, io.StringIO())), \
                patch.object(module, "rss_bytes", return_value=1024):
            result = self.invoke(module, self.fixture)
        self.assertNotIn("schema", result)
        self.assertEqual([b["concurrency"] for b in result["batches"]], [1, 4, 8])
        worker.terminate.assert_called_once()

    def test_benchmark_observes_existing_worker_and_distinct_runs(self):
        module = load_script("benchmark-factory")
        with patch.object(module, "start_worker", side_effect=AssertionError("started another worker")):
            result = self.invoke(module, self.fixture + self.binding + ["--batches", "30"])
        self.assertEqual(result["schema"], "esf-benchmark/v1")
        self.assertEqual(result["commit"], "a" * 40)
        self.assertEqual(result["target"], "kubernetes")
        self.assertEqual(len(result["batches"]), 90)
        run_ids = set()
        for batch in result["batches"]:
            self.assertEqual(batch["worker_id"], result["worker_id"])
            self.assertEqual(batch["worker_rss_bytes"], [512 * 1024])
            self.assertEqual(batch["unexpected_failures"], 0)
            for run in batch["runs"]:
                self.assertEqual(run["duration_seconds"], 1)
                run_ids.add(run["run_id"])
        self.assertEqual(len(run_ids), 390)
        self.assertEqual(measurements._benchmark(result, set())[8], (30, 1, 512 * 1024))

    def test_cannot_relabel_the_worker(self):
        module = load_script("benchmark-factory")
        with self.assertRaisesRegex(ValueError, "commit"):
            self.invoke(module, self.fixture + self.binding[:-1] + ["b" * 40])

    def replace_cli(self):
        replacement = self.root / "replacement"
        replacement.write_bytes(b"other release")
        replacement.replace(self.factory)

    def test_benchmark_rejects_replaced_cli_with_unchanged_worker(self):
        start = self.start_run

        def replace(argv, **kwargs):
            self.replace_cli()
            return start(argv, **kwargs)

        with patch.object(self, "start_run", side_effect=replace), self.assertRaisesRegex(ValueError, "CLI"):
            self.invoke(load_script("benchmark-factory"), self.fixture + self.binding)
        self.assertFalse((self.output / "results.json").exists())

    def test_benchmark_requires_empty_inventory(self):
        self.inventory = [{"ID": "live", "Metadata": {"origin": "elsewhere"}}]
        with self.assertRaisesRegex(ValueError, "live sandbox"):
            self.invoke(load_script("benchmark-factory"), self.fixture + self.binding)
        self.assertFalse((self.output / "results.json").exists())

    def test_missing_rss_is_not_a_zero_sample(self):
        module = load_script("benchmark-factory")
        (self.worker / "status").write_text("Name: factory\n")
        with self.assertRaisesRegex(ValueError, "RSS"):
            self.invoke(module, self.fixture + self.binding)

    def test_worker_must_use_the_observed_storage_root(self):
        module = load_script("benchmark-factory")
        self.config.write_text(f'[storage]\ndata_dir = "{self.worker}"\n')
        with self.assertRaisesRegex(ValueError, "data directory"):
            self.invoke(module, self.fixture + self.binding)

    def test_soak_rejects_failed_or_absent_work(self):
        module = load_script("collect-qualification-soak")
        start = self.now - timedelta(seconds=1)
        observer = module.RunObserver(self.root, start)
        with self.assertRaisesRegex(ValueError, "fresh direct and lifecycle"):
            module.observe_work(observer, start, self.now)
        self.run_record("failed-run", result="FAILED")
        with self.assertRaisesRegex(ValueError, "failed-run"):
            module.observe_work(observer, start, self.now)

    def drive_soak(self, update=None, extra_submissions=()):
        module = load_script("collect-qualification-soak")
        start = self.now
        tick = 0
        submissions = self.root / "submitted.json"
        ids = []

        def produce(seconds):
            nonlocal tick
            tick += 1
            self.now += timedelta(seconds=seconds)
            self.run_record(f"direct-{tick}")
            self.run_record(f"child-{tick}", f"change-{tick}")
            ids.extend([f"direct-{tick}", f"child-{tick}"])
            path = self.root / "changes" / f"change-{tick}.json"
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps({
                "change_id": f"change-{tick}", "last_run_id": f"child-{tick}",
                "lifecycle": {"state": "DEPLOYED", "history": [
                    {"from": "POST_DEPLOY_VERIFY", "to": "DEPLOYED", "at": self.now.isoformat()}]},
            }))
            if update:
                update(tick)
            if (self.now - start).total_seconds() >= 86400 + 0.9 * 3600:
                submissions.write_text(json.dumps([*ids, *extra_submissions]))

        with patch.object(module, "utc_now", side_effect=lambda: self.now), \
                patch("time.monotonic", side_effect=lambda: (self.now - start).total_seconds()), \
                patch("time.sleep", side_effect=produce):
            return self.invoke(module, self.binding + ["--cadence-seconds", "3600", "--submitted-runs", str(submissions)])

    def test_soak_preserves_real_observation_times_and_distinct_work(self):
        record = self.drive_soak()
        self.assertEqual(record["schema"], "esf-soak/v1")
        self.assertFalse(record["interrupted"])
        samples = record["samples"]
        span = datetime.fromisoformat(samples[-1]["at"]) - datetime.fromisoformat(samples[0]["at"])
        self.assertGreaterEqual(span.total_seconds(), 86400)
        self.assertEqual(len(set(x["run_id"] for x in samples)), len(samples))
        self.assertEqual(len(set(x["change_id"] for x in samples)), len(samples))
        self.assertTrue(all(x["transition"] == "DEPLOYED" for x in samples))
        measurements._verify_soak(record, {"duration_seconds": span.total_seconds(),
                                          "unexpected_failures": 0, "unreconciled_sandboxes": 0}, set(), set())

    def test_soak_keeps_interrupted_receipt_after_worker_restart(self):
        def restart(tick):
            if tick == 2:
                (self.worker / "stat").write_text("73 (factory) S " + "0 " * 18 + "300 0\n")

        with self.assertRaisesRegex(ValueError, "worker"):
            self.drive_soak(restart)
        partial = json.loads((self.output / "results.json").read_text())
        self.assertTrue(partial["interrupted"])
        self.assertEqual(len(partial["samples"]), 1)

    def test_soak_rejects_changed_cli_on_next_observation(self):
        with self.assertRaisesRegex(ValueError, "CLI"):
            self.drive_soak(lambda tick: self.replace_cli() if tick == 2 else None)
        self.assertTrue(json.loads((self.output / "results.json").read_text())["interrupted"])

    def test_unknown_sandbox_ownership_leaves_observation_incomplete(self):
        self.inventory = [{"ID": "unknown", "Metadata": None}]
        with self.assertRaisesRegex(ValueError, "unknown ownership"):
            self.drive_soak()
        partial = json.loads((self.output / "results.json").read_text())
        self.assertTrue(partial["interrupted"])
        self.assertEqual(partial["samples"], [])

    def delay_run(self, tick, result):
        manifest = self.root / "runs/late/run.json"
        pending = manifest.with_suffix(".pending")
        if tick == 1:
            self.run_record("late", result=result)
            manifest.rename(pending)
        elif tick == 2:
            pending.rename(manifest)

    def test_delayed_failure_is_checked_alongside_fresh_work(self):
        with self.assertRaisesRegex(ValueError, "late"):
            self.drive_soak(lambda tick: self.delay_run(tick, "FAILED"))
        partial = json.loads((self.output / "results.json").read_text())
        self.assertTrue(partial["interrupted"])
        self.assertEqual(len(partial["samples"]), 1)

    def test_delayed_success_is_not_fresh_work(self):
        record = self.drive_soak(lambda tick: self.delay_run(tick, "SUCCEEDED"), ["late"])
        self.assertEqual(record["samples"][1]["direct_count"], 1)
        self.assertEqual(record["samples"][1]["run_id"], "direct-2")

    def test_submitted_run_without_a_directory_keeps_soak_interrupted(self):
        with self.assertRaisesRegex(ValueError, "submitted"):
            self.drive_soak(extra_submissions=["not-yet-visible"])
        self.assertTrue(json.loads((self.output / "results.json").read_text())["interrupted"])

    def test_unfinalized_run_keeps_soak_interrupted(self):
        def unfinished(tick):
            if tick == 2:
                (self.root / "runs/pending").mkdir()

        with self.assertRaisesRegex(ValueError, "pending"):
            self.drive_soak(unfinished)
        self.assertTrue(json.loads((self.output / "results.json").read_text())["interrupted"])


if __name__ == "__main__":
    unittest.main()
