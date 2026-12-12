"""Regression boundaries for synthetic paired measurements and continuous soaks."""

import copy
import unittest

from test_release_qualification import CandidateFixture


class MeasurementTests(CandidateFixture, unittest.TestCase):
    def test_paired_raw_measurements(self):
        self.assertEqual(self.verify(), [])
        mutations = {
            "29 batches": lambda b: b["batches"].pop(),
            "missing run": lambda b: b["batches"][2]["runs"].pop(),
            "no RSS": lambda b: b["batches"][0].pop("worker_rss_bytes"),
            "invalid RSS": lambda b: b["batches"][0].update(worker_rss_bytes=[0]),
            "RSS above threshold": lambda b: b["batches"][1].update(worker_rss_bytes=[121, 5]),
            "p95 above threshold": lambda b: [b["batches"][i]["runs"][0].update(duration_seconds=12.01) for i in (0, 3)],
            "negative duration": lambda b: b["batches"][0]["runs"][0].update(duration_seconds=-1),
            "cleanup failure": lambda b: b["batches"][0]["runs"][0].update(cleanup_verified=False),
            "failure": lambda b: b["batches"][0].update(unexpected_failures=1),
            "unknown cleanup": lambda b: b["batches"][0].update(unreconciled_sandboxes=False),
            "changed worker": lambda b: b["batches"][0].update(worker_id="replacement"),
            "unknown binary": lambda b: b.pop("worker_sha256"),
            "changed commit": lambda b: b.update(commit="f" * 40),
            "changed host": lambda b: b.update(host_id="other"),
            "changed config": lambda b: b.update(config_sha256="1" * 64),
            "changed fixture": lambda b: b.update(fixture_revision="d" * 40),
            "duplicate batch": lambda b: b["batches"].__setitem__(3, b["batches"][0]),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                record = copy.deepcopy(self.benchmarks["vm", "candidate"])
                mutate(record)
                self.write("vm-candidate", record)
                self.seal_review()
                self.assertTrue(self.verify())

    def test_nearest_rank_on_individual_runs_and_honest_summary(self):
        record = self.benchmarks["kubernetes", "candidate"]
        record["batches"][0]["runs"][0]["duration_seconds"] = 30
        self.write("kubernetes-candidate", record)
        self.seal_review()
        self.assertEqual(self.verify(), [], "one outlier among thirty must not change nearest-rank p95")
        self.gates["performance"]["targets"]["kubernetes"]["1"]["candidate_p95_duration_seconds"] = 10
        self.assertTrue(self.verify(), "a passing summary must still match the observations")

    def test_continuous_soak_on_one_worker(self):
        self.assertEqual(self.verify(), [])
        for name, mutate in {
            "86399 seconds": lambda s: s["samples"][-1].update(at="2026-12-13T23:59:59Z"),
            "missing interval": lambda s: s["samples"].pop(8),
            "missing workload": lambda s: s.pop("submitted_sha256"),
            "short workload": lambda s: s.update(submitted_count=49),
            "interruption": lambda s: s.update(interrupted=True),
            "replacement worker": lambda s: s["samples"][2].update(worker_id="replacement"),
            "unknown binary": lambda s: s.update(worker_sha256=""),
            "failed lifecycle": lambda s: s["samples"][3].update(transition="FAILED"),
            "reused run": lambda s: s["samples"][2].update(run_id=s["samples"][1]["run_id"]),
            "reused change": lambda s: s["samples"][4].update(change_id=s["samples"][1]["change_id"]),
            "mixed source": lambda s: s.update(commit="1" * 40),
            "no lifecycle": lambda s: s["samples"][0].pop("transition"),
            "failure": lambda s: s["samples"][3].update(unexpected_failures=1),
            "unclean": lambda s: s["samples"][3].update(unreconciled_sandboxes=1),
        }.items():
            with self.subTest(name=name):
                record = copy.deepcopy(self.soaks["kubernetes"])
                mutate(record)
                self.write("kubernetes-soak", record)
                self.seal_review()
                self.assertTrue(self.verify())

    def test_soaks_require_distinct_workers_and_observations(self):
        vm = self.soaks["vm"]
        other = self.soaks["kubernetes"]
        reused_worker = copy.deepcopy(other)
        reused_worker["worker_id"] = vm["worker_id"]
        for sample in reused_worker["samples"]:
            sample["worker_id"] = vm["worker_id"]
        for case, record in (
            ("relabeled VM", {**vm, "target": "kubernetes"}),
            ("same worker, fresh work", reused_worker),
            ("repeated direct run", self.reuse_observation("run_id")),
            ("repeated change", self.reuse_observation("change_id")),
        ):
            with self.subTest(case=case):
                self.write("kubernetes-soak", record)
                self.seal_review()
                self.assertTrue(self.verify())

    def reuse_observation(self, key):
        record = copy.deepcopy(self.soaks["kubernetes"])
        record["samples"][3][key] = self.soaks["vm"]["samples"][4][key]
        return record


if __name__ == "__main__":
    unittest.main()
