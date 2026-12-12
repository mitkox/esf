"""Small boundary suite for the new release acceptance gate; fixtures are synthetic."""

import copy
from contextlib import chdir
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import shutil
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_qualification import GATES, PLATFORMS, TARGETS, sha256, verify_qualification


class QualificationBoundaryTests(unittest.TestCase):
    def test_exact_candidate_and_fail_closed_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            inventory = {"release": "v0.6.0", "images": {"factory": None},
                         "templates": {"recipe_sha256": "a" * 64}}
            (root / "release").mkdir()
            (root / "release/inventory.json").write_text(json.dumps(inventory))
            (root / ".gitignore").write_text("*\n!release/\n!release/inventory.json\n!.gitignore\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Test",
                            "-c", "user.email=test@example.invalid", "commit",
                            "-qm", "fixture"], check=True)
            commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            assets = root / "assets"
            assets.mkdir()
            release = {"release": "v0.6.0-rc.1", "binary_release": "v0.6.0", "commit": commit}
            (assets / "release-manifest.json").write_text(json.dumps(release))
            (assets / "dependency-inventory.json").write_bytes((root / "release/inventory.json").read_bytes())
            for platform in PLATFORMS:
                (assets / f"esf_factory_0.6.0-rc.1_{platform}.tar.gz").write_bytes(b"synthetic boundary fixture")
            for name in ("sbom.cdx.json", "checksums.txt"):
                (assets / name).write_text("synthetic boundary fixture")
            (root / "evidence").mkdir()
            (root / "evidence/results.json").write_text("synthetic boundary fixture")
            refs = ["evidence/results.json"]
            gates = {name: {"status": "passed", "evidence": refs} for name in GATES}
            gates["soak_24h"]["targets"] = {target: {"duration_seconds": 86400, "unexpected_failures": 0,
                                                    "unreconciled_sandboxes": 0} for target in TARGETS}
            trial = {"batches": 30, "unexpected_failures": 0, "unreconciled_sandboxes": 0,
                     "baseline_p95_duration_seconds": 10, "candidate_p95_duration_seconds": 12,
                     "baseline_peak_worker_rss_bytes": 100, "candidate_peak_worker_rss_bytes": 120}
            gates["performance"]["targets"] = {target: {c: copy.deepcopy(trial) for c in ("1", "4", "8")}
                                               for target in TARGETS}
            good = {"schema": "esf-qualification/v1", "release": "v0.6.0",
                    "baseline_release": "v0.6.0-rc.1", "commit": commit,
                    "inventory_sha256": sha256(root / "release/inventory.json"),
                    "artifacts": {file.name: sha256(file) for file in assets.iterdir()},
                    "evidence": {refs[0]: sha256(root / refs[0])}, "gates": gates,
                    "images": {"factory": {"digest": "sha256:" + "b" * 64,
                                           "sboms": {"linux/amd64": refs, "linux/arm64": refs},
                                           "platforms": {p: {"digest": "sha256:" + "d" * 64,
                                                             "security_evidence": refs}
                                                         for p in ("linux/amd64", "linux/arm64")}}},
                    "template": {"id": "fixture", "sha256": "c" * 64, "recipe_sha256": "a" * 64},
                    "transitive_licenses": "reviewed"}
            manifest_path = root / "qualification-manifest.json"

            def verify(value):
                manifest_path.write_text(json.dumps(value))
                return verify_qualification(root, inventory, manifest_path, assets)

            self.assertEqual(verify(good), [])
            scripts = root / "scripts"
            scripts.mkdir()
            for name in ("promote-release.py", "release_qualification.py", "qualification_measurements.py"):
                shutil.copyfile(Path(__file__).resolve().parents[1] / name, scripts / name)
            promoted = root / "promoted"
            subprocess.run([sys.executable, str(scripts / "promote-release.py"), "v0.6.0-rc.1", "v0.6.0",
                            str(assets), str(promoted), str(manifest_path)], cwd=root, check=True, capture_output=True)
            for archive in assets.glob("esf_*.tar.gz"):
                self.assertEqual(archive.read_bytes(), (promoted / archive.name.replace("_0.6.0-rc.1_", "_0.6.0_")).read_bytes())
            with tarfile.open(promoted / "qualification-evidence.tar.gz") as bundle:
                self.assertEqual(set(bundle.getnames()), {"qualification-manifest.json", refs[0]})
                self.assertEqual(bundle.extractfile(refs[0]).read(), (root / refs[0]).read_bytes())
            mutations = {
                "stale source": lambda m: m.update(commit="0" * 40),
                "wrong baseline": lambda m: m.update(baseline_release="v0.5.0"),
                "other release baseline": lambda m: m.update(baseline_release="v0.7.0-rc.1"),
                "missing gate": lambda m: m["gates"].pop("vm"),
                "pending gate": lambda m: m["gates"]["security"].update(status="pending"),
                "short soak": lambda m: m["gates"]["soak_24h"]["targets"]["vm"].update(duration_seconds=86399),
                "regression": lambda m: m["gates"]["performance"]["targets"]["vm"]["8"].update(candidate_p95_duration_seconds=12.1),
                "missing platform": lambda m: m["images"]["factory"]["sboms"].pop("linux/arm64"),
                "unbound evidence": lambda m: m["gates"]["restore"].update(evidence=["evidence/missing.json"]),
                "bad evidence hash": lambda m: m["evidence"].update({refs[0]: "0" * 64}),
                "malformed gates": lambda m: m.update(gates=None),
                "missing archive": lambda m: m["artifacts"].pop("esf_factory_0.6.0-rc.1_linux_amd64.tar.gz"),
            }
            for name, mutate in mutations.items():
                with self.subTest(name=name):
                    candidate = copy.deepcopy(good)
                    mutate(candidate)
                    self.assertTrue(verify(candidate))
            evidence = root / refs[0]
            evidence.unlink()
            evidence.symlink_to(assets / "checksums.txt")
            changed = copy.deepcopy(good)
            changed["evidence"][refs[0]] = sha256(evidence)
            self.assertTrue(verify(changed), "symlink evidence must be rejected")
            self.assertTrue(verify_qualification(root, inventory, root / "absent.json", assets))
            (root / "release/inventory.json").write_text("changed source")
            self.assertTrue(verify(good), "dirty source must be rejected")


BASELINE = "v1.0.0-rc.5"
BASELINE_COMMIT = "7caa2deff7b15293ff4bab30bfed3fa6239df02a"
CANDIDATE = "v1.0.0-rc.6"
RUN = "123456"


class CandidateFixture:
    """Build the synthetic evidence outside a clean, disposable source checkout."""

    def setUp(self):
        clock = patch("release_qualification.datetime")
        clock.start().now.return_value.date.return_value = date(2026, 12, 16)
        self.addCleanup(clock.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        self.path = directory / "qualification-manifest.json"
        self.root = directory / "source"
        self.assets = directory / "assets"
        self.assets.mkdir()
        (directory / "evidence").mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.inventory = {
            "release": "v1.0.0", "baseline": BASELINE_COMMIT,
            "images": dict.fromkeys(("factory", "intake", "postgresql", "cube_template", "cube", "temporal")),
            "templates": {"recipe_sha256": "a" * 64},
        }
        (self.root / "release").mkdir()
        inventory = self.root / "release/inventory.json"
        inventory.write_text(json.dumps(self.inventory))
        (self.root / "uv.lock").write_text('[[package]]\nname = "orjson"\nversion = "3.13.0"\n'
                                           '[[package]]\nname = "diskcache"\nversion = "5.6.3"\n')
        (self.root / "scripts").mkdir()
        self.promote = self.root / "scripts/promote-release.py"
        shutil.copyfile(Path(__file__).resolve().parents[1] / self.promote.name, self.promote)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture"], cwd=self.root, check=True)
        self.commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root, text=True).strip()
        self.candidate = {"distribution": CANDIDATE, "commit": self.commit}
        (self.assets / "release-manifest.json").write_text(json.dumps({
            "release": CANDIDATE, "binary_release": "v1.0.0", "commit": self.commit,
            "targets": [p.replace("_", "/") for p in PLATFORMS],
        }))
        (self.assets / "dependency-inventory.json").write_bytes(inventory.read_bytes())
        (self.assets / "sbom.cdx.json").write_text("{}")
        for platform in PLATFORMS:
            (self.assets / f"esf_factory_1.0.0-rc.6_{platform}.tar.gz").write_text(platform)
        checksums = "".join(f"{sha256(f)}  {f.name}\n" for f in self.assets.iterdir())
        (self.assets / "checksums.txt").write_text(checksums)
        self.manifest = {
            "schema": "esf-qualification/v1", "release": "v1.0.0", **self.candidate,
            "baseline_release": BASELINE, "baseline_commit": BASELINE_COMMIT, "candidate_run_id": RUN,
            "inventory_sha256": sha256(inventory),
            "artifacts": {f.name: sha256(f) for f in self.assets.iterdir()}, "evidence": {},
            "template": {"id": "test", "sha256": "c" * 64, "recipe_sha256": "a" * 64},
            "transitive_licenses": "reviewed",
        }
        self.gates = self.manifest["gates"] = {name: self.gate(name) for name in GATES
                                              if name not in ("performance", "soak_24h")}
        self.supporting = self.manifest["supporting"] = {name: self.gate(name) for name in (
            "source_release_set", "direct_compatibility", "live_lifecycle", "staging_rollback",
            "independent_review", "supported_scope", "license_review", "exceptions")}
        self.supporting["independent_review"]["reviewer"] = "independent reviewer"
        self.supporting["exceptions"]["records"] = [
            {"scope": "signed_webhook_intake", "reason": "no provider adapter", "owner": "intake",
             "expires_on": "2027-01-31", "until_release": "v1.0.1",
             "tracking_url": "https://github.com/mitkox/esf/issues/1234567"},
            {"scope": "orjson", "owner": "security-auditor", "reason": "optional DSPy cache",
             "expires_on": "2027-01-31", "version": "3.13.0",
             "advisories": [f"PYSEC-2026-{n}" for n in range(4403, 4407)]},
            {"scope": "diskcache", "owner": "security-auditor", "reason": "optional tools",
             "expires_on": "2027-01-31", "version": "5.6.3",
             "advisories": ["PYSEC-2026-2447", "GHSA-w8v5-vhqr-4h9v"]},
        ]
        images = self.manifest["images"] = {}
        for name in self.inventory["images"]:
            def digest(label):
                return "sha256:" + hashlib.sha256(f"{name}-{label}".encode()).hexdigest()

            image = images[name] = {"digest": digest("index"), "sboms": {}, "platforms": {}}
            for arch in ("amd64",) if name == "cube_template" else ("amd64", "arm64"):
                identity = {"name": name, "platform": f"linux/{arch}", "digest": digest(arch)}
                sbom = self.write(f"{name}-{arch}-sbom", {"sbom": identity})
                scan = self.write(f"{name}-{arch}-scan", {"scan": identity})
                summary = self.write(f"{name}-{arch}-summary", {
                    "schema": "esf-image-assessment/v1", **identity, "index_digest": image["digest"],
                    "sboms": {sbom: self.manifest["evidence"][sbom]},
                    "scans": {scan: self.manifest["evidence"][scan]},
                    "status": "completed", "high": 0, "critical": 0,
                })
                image["sboms"][f"linux/{arch}"] = [sbom]
                image["platforms"][f"linux/{arch}"] = {
                    "digest": digest(arch), "security_evidence": [summary, scan],
                }
        self.add_measurements()
        self.seal_review()

    def write(self, name, data):
        ref = f"evidence/{name}.json"
        path = self.path.parent / ref
        path.write_text(json.dumps(data))
        self.manifest["evidence"][ref] = sha256(path)
        return ref

    def gate(self, name):
        ref = self.write(name, {"schema": "esf-qualification-record/v1", "kind": name,
                                **self.candidate, "observations": f"synthetic {name} example"})
        return {"status": "passed", "evidence": [ref]}

    def refresh_index(self):
        review = self.supporting["independent_review"]
        refs = {ref: checksum for ref, checksum in self.manifest["evidence"].items() if ref not in review["evidence"]}
        review["reviewed_evidence_sha256"] = hashlib.sha256(
            json.dumps(refs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def seal_review(self):
        self.refresh_index()
        review = self.supporting["independent_review"]
        record = json.loads((self.path.parent / review["evidence"][0]).read_text())
        self.write("independent_review", {
            **record, "reviewer": review["reviewer"], "verdict": "passed",
            "reviewed_evidence_sha256": review["reviewed_evidence_sha256"],
        })

    def add_measurements(self):
        self.benchmarks = {}
        self.soaks = {}
        trial = {"batches": 30, "unexpected_failures": 0, "unreconciled_sandboxes": 0,
                 "baseline_p95_duration_seconds": 10, "candidate_p95_duration_seconds": 12,
                 "baseline_peak_worker_rss_bytes": 100, "candidate_peak_worker_rss_bytes": 120}
        performance = self.gates["performance"] = {"status": "passed", "evidence": [], "targets": {}}
        soak = self.gates["soak_24h"] = {"status": "passed", "evidence": [], "targets": {}}
        for target in TARGETS:
            performance["targets"][target] = {str(c): dict(trial) for c in (1, 4, 8)}
            for label, identity, duration in (("baseline", {"distribution": BASELINE, "commit": BASELINE_COMMIT}, 10),
                                              ("candidate", self.candidate, 12)):
                worker = f"{target}-{label}-worker"
                benchmark = self.benchmarks[target, label] = {
                    "schema": "esf-benchmark/v1", **identity, "target": target, "worker_id": worker,
                    "host_id": f"{target}-host", "fixture_revision": "e" * 40, "config_sha256": "f" * 64,
                    "worker_sha256": ("2" if label == "candidate" else "1") * 64,
                    "batches": [{
                        "concurrency": c, "worker_rss_bytes": [duration * 10, 5], "worker_id": worker,
                        "unexpected_failures": 0, "unreconciled_sandboxes": 0,
                        "runs": [{"run_id": f"{worker}-{c}-{batch}-{n}", "duration_seconds": duration,
                                  "cleanup_verified": True} for n in range(c)],
                    } for batch in range(30) for c in (1, 4, 8)],
                }
                performance["evidence"].append(self.write(f"{target}-{label}", benchmark))
            soak["targets"][target] = {"duration_seconds": 86400, "unexpected_failures": 0, "unreconciled_sandboxes": 0}
            record = self.soaks[target] = {
                "schema": "esf-soak/v1", **self.candidate, "target": target, "worker_id": worker,
                "submitted_count": 50, "submitted_sha256": "a" * 64,
                "worker_sha256": "2" * 64, "host_id": f"{target}-host", "config_sha256": "f" * 64,
                "cadence_seconds": 3600, "interrupted": False, "samples": [
                    {"at": f"2026-12-{13+i//24:02}T{i%24:02}:00:00Z", "worker_id": worker,
                     "run_id": f"{target}-run-{i}", "change_id": f"{target}-change-{i}", "transition": "DEPLOYED",
                     "unexpected_failures": 0, "unreconciled_sandboxes": 0} for i in range(25)],
            }
            soak["evidence"].append(self.write(f"{target}-soak", record))

    def verify(self, distribution=CANDIDATE, run_id=RUN):
        self.path.write_text(json.dumps(self.manifest))
        return verify_qualification(self.root, self.inventory, self.path, self.assets,
                                    expected_distribution=distribution, expected_run_id=run_id)


class CandidateTests(CandidateFixture, unittest.TestCase):
    def test_round_trip_promotes_exact_assets_and_reviewed_evidence(self):
        self.assertEqual(self.verify(), [])
        output = self.root.parent / "promoted"
        argv = [str(self.promote), CANDIDATE, "v1.0.0", str(self.assets), str(output), str(self.path)]
        with chdir(self.root), patch.object(sys, "argv", argv), patch.dict(os.environ, ESF_PROMOTION_RUN_ID=RUN):
            runpy.run_path(str(self.promote), run_name="__main__")
        for archive in self.assets.glob("*.tar.gz"):
            self.assertEqual(archive.read_bytes(), (output / archive.name.replace("-rc.6", "")).read_bytes())
        with tarfile.open(output / "qualification-evidence.tar.gz") as bundle:
            self.assertCountEqual(bundle.getnames(), [self.path.name, *self.manifest["evidence"]])
            for name in bundle.getnames():
                self.assertEqual(bundle.extractfile(name).read(), (self.path.parent / name).read_bytes())

    def test_expected_identity_comes_from_the_caller(self):
        self.assertTrue(self.verify(distribution=None))
        self.assertTrue(self.verify(run_id=None))
        self.assertTrue(self.verify(distribution="v1.0.0-rc.7"))
        self.assertTrue(self.verify(run_id="998"))

    def test_platform_assessments_bind_the_images_and_reports(self):
        image = self.manifest["images"]["factory"]
        amd, arm = "linux/amd64", "linux/arm64"
        original = copy.deepcopy(image)
        for case in ("sbom", "assessment", "scan", "index digest", "platform digest"):
            with self.subTest(case=case):
                image.update(copy.deepcopy(original))
                platforms = image["platforms"]
                if case == "sbom":
                    sboms = image["sboms"]
                    sboms[amd], sboms[arm] = sboms[arm], sboms[amd]
                elif case in ("assessment", "scan"):
                    a, b = (platforms[p]["security_evidence"] for p in (amd, arm))
                    i = 0 if case == "assessment" else 1
                    a[i], b[i] = b[i], a[i]
                elif case == "index digest":
                    image["digest"] = "sha256:" + "d" * 64
                else:
                    platforms[arm]["digest"] = "sha256:" + "d" * 64
                self.seal_review()
                self.assertTrue(self.verify())

    def test_assessments_reject_changed_report_bytes_after_reindexing(self):
        for kind in ("scan", "sbom"):
            with self.subTest(kind=kind):
                name = f"factory-arm64-{kind}"
                original = json.loads((self.path.parent / f"evidence/{name}.json").read_text())
                self.write(name, {**original, "changed": True})
                self.seal_review()
                self.assertTrue(self.verify())
                self.write(name, original)

    def test_completed_scans_and_product_severity_limits(self):
        for image, mutation in (
            ("cube", {"status": "unavailable"}), ("factory", {"status": "unavailable"}),
            ("factory", {"digest": "sha256:" + "7" * 64}), ("intake", {"high": False}),
            ("factory", {"high": 1}), ("cube_template", {"critical": 1}), ("intake", {"critical": None}),
        ):
            with self.subTest(image=image, mutation=mutation):
                name = f"{image}-amd64-summary"
                original = json.loads((self.path.parent / f"evidence/{name}.json").read_text())
                self.write(name, {**original, **mutation})
                self.seal_review()
                self.assertTrue(self.verify())
                self.write(name, original)

    def test_rebuilt_index_cannot_reuse_old_review(self):
        record = self.benchmarks["vm", "candidate"]
        record["batches"][0]["worker_rss_bytes"].append(100)
        self.write("vm-candidate", record)
        self.refresh_index()
        self.assertTrue(self.verify())
        self.seal_review()
        self.assertEqual(self.verify(), [])

    def test_independent_assessment_must_confirm_reviewer_and_verdict(self):
        original = json.loads((self.path.parent / "evidence/independent_review.json").read_text())
        for mutation in ({"reviewer": "other"}, {"verdict": "failed"}):
            with self.subTest(mutation=mutation):
                self.write("independent_review", {**original, **mutation})
                self.assertTrue(self.verify())

    def test_altered_archive_and_rewritten_manifest_disagree_with_rc_checksums(self):
        archive = next(self.assets.glob("*.tar.gz"))
        archive.write_text("changed")
        self.assertTrue(self.verify())
        self.manifest["artifacts"][archive.name] = sha256(archive)
        self.assertTrue(self.verify())

    def test_candidate_package(self):
        self.assertEqual(self.verify(), [])
        good = copy.deepcopy(self.manifest)
        mutations = {
            "another RC": lambda m: m.update(baseline_release="v1.0.0-rc.4"),
            "baseline commit": lambda m: m.update(baseline_commit="1" * 40),
            "other distribution": lambda m: m.update(distribution="v1.0.0-rc.7"),
            "foreign run": lambda m: m.update(candidate_run_id="98765"),
            "missing platform": lambda m: m["images"]["factory"]["platforms"].pop("linux/arm64"),
            "unreviewed": lambda m: m["supporting"].pop("independent_review"),
            "different review": lambda m: m["supporting"]["independent_review"].update(reviewed_evidence_sha256="b" * 64),
            "no rollback": lambda m: m["supporting"].pop("staging_rollback"),
            "no live evidence": lambda m: m["supporting"].pop("live_lifecycle"),
            "no compatibility": lambda m: m["supporting"].pop("direct_compatibility"),
            "missing exclusion": lambda m: m["supporting"]["exceptions"]["records"].pop(0),
            "expired": lambda m: m["supporting"]["exceptions"]["records"][0].update(expires_on="2025-01-31"),
            "extended": lambda m: m["supporting"]["exceptions"]["records"][1].update(expires_on="2028-01-31"),
            "missing advisory": lambda m: m["supporting"]["exceptions"]["records"][1]["advisories"].pop(),
            "foreign issue": lambda m: m["supporting"]["exceptions"]["records"][0].update(
                tracking_url="https://github.com/other/esf/issues/1"),
            "missing diskcache exception": lambda m: m["supporting"]["exceptions"]["records"].pop(2),
            "generic results": lambda m: m["gates"]["vm"].update(evidence=m["gates"]["restore"]["evidence"]),
            "generic assessment": lambda m: m["images"]["factory"]["sboms"].update(
                {"linux/arm64": m["images"]["factory"]["sboms"]["linux/amd64"]}),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                self.manifest = copy.deepcopy(good)
                mutate(self.manifest)
                self.assertTrue(self.verify())

    def test_record_must_identify_the_candidate_and_observation(self):
        for data in ({"kind": "vm"}, {"kind": "restore", **self.candidate}, {**self.candidate, "commit": "a" * 40, "kind": "vm"}):
            with self.subTest(data=data):
                self.write("vm", {"schema": "esf-qualification-record/v1", **data, "observations": "sample"})
                self.seal_review()
                self.assertTrue(self.verify())


if __name__ == "__main__":
    unittest.main()
