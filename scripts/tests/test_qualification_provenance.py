"""Exercise release inputs without a provider or a signing identity."""

import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class SourceBindingTests(unittest.TestCase):
    def test_promotion_rechecks_live_advisories_and_upstream_release(self):
        from qualification_provenance import recheck_exceptions
        from check_python_audit import ALLOWED
        from datetime import date
        metadata = {f"{name}/{version}": {
            "info": {"version": version},
            "vulnerabilities": [dict(id=advisory, fixed_in=[], withdrawn=None) for advisory in ids],
        } for (name, version), ids in ALLOWED.items()}
        metadata["orjson"] = {"info": {"version": "3.13.0"}}
        today = date(2026, 12, 12)
        recheck_exceptions(metadata.__getitem__, today)
        with self.assertRaises(ValueError):
            recheck_exceptions(metadata.__getitem__, date(2027, 1, 31))
        metadata["orjson"]["info"]["version"] = "3.13.1"
        with self.assertRaises(ValueError):
            recheck_exceptions(metadata.__getitem__, today)
        metadata["orjson"]["info"]["version"] = "3.13.0"
        metadata["diskcache/5.6.3"]["vulnerabilities"][0]["fixed_in"] = ["5.6.4"]
        with self.assertRaises(ValueError):
            recheck_exceptions(metadata.__getitem__, today)

    def test_only_tagged_trusted_workflows_can_sign_or_promote(self):
        workflows = Path(__file__).resolve().parents[2] / ".github/workflows"
        for name in ("qualification-evidence", "qualification", "release"):
            with self.subTest(workflow=name):
                self.assertIn("scripts/qualification_provenance.py", (workflows / f"{name}.yml").read_text())

    def test_workflow_and_run_identity(self):
        from qualification_provenance import check_run
        repo, sha, tag = "example/app", "1" * 40, "v1.0.0-rc.6"
        run = dict(repository={"full_name": repo}, id=41, conclusion="success", status="completed",
                   head_branch=tag, head_sha=sha, event="workflow_dispatch", path=".github/workflows/release.yml")
        check_run(run, repo, sha, tag, "41", "release")
        for key, value in [("repository", {"full_name": "other/repo"}), ("id", 42),
                           ("head_branch", "master"), ("head_sha", "2" * 40), ("conclusion", "failure"),
                           ("path", ".github/workflows/ci.yml"), ("event", "push")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_run({**run, key: value}, repo, sha, tag, "41", "release")

    def test_artifact_digest_and_relative_files(self):
        from qualification_provenance import unpack_artifact
        with tempfile.TemporaryDirectory() as work:
            for name in ("evidence/report.json", "../outside.json", "/outside.json", "evidence/../../file"):
                data = io.BytesIO()
                with zipfile.ZipFile(data, "w") as archive:
                    archive.writestr(name, b"record")
                content = data.getvalue()
                digest = "sha256:" + hashlib.sha256(content).hexdigest()
                with self.assertRaises(ValueError):
                    unpack_artifact(content, "sha256:" + "0" * 64, Path(work))
                if name == "evidence/report.json":
                    unpack_artifact(content, digest, Path(work))
                    self.assertEqual((Path(work) / name).read_bytes(), b"record")
                else:
                    with self.assertRaises(ValueError):
                        unpack_artifact(content, digest, Path(work))

    def test_release_comparison_checks_all_eight_files(self):
        from qualification_provenance import compare_assets
        with tempfile.TemporaryDirectory() as work:
            left, right = Path(work) / "dispatch", Path(work) / "published"
            for directory in (left, right):
                directory.mkdir()
                for platform in ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"):
                    (directory / f"esf_factory_1.0.0-rc.6_{platform}.tar.gz").write_bytes(b"fixture")
                for name in ("release-manifest.json", "dependency-inventory.json", "checksums.txt", "sbom.cdx.json"):
                    (directory / name).write_bytes(b"fixture")
            compare_assets(left, right, "v1.0.0-rc.6")
            (left / "sbom.cdx.json").write_bytes(b"modified")
            with self.assertRaises(ValueError):
                compare_assets(left, right, "v1.0.0-rc.6")
            for directory in (left, right):
                (directory / "sbom.cdx.json").unlink()
            with self.assertRaises(ValueError):
                compare_assets(left, right, "v1.0.0-rc.6")
