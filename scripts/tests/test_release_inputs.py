"""Release checks must fail on live risk or inconsistent pinned inputs."""
import copy
from datetime import date
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))


class ReleaseInputs(unittest.TestCase):
    def test_docker_tests_use_the_inventory_python(self):
        makefile = (ROOT / "Makefile").read_text()
        assertion = next(line for line in makefile.splitlines() if "sys.version_info" in line)
        self.assertIn("$(PYTHON_VERSION)", assertion)

    def test_inventory_requires_both_python_downloads(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "candidate"
            shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(
                ".git", ".context", ".factory", "node_modules", ".venv", "bin"))
            catalog = root / "deploy/images/python-downloads.json"
            data = json.loads(catalog.read_text())
            arm = next(key for key in data if "-aarch64-" in key)
            x86 = next(key for key in data if "-x86_64-" in key)
            for case in ("missing", "wrong architecture"):
                with self.subTest(case=case):
                    altered = copy.deepcopy(data)
                    if case == "missing":
                        del altered[arm]
                    else:
                        altered[arm]["url"] = data[x86]["url"]
                    catalog.write_text(json.dumps(altered))
                    run = subprocess.run([sys.executable, "scripts/verify-release-inventory.py"],
                                         cwd=root, capture_output=True, text=True)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("Python download for aarch64", run.stderr)

    def test_inventory_detects_builder_drift_even_with_new_recipe_hash(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "candidate"
            shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(
                ".git", ".context", ".factory", "node_modules", ".venv", "bin"))
            inventory = json.loads((root / "release/inventory.json").read_text())
            recipe = root / "deploy/cube/Dockerfile"
            original = recipe.read_text()
            for old, new in [
                ("x/net@v" + inventory["dependencies"]["x_net"], "x/net@v0.0.1"),
                (inventory["dependencies"]["envd"]["binary_sha256"] + "  /out/envd", "0" * 64 + "  /out/envd"),
            ]:
                with self.subTest(old=old):
                    self.assertIn(old, original)
                    recipe.write_text(original.replace(old, new))
                    inventory["templates"]["recipe_sha256"] = hashlib.sha256(recipe.read_bytes()).hexdigest()
                    for path in ("release/inventory.json", "internal/releaseinfo/inventory.json"):
                        (root / path).write_text(json.dumps(inventory))
                    run = subprocess.run([sys.executable, "scripts/verify-release-inventory.py"],
                                         cwd=root, capture_output=True, text=True)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("envd", run.stderr)

    def test_python_exception_only_covers_bound_advisories(self):
        from check_python_audit import audit_issues
        deps = [{"name": "orjson", "version": "3.13.0",
                 "vulns": [{"id": "PYSEC-2026-4403", "fix_versions": []}]},
                {"name": "diskcache", "version": "5.6.3",
                 "vulns": [{"id": "GHSA-w8v5-vhqr-4h9v", "fix_versions": []}]}]
        today = date(2026, 12, 12)
        self.assertEqual(audit_issues(deps, today, "3.13.0"), [])
        self.assertTrue(audit_issues(deps, date(2027, 1, 31), "3.13.0"))
        self.assertTrue(audit_issues(deps, today, "3.13.1"))
        self.assertTrue(audit_issues([], today, "3.13.0"))
        for change in ({"id": "PYSEC-2026-9999"}, {"fix_versions": ["3.13.1"]}):
            altered = copy.deepcopy(deps)
            altered[0]["vulns"][0].update(change)
            self.assertTrue(audit_issues(altered, today, "3.13.0"))
        for change in ({"name": "other"}, {"version": "3.13.1"}, {"skip_reason": "not audited"}):
            altered = copy.deepcopy(deps)
            altered[0].update(change)
            self.assertTrue(audit_issues(altered, today, "3.13.0"))
