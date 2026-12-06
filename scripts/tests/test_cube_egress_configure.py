import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy/cube/cube-egress-configure.sh"
WRAPPER = ROOT / "deploy/cube/cube-egress-net-init-scoped.sh"


class CubeEgressConfigureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.install = base / "install"
        self.install.mkdir()
        self.marks = base / "l7-marks.conf"
        self.env_file = self.install / ".one-click.env"
        self.env_file.write_text("ONE_CLICK_DEPLOY_ROLE=control\nCUBE_L7_MARK_HTTP=0xCE010000\n")
        self.stable = base / "stable/esf-net-init.sh"
        self.bin = base / "bin"
        self.bin.mkdir()
        self.systemctl = self.bin / "systemctl"
        self.ip = self.bin / "ip"
        self.systemctl.write_text("#!/bin/sh\necho active\n")
        self.ip.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  *"link show cube-dev"*) exit 0 ;;\n'
            '  *"-4 rule show"*) echo "5208: from all fwmark 0xcf000000/0xff000000 iif cube-dev lookup 100"; '
            'echo "5209: from all fwmark 0xce000000/0xff000000 iif cube-dev lookup 100" ;;\n'
            "esac\n"
        )
        for path in (self.systemctl, self.ip):
            path.chmod(0o755)

    def env(self, **extra):
        env = dict(os.environ)
        env.update({
            "ESF_EGRESS_INSTALL_ROOT": str(self.install),
            "ESF_EGRESS_MARKS_FILE": str(self.marks),
            "ESF_EGRESS_ENV_FILE": str(self.env_file),
            "ESF_EGRESS_STABLE_WRAPPER": str(self.stable),
            "ESF_EGRESS_WRAPPER_SOURCE": str(WRAPPER),
            "ESF_EGRESS_SYSTEMCTL": str(self.systemctl),
            "ESF_EGRESS_IP": str(self.ip),
        })
        env.update(extra)
        return env

    def run_script(self, *args, **extra):
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=self.env(**extra),
            check=False,
        )

    def test_check_fails_on_the_upgrade_regression(self):
        self.marks.write_text(
            "CUBE_L7_MARK_HTTP=0xCE010000\n"
            "CUBE_L7_MARK_HTTPS=0xCE020000\n"
            "CUBE_L7_MARK_MASK=0xFFFF0000\n"
        )
        self.systemctl.write_text("#!/bin/sh\necho failed\n")
        self.ip.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  *"link show cube-dev"*) exit 0 ;;\n'
            '  *"-4 rule show"*) exit 0 ;;\n'
            "esac\n"
        )
        for path in (self.systemctl, self.ip):
            path.chmod(0o755)

        result = self.run_script("--check")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        for expected in ("wrapper is missing", "is failed", "scoped", "Calico"):
            self.assertIn(expected, combined)

    def test_check_passes_when_the_host_is_healthy(self):
        self.marks.write_text(
            "CUBE_L7_MARK_HTTP=0xCE000000\n"
            "CUBE_L7_MARK_HTTPS=0xCF000000\n"
            "CUBE_L7_MARK_MASK=0xFF000000\n"
        )
        self.stable.parent.mkdir(parents=True)
        self.stable.write_text("#!/bin/sh\n")
        self.stable.chmod(0o755)

        result = self.run_script("--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("CubeEgress check PASSED", result.stdout)

    def test_apply_is_idempotent_in_a_test_root(self):
        result = self.run_script(
            "--apply",
            ESF_EGRESS_ALLOW_UNPRIVILEGED="1",
            ESF_EGRESS_NO_RESTART="1",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.stable.is_file())
        self.assertIn("CUBE_L7_MARK_HTTP=0xCE010000", self.marks.read_text())
        persisted = self.env_file.read_text()
        self.assertIn(f"CUBE_EGRESS_NET_INIT={self.stable}", persisted)
        self.assertIn("CUBE_L7_MARK_MASK=0xFFFF0000", persisted)
        self.assertEqual(persisted.count("CUBE_L7_MARK_HTTP="), 1)

        second = self.run_script(
            "--apply",
            ESF_EGRESS_ALLOW_UNPRIVILEGED="1",
            ESF_EGRESS_NO_RESTART="1",
        )
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(self.env_file.read_text().count("CUBE_EGRESS_NET_INIT="), 1)

    def test_dry_run_changes_nothing(self):
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.stable.exists())
        self.assertFalse(self.marks.exists())
        self.assertIn("no changes", result.stdout)

    def test_marks_are_read_from_env_before_the_reset_marks_file(self):
        self.marks.write_text(
            "CUBE_L7_MARK_HTTP=0xCE010000\n"
            "CUBE_L7_MARK_HTTPS=0xCE020000\n"
            "CUBE_L7_MARK_MASK=0xFFFF0000\n"
        )
        self.env_file.write_text(
            "ONE_CLICK_DEPLOY_ROLE=control\n"
            "CUBE_L7_MARK_HTTP=0xCE000000\n"
            "CUBE_L7_MARK_HTTPS=0xCF000000\n"
            "CUBE_L7_MARK_MASK=0xFF000000\n"
        )
        self.stable.parent.mkdir(parents=True)
        self.stable.write_text("#!/bin/sh\n")
        self.stable.chmod(0o755)

        result = self.run_script("--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Calico", result.stderr)
        self.assertIn("http=0xCE000000", result.stdout)

    def test_modes_are_mutually_exclusive(self):
        result = self.run_script("--check", "--apply")
        self.assertEqual(result.returncode, 2)
        self.assertIn("only one of", result.stderr)

    def test_apply_refuses_colliding_defaults_on_a_fresh_host(self):
        self.env_file.unlink()
        result = self.run_script(
            "--apply",
            ESF_EGRESS_ALLOW_UNPRIVILEGED="1",
            ESF_EGRESS_NO_RESTART="1",
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("refusing to persist colliding", result.stderr)
        self.assertFalse(self.stable.exists())


if __name__ == "__main__":
    unittest.main()
