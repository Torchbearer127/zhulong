#!/usr/bin/env python3
"""Offline startup presentation checks; Docker never delegates to a daemon."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class StartupOutput(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="zhulong-startup-output-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo `touch SENTINEL`"
        self.repo.mkdir()
        (self.repo / "app.py").write_text("print('harmless')\n")
        tools = self.root / "tools"
        tools.mkdir()
        docker = tools / "docker"
        docker.write_text("#!/bin/sh\nprintf '%s\\n' 'fixture Docker unavailable' >&2\nexit 97\n")
        docker.chmod(0o755)
        home = self.root / "home"
        home.mkdir()
        self.env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                    "HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPATH": os.pathsep.join(sys.path)}
        self.env.update({key: "\n" for key in (
            "ZHULONG_OMC_MOCK_TEAMMATE_RECORDS", "ZHULONG_OMC_MOCK_CURRENT_SESSION_ANCESTOR_PIDS",
            "ZHULONG_OMC_MOCK_CURRENT_SESSION_TEAMMATE_PIDS", "ZHULONG_OMC_MOCK_STALE_SOCKETS")})
        self.run_command(["git", "init", "-q"])
        self.run_command(["git", "add", "app.py"])
        self.run_command(["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"])

    def run_command(self, args, expected=0):
        proc = subprocess.run(args, cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=90)
        detail = repr(args) + "\n" + proc.stdout + proc.stderr
        if expected is None:
            self.assertNotEqual(proc.returncode, 0, detail)
        else:
            self.assertEqual(proc.returncode, expected, detail)
        self.assertFalse((self.repo / "SENTINEL").exists())
        return proc

    def entry(self, script, option, name):
        return ["bash", str(ROOT / "scripts" / script), option, str(self.repo), "--workspace-name", name]

    def unsafe_exclude(self):
        exclude = self.repo / ".git/info/exclude"
        saved = self.root / "saved-exclude"
        exclude.rename(saved)
        exclude.symlink_to(saved)

    def test_default_json_advice(self):
        name = "security-research-output"
        start = self.entry("asr_start.sh", "--repo-root", name)
        start += ["--host", "claude-code"]
        self.env["ZHULONG_OMC_MOCK_TEAMMATE_RECORDS"] = "12349|claude --teammate-mode tmux audit"
        self.env["ZHULONG_OMC_MOCK_CURRENT_SESSION_TEAMMATE_PIDS"] = "12349"
        plain = self.run_command(start)
        self.assertLessEqual(len(plain.stdout.encode()), 6000)
        self.assertEqual(plain.stdout.count("\nNext:"), 1)
        self.assertIn(str(self.repo / name), plain.stdout)
        for forbidden in ("$WORKSPACE_DIR", "In Claude Code", "`zhulong`", "`/team`", "Suggested next steps:"):
            self.assertNotIn(forbidden, plain.stdout)
        self.assertIn("status=unavailable", plain.stdout)
        self.assertIn("never verify on the host", plain.stdout)
        self.assertIn("docker_resource_baseline_unavailable=", plain.stderr)
        self.assertNotIn("Current-session teammate PIDs", plain.stdout)
        ws = self.repo / name
        actions = json.loads((ws / "next-actions.json").read_text())
        self.assertIn(actions["classification"], plain.stdout)
        self.assertIn(actions["actions"][0]["blocking_code"], plain.stdout)
        machine = json.loads(self.run_command(start + ["--json"]).stdout)
        self.assertEqual(set(machine), {"repo_root", "workspace_dir", "docker_gate", "runtime", "tooling_output", "plan_output"})
        self.assertEqual(machine["docker_gate"]["status"], "unavailable")
        self.assertIn("cleanup_performed", machine["runtime"])
        self.assertEqual(machine["runtime"]["ignored_current_session_teammate_pids"], ["12349"])
        self.assertTrue(machine["tooling_output"])
        self.assertTrue(machine["plan_output"])
        verbose = self.run_command(start + ["--verbose"])
        self.assertIn("Tooling summary:", verbose.stdout)
        self.assertIn("must not be terminated as stale residue", verbose.stdout)
        saved_tmpdir = self.env.get("TMPDIR")
        self.env["TMPDIR"] = str(self.root / "missing-temp")
        try:
            fallback = self.run_command(start)
            self.assertIn("Zhulong workspace prepared.", fallback.stdout)
            self.assertLessEqual(len(fallback.stdout.encode()), 6000)
            self.assertNotIn("status=ready", fallback.stdout)
        finally:
            if saved_tmpdir is None:
                self.env.pop("TMPDIR", None)
            else:
                self.env["TMPDIR"] = saved_tmpdir
        contract = ws / "zhulong-target.yaml"
        contract.write_text("target: broken\n")
        invalid_advice = self.run_command(start + ["--prompt-runtime-pid-review"])
        self.assertIn("Next: guidance unavailable", invalid_advice.stdout)
        self.assertIn("12349", invalid_advice.stdout)
        self.assertIn("must not be terminated as stale residue", invalid_advice.stdout)
        self.assertIn("AUTHORITY_INVALID", invalid_advice.stderr)
        self.assertEqual(json.loads(self.run_command(start + ["--json"]).stdout)["docker_gate"]["status"], "unavailable")
        contract.unlink()
        self.unsafe_exclude()
        for entry in (start, start + ["--json"]):
            failure = self.run_command(entry, 2)
            self.assertEqual(failure.stdout, "")
            self.assertIn("UNSAFE_METADATA_SYMLINK", failure.stderr)

    def test_local_entrypoints(self):
        bootstrap = self.entry("bootstrap_verification_workspace.sh", "--target-dir", "security-research-bootstrap")
        standalone = self.run_command(bootstrap)
        self.assertNotIn("preserve ", standalone.stdout)
        self.assertEqual(standalone.stdout.count("\nNext:"), 1)
        self.assertIn(str(self.repo / "security-research-bootstrap/handoff-summary.md"), standalone.stdout)
        self.assertNotIn("bin/asr-start.sh", standalone.stdout)
        self.assertIn("docker_resource_baseline_unavailable=", standalone.stderr)
        verbose = self.run_command(bootstrap[:-1] + ["security-research-verbose", "--verbose"])
        self.assertIn("write    ", verbose.stdout)
        prepare = self.entry("prepare_target_repo.sh", "--source", "security-research-prepare")
        prepared = self.run_command(prepare)
        self.assertEqual(prepared.stdout.count("\nNext:"), 1)
        self.assertIn("docker_resource_baseline_unavailable=", prepared.stderr)
        source = self.entry("asr_start.sh", "--source", "security-research-source")
        self.assertEqual(self.run_command(source).stdout.count("\nNext:"), 1)

    def test_failure_diagnostics(self):
        for script, option in (("bootstrap_verification_workspace.sh", "--target-dir"),
                               ("prepare_target_repo.sh", "--source"), ("asr_start.sh", "--repo-root")):
            failure = self.run_command(self.entry(script, option, "../unsafe"), None)
            self.assertIn("Unsafe --workspace-name", failure.stderr)
        self.unsafe_exclude()
        entries = [self.entry(script, option, name) for script, option, name in (
            ("asr_start.sh", "--repo-root", "security-research-unsafe-start"),
            ("bootstrap_verification_workspace.sh", "--target-dir", "security-research-unsafe-bootstrap"),
            ("prepare_target_repo.sh", "--source", "security-research-unsafe-prepare"),
            ("asr_start.sh", "--source", "security-research-unsafe-source"))]
        entries.append(self.entry("asr_start.sh", "--repo-root", "security-research-unsafe-json") + ["--json"])
        for entry in entries:
            failure = self.run_command(entry, 2)
            self.assertIn("UNSAFE_METADATA_SYMLINK", failure.stdout + failure.stderr)
            self.assertNotIn("Zhulong workspace prepared.", failure.stdout)
            if entry[1] == str(ROOT / "scripts/asr_start.sh"):
                self.assertEqual(failure.stdout, "")
                self.assertIn("UNSAFE_METADATA_SYMLINK", failure.stderr)


if __name__ == "__main__":
    unittest.main()
