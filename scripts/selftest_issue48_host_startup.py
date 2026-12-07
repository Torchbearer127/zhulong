#!/usr/bin/env python3
"""Offline host-specific startup checks with isolated HOME and fake runtime tools."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class RuntimePresentation(unittest.TestCase):
    def test_missing_and_recorded_omc_display(self):
        from finalize_audit_workspace import runtime_hygiene_summary_line
        from render_handoff_summary import runtime_hygiene_lines
        with tempfile.TemporaryDirectory(prefix="zhulong-host-display-") as tmp:
            workspace = Path(tmp)
            missing = "\n".join(runtime_hygiene_lines(workspace))
            self.assertIn("not_recorded", missing)
            for language in ("en-US", "zh-CN"):
                summary = runtime_hygiene_summary_line(workspace, language=language)
                self.assertIn("not_recorded", summary)
                self.assertNotIn("/team", missing + summary)
                self.assertNotIn("/ultrawork", missing + summary)
                self.assertNotIn("bin/check_omc_runtime.sh", missing + summary)
            runtime = workspace / "runtime"
            runtime.mkdir()
            path = runtime / "runtime-hygiene-status.json"
            path.write_text(json.dumps({"recommended_mode": "cleanup_needed", "clean": False,
                                        "suspect_teammate_pids": ["7001"],
                                        "unresolved_review_only": [{"kind": "suspect_teammate_pid", "value": "7001"}],
                                        "resume_step": "Inspect the owning session."}))
            before = path.read_bytes()
            recorded = "\n".join(runtime_hygiene_lines(workspace))
            self.assertIn("current-host applicability and freshness are not established", recorded)
            self.assertIn("7001", recorded)
            self.assertIn("review-only", recorded)
            self.assertIn("cleanup_needed", recorded)
            english = runtime_hygiene_summary_line(workspace, language="en-US")
            chinese = runtime_hygiene_summary_line(workspace, language="zh-CN")
            self.assertIn("current-host applicability and freshness are not established", english)
            self.assertIn("未核对当前宿主适用性或时效", chinese)
            self.assertIn("unresolved review-only: `1`", english)
            self.assertIn("unresolved review-only：`1`", chinese)
            self.assertIn("Inspect the owning session.", english + chinese)
            self.assertEqual(before, path.read_bytes())


class HostStartup(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="zhulong-host-startup-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_text("# Harmless fixture\n")
        home = self.root / "home"
        home.mkdir()
        tools = self.root / "tools"
        tools.mkdir()
        self.calls = self.root / "runtime-calls"
        for name in ("docker", "ps", "tmux"):
            tool = tools / name
            tool.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$RUNTIME_TEST_LOG"\nexit 97\n')
            tool.chmod(0o755)
        self.env = {"PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                    "HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
                    "RUNTIME_TEST_LOG": str(self.calls), "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1",
                    "ZHULONG_OMC_MOCK_TEAMS_ENABLED": "0",
                    "ZHULONG_OMC_MOCK_TEAMMATE_RECORDS": "7001|claude --teammate-mode tmux audit",
                    "ZHULONG_OMC_MOCK_CURRENT_SESSION_ANCESTOR_PIDS": "\n",
                    "ZHULONG_OMC_MOCK_CURRENT_SESSION_TEAMMATE_PIDS": "\n",
                    "ZHULONG_OMC_MOCK_STALE_SOCKETS": "/tmp/claude-swarm-fixture",
                    "ZHULONG_OMC_MOCK_LIVE_SOCKETS": "\n"}
        self.run_command(["git", "init", "-q"])
        self.run_command(["git", "add", "README.md"])
        self.run_command(["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"])

    def run_command(self, command, expected=0):
        proc = subprocess.run(command, cwd=self.repo, env=self.env, text=True, capture_output=True, timeout=90)
        self.assertEqual(proc.returncode, expected, repr(command) + "\n" + proc.stdout + proc.stderr)
        return proc

    def startup(self, name, host=None, *options):
        command = ["bash", str(ROOT / "scripts/asr_start.sh"), "--repo-root", str(self.repo),
                   "--workspace-name", name, "--skip-plan"]
        if host is not None:
            command += ["--host", host]
        return self.run_command(command + list(options))

    def events(self, name):
        return [json.loads(line) for line in (self.repo / name / "audit-events.jsonl").read_text().splitlines()]

    def test_non_claude_profiles_skip_omc(self):
        for host, marker in (("codex", "Codex"), ("dsh", "DeepSeek Harness"),
                             ("generic", "current agent"), ("unknown-host", "current agent"),
                             (None, "current agent")):
            with self.subTest(host=host):
                name = "security-research-" + (host or "default")
                self.env["ZHULONG_HOST"] = "unrecognized-host"
                if host is None:
                    self.env.pop("ZHULONG_HOST")
                plain = self.startup(name, host, "--verbose", "--prompt-runtime-pid-review")
                self.assertIn(marker, plain.stdout)
                self.assertIn("never verify on the host", plain.stdout)
                for irrelevant in ("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", "OMC Runtime Attention", "/team", "ultrawork"):
                    self.assertNotIn(irrelevant, plain.stdout + plain.stderr)
                machine = json.loads(self.startup(name, host, "--json").stdout)
                self.assertEqual(set(machine), {"repo_root", "workspace_dir", "docker_gate", "runtime", "tooling_output", "plan_output"})
                runtime = machine["runtime"]
                self.assertEqual(runtime["host"], host if host in {"codex", "dsh", "generic"} else "generic")
                self.assertEqual(runtime["mode"], "not_applicable")
                self.assertIn(marker, runtime["resume_step"])
                self.assertFalse(runtime["teams_enabled"])
                self.assertFalse(runtime["cleanup_performed"])
                self.assertEqual(runtime["suspect_teammate_pids"], [])
                self.assertEqual(machine["docker_gate"]["status"], "unavailable")
                workspace = self.repo / name
                handoff = (workspace / "handoff-summary.md").read_text()
                self.assertNotIn("/team", handoff)
                self.assertNotIn("/ultrawork", handoff)
                self.assertIn("No OMC runtime review is recorded", handoff)
                self.assertFalse((workspace / "runtime/runtime-hygiene-status.json").exists())
                self.assertFalse(any(event["event_name"] == "omc_runtime_checked" for event in self.events(name)))
                state = json.loads((workspace / "stage-status.json").read_text())
                self.assertEqual((state["stage"], state["status"]), ("intake", "running"))
                self.assertIn("docker_gate_unavailable", [event["event_name"] for event in self.events(name)])
                if host == "dsh":
                    self.assertIn("full end-to-end validation remains incomplete", runtime["resume_step"])
        self.assertTrue(all(line.startswith("docker ") for line in self.calls.read_text().splitlines()))

    def test_explicit_config_and_claude_read_only(self):
        self.env["ZHULONG_HOST"] = "codex"
        configured = json.loads(self.startup("security-research-configured", None, "--json").stdout)
        self.assertEqual(configured["runtime"]["host"], "codex")
        name = "security-research-claude"
        plain = self.startup(name, "claude-code", "--prompt-runtime-pid-review")
        self.assertIn("Claude Code", plain.stdout)
        self.assertIn("OMC Runtime Attention", plain.stdout)
        machine = json.loads(self.startup(name, "claude-code", "--json").stdout)
        self.assertEqual(machine["runtime"]["host"], "claude-code")
        self.assertEqual(machine["runtime"]["mode"], "cleanup_needed")
        self.assertEqual(machine["runtime"]["suspect_teammate_pids"], ["7001"])
        self.assertFalse(machine["runtime"]["cleanup_performed"])
        self.assertEqual(machine["docker_gate"]["status"], "unavailable")
        status_path = self.repo / name / "runtime/runtime-hygiene-status.json"
        status = json.loads(status_path.read_text())
        self.assertEqual(status["cleanup_actions"], [])
        self.assertEqual(status["stale_swarm_sockets"], ["/tmp/claude-swarm-fixture"])
        self.assertTrue(all(event["transition_kind"] == "observe"
                            for event in self.events(name) if event["event_name"] == "omc_runtime_checked"))
        self.env["ZHULONG_OMC_MOCK_CURRENT_SESSION_TEAMMATE_PIDS"] = "7001"
        self.env["ZHULONG_OMC_MOCK_STALE_SOCKETS"] = "\n"
        protected = json.loads(self.startup(name, "claude-code", "--json").stdout)["runtime"]
        self.assertEqual(protected["ignored_current_session_teammate_pids"], ["7001"])
        self.assertEqual(protected["suspect_teammate_pids"], [])
        self.assertEqual(protected["mode"], "single_agent_only")
        self.env["ZHULONG_OMC_MOCK_TEAMS_ENABLED"] = "1"
        self.assertEqual(json.loads(self.startup(name, "claude-code", "--json").stdout)["runtime"]["mode"], "native_team_ready")
        old_status = status_path.read_bytes()
        old_observations = sum(event["event_name"] == "omc_runtime_checked" for event in self.events(name))
        changed_host = json.loads(self.startup(name, "generic", "--json").stdout)
        self.assertEqual(changed_host["runtime"]["mode"], "not_applicable")
        self.assertEqual(status_path.read_bytes(), old_status)
        self.assertEqual(sum(event["event_name"] == "omc_runtime_checked" for event in self.events(name)), old_observations)

    def test_unknown_values_and_option_errors(self):
        marker = "$(touch SENTINEL)"
        self.env["ZHULONG_HOST"] = marker
        proc = self.startup("security-research-unknown-config", None, "--json")
        self.assertEqual(json.loads(proc.stdout)["runtime"]["host"], "generic")
        self.assertNotIn(marker, proc.stdout + proc.stderr)
        self.assertFalse((self.repo / "SENTINEL").exists())
        for arguments in (["--hust", "codex"], ["--host"], ["--host", "--json"], ["--host", "-h"]):
            proc = self.run_command(["bash", str(ROOT / "scripts/asr_start.sh"), *arguments], 1)
            self.assertEqual(proc.stdout, "")
        source_skill = ROOT / "skills/zhulong/SKILL.md"
        if source_skill.exists():
            self.assertEqual(source_skill.read_bytes(), (ROOT / "templates/claude-skill/SKILL.md").read_bytes())
        else:
            self.assertTrue((ROOT / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
