#!/usr/bin/env python3
"""Offline startup/Recon regression; Docker is always a non-delegating stub."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from blocked_verification import detect_blocked_verification

ROOT = Path(__file__).resolve().parent.parent


class SourceReconStartup(unittest.TestCase):
    def test_unavailable_startup_recon_and_strict_verification(self):
        with tempfile.TemporaryDirectory(prefix="zhulong-source-recon-") as tmp:
            root = Path(tmp)
            repo = root / "repo"
            fixture = ROOT / "assets/fixtures/recon-result/service"
            shutil.copytree(fixture / "repo", repo)
            tools = root / "tools"
            tools.mkdir()
            calls = root / "docker-calls"
            docker = tools / "docker"
            docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_TEST_LOG"\n'
                              'if [ "${DOCKER_TEST_READY:-0}" = 1 ]; then exit 0; fi\nexit 97\n')
            docker.chmod(0o755)
            env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                   "DOCKER_TEST_LOG": str(calls), "PYTHONDONTWRITEBYTECODE": "1"}

            def run(args, ok=True):
                p = subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, timeout=90)
                if ok:
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                else:
                    self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                return p

            run(["git", "init", "-q"])
            run(["git", "add", "."])
            run(["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"])
            name = "security-research-source-recon"
            run(["bash", str(ROOT / "scripts/asr_start.sh"), "--repo-root", str(repo),
                 "--workspace-name", name, "--skip-plan", "--json"])
            workspace = repo / name
            state_path = workspace / "stage-status.json"
            state = lambda: json.loads(state_path.read_text())
            self.assertEqual((state()["stage"], state()["status"]), ("intake", "running"))
            journal = workspace / "audit-events.jsonl"
            events = [json.loads(line) for line in journal.read_text().splitlines()]
            observed = [event for event in events if event["event_name"] == "docker_gate_unavailable"]
            self.assertEqual(len(observed), 1)
            self.assertEqual(observed[0]["transition_kind"], "observe")
            self.assertEqual(observed[0]["reason_code"], "prerequisite_missing")
            self.assertFalse(detect_blocked_verification(workspace)["blocked"])

            writer = workspace / "bin/write-audit-event.py"

            def advance(stage):
                run([sys.executable, str(writer), "--workspace-dir", str(workspace),
                     "--stage", stage, "--status", "running", "--transition-kind", "advance",
                     "--accept-current-revision", "--event", "fixture_advance", "--message", "Fixture."])

            advance("recon")
            shutil.copytree(fixture / "workspace", workspace, dirs_exist_ok=True)
            result = workspace / "recon-result.json"
            shutil.copyfile(workspace / "cases/complete-service.json", result)
            valid_result = result.read_bytes()
            before_invalid = journal.read_bytes(), state_path.read_bytes()
            result.write_text("{}\n")
            run([sys.executable, str(ROOT / "scripts/finalize_stage.py"), "--workspace-dir", str(workspace),
                 "--repo-root", str(repo), "--stage", "recon", "--result", result.name,
                 "--expected-result-sha256", "sha256:" + hashlib.sha256(result.read_bytes()).hexdigest(),
                 "--expected-state-revision", str(state()["state_revision"]), "--json"], ok=False)
            self.assertEqual(before_invalid, (journal.read_bytes(), state_path.read_bytes()))
            result.write_bytes(valid_result)
            run([sys.executable, str(ROOT / "scripts/finalize_stage.py"), "--workspace-dir", str(workspace),
                 "--repo-root", str(repo), "--stage", "recon", "--result", result.name,
                 "--expected-result-sha256", "sha256:" + hashlib.sha256(result.read_bytes()).hexdigest(),
                 "--expected-state-revision", str(state()["state_revision"]), "--json"])
            self.assertEqual((state()["stage"], state()["status"]), ("recon", "completed"))
            for stage in ("candidate_generation", "triage", "verification"):
                advance(stage)
            attempt = run(["bash", str(workspace / "bin/run-verification-case.sh"),
                 "--workspace-dir", str(workspace), "--case-id", "no-docker", "--mode", "docker-run",
                 "--image", "fixture:local", "--timeout-seconds", "10",
                 "--expected-oracle", "NEVER", "--", "true"], ok=False)
            verification_path = workspace / "evidence/no-docker/verification-result.json"
            self.assertTrue(verification_path.is_file(), attempt.stdout + attempt.stderr)
            verification = json.loads(verification_path.read_text())
            self.assertEqual(verification["status"], "blocked_docker_unavailable")
            self.assertFalse(verification["poc_command_invoked"])
            self.assertTrue(detect_blocked_verification(workspace)["blocked"])
            run(["bash", str(workspace / "bin/check-docker-gate.sh"), "--repo-root", str(repo)], ok=False)
            self.assertEqual(state()["status"], "blocked")
            blocker = state()["blocker"]
            before_advisory = state()
            journal_before_advisory = journal.read_bytes()
            run(["bash", str(workspace / "bin/check-docker-gate.sh"), "--repo-root", str(repo),
                 "--advisory"], ok=False)
            self.assertEqual(state()["status"], "blocked")
            self.assertEqual(state()["blocker"], blocker)
            self.assertEqual(state()["state_revision"], before_advisory["state_revision"] + 1)
            journal_after_advisory = journal.read_bytes()
            self.assertTrue(journal_after_advisory.startswith(journal_before_advisory))
            appended = journal_after_advisory[len(journal_before_advisory):].splitlines()
            self.assertEqual(len(appended), 1)
            observation = json.loads(appended[0])
            self.assertEqual(observation["event_name"], "docker_gate_unavailable")
            self.assertEqual(observation["transition_kind"], "observe")
            self.assertEqual(observation["stage"], before_advisory["stage"])
            self.assertEqual(observation["from_status"], "blocked")
            self.assertEqual(observation["to_status"], "blocked")
            self.assertEqual(observation["blocker"], blocker)
            self.assertEqual(observation["resume_step"], before_advisory["resume_step"])
            env["DOCKER_TEST_READY"] = "1"
            run(["bash", str(workspace / "bin/check-docker-gate.sh"), "--repo-root", str(repo)])
            self.assertEqual(state()["status"], "blocked")
            self.assertEqual(state()["blocker"], blocker)
            env.pop("DOCKER_TEST_READY")
            run([sys.executable, str(ROOT / "scripts/finalize_audit_workspace.py"),
                 "--workspace-dir", str(workspace), "--result", "completed_no_confirmed_findings"], ok=False)
            self.assertFalse(any(json.loads(line).get("event_name") == "finalization_succeeded"
                                 for line in journal.read_text().splitlines()))
            self.assertTrue(all(line.startswith("info") or line.startswith("compose version")
                                for line in calls.read_text().splitlines()))


if __name__ == "__main__":
    unittest.main()
