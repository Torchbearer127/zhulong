#!/usr/bin/env python3
"""Offline initial next-actions checks against real startup and consumers."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class InitialActions(unittest.TestCase):
    def test_recon_preparation_is_r2_only(self):
        from next_actions import _derive_actions
        with tempfile.TemporaryDirectory(prefix="zhulong-r2-guidance-") as tmp:
            handoff = {"integrity": {"overall": "valid", "journal_digest": "sha256:" + "0" * 64},
                       "protocol_mode": "r2", "stage": "intake", "status": "running",
                       "counts": {}, "recon": {"status": "missing"},
                       "tested_ref": {"verified": True}, "artifacts": []}
            actions = _derive_actions(Path(tmp), handoff)
            self.assertEqual(len(actions), 1)
            self.assertEqual(actions[0]["blocking_code"], "ENTRYPOINT_CHAIN_INCOMPLETE")
            handoff["protocol_mode"] = "legacy_r1"
            self.assertEqual(_derive_actions(Path(tmp), handoff), [])

    def test_initial_guidance_and_invalid_authority(self):
        with tempfile.TemporaryDirectory(prefix="zhulong-initial-actions-") as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Harmless fixture\n")
            tools = root / "tools"
            tools.mkdir()
            docker = tools / "docker"
            docker.write_text("#!/bin/sh\nexit 97\n")
            docker.chmod(0o755)
            env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                   "PYTHONDONTWRITEBYTECODE": "1"}

            def run(args, expected=0):
                proc = subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, timeout=90)
                self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
                return proc

            run(["git", "init", "-q"])
            run(["git", "add", "README.md"])
            commit = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.invalid", "commit"]
            run(commit + ["-qm", "Fixture"])
            name = "security-research-initial"
            run(["bash", str(ROOT / "scripts/asr_start.sh"), "--repo-root", str(repo),
                 "--workspace-name", name, "--skip-plan", "--json"])
            ws = repo / name
            args = ["--workspace-dir", str(ws), "--repo-root", str(repo), "--json"]
            render = [sys.executable, str(ROOT / "scripts/render_next_actions.py"), *args]
            validate = [sys.executable, str(ROOT / "scripts/validate_next_actions.py"), *args]
            before = [(ws / path).read_bytes() for path in ("audit-events.jsonl", "stage-status.json", "handoff-state.json")]
            doc = json.loads(run(render).stdout)["state"]
            self.assertEqual(doc["classification"], "blocked_invalid_authority")
            self.assertFalse(doc["tested_ref"]["verified"])
            self.assertIsNone(doc["tested_ref"]["value"])
            self.assertEqual(doc["checkout_commit"], run(["git", "rev-parse", "HEAD"]).stdout.strip())
            self.assertEqual(doc["actions"][0]["suggested_entrypoint"]["parameters"],
                             [{"name": "artifact", "value": "zhulong-target.yaml"}])
            self.assertEqual(doc, json.loads(run(render).stdout)["state"])
            run(validate)
            self.assertEqual(before, [(ws / path).read_bytes() for path in ("audit-events.jsonl", "stage-status.json", "handoff-state.json")])
            run(commit + ["--allow-empty", "-qm", "New checkout"])
            run(validate, 1)
            run(render)
            (repo / ".git").rename(repo / ".git.saved")
            try:
                run(render, 1)
            finally:
                (repo / ".git.saved").rename(repo / ".git")
            contract = ws / "zhulong-target.yaml"
            contract.write_text("target: broken\n")
            saved = (ws / "next-actions.json").read_bytes()
            self.assertEqual(json.loads(run(render, 1).stdout)["error_code"], "AUTHORITY_INVALID")
            self.assertEqual(saved, (ws / "next-actions.json").read_bytes())
            shutil.copyfile(ROOT / "assets/fixtures/recon-result/service/workspace/zhulong-target.yaml", contract)
            run([sys.executable, str(ROOT / "scripts/render_handoff_state.py"), *args])
            ordinary = json.loads(run(render).stdout)["state"]
            self.assertEqual(ordinary["classification"], "action_required")
            self.assertNotIn("checkout_commit", ordinary)
            self.assertTrue(ordinary["actions"])
            self.assertEqual(ordinary["actions"][0]["suggested_entrypoint"]["parameters"],
                             [{"name": "artifact", "value": "recon-result.json"}])
            run(validate)


if __name__ == "__main__":
    unittest.main()
