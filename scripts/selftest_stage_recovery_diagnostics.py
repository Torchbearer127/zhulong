#!/usr/bin/env python3
"""Offline fixtures for recoverable diagnostics, never authority or execution."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit_transition_policy import (
    FORWARD_STAGE_EDGES, OPTIONAL_STAGES, RETURN_STAGE_EDGES, STAGES,
    TransitionPolicyError, TransitionState, validate_transition,
)

ROOT = Path(__file__).resolve().parent.parent


class StageRecoveryDiagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="stage-recovery-")
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        (self.workspace / "asr-config.json").write_text('{"schema_version":1}\n', encoding="utf-8")
        (self.workspace / "audit-log.md").write_text("# Audit Log\n", encoding="utf-8")
        proc, payload = self.write("intake", "start", revision=0)
        self.assertEqual(proc.returncode, 0, payload)

    def write(self, stage: str, kind: str, *, revision: int = 1, extra: list[str] | None = None):
        command = [sys.executable, str(ROOT / "scripts/write_audit_event.py"),
                   "--workspace-dir", str(self.workspace), "--protocol-mode", "r2",
                   "--event", "diagnostic_fixture", "--stage", stage, "--status", "running",
                   "--transition-kind", kind, "--expected-state-revision", str(revision),
                   "--message", "Diagnostic fixture.", "--json"]
        proc = subprocess.run(command + (extra or []), capture_output=True, text=True, timeout=15)
        return proc, json.loads(proc.stdout)

    def authority(self):
        return tuple((self.workspace / name).read_bytes() for name in ("audit-events.jsonl", "stage-status.json"))

    def test_illegal_edge_names_only_policy_permitted_next_stages(self) -> None:
        before = self.authority()
        proc, payload = self.write("finalization", "advance")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(payload["code"], "ADVANCE_STAGE_EDGE_INVALID")
        self.assertIn("permitted next stages: recon", payload["message"])
        self.assertEqual(before, self.authority())
        proc, payload = self.write("recon", "advance")
        self.assertEqual(proc.returncode, 0, payload)
        self.assertEqual(payload["state_revision"], 2)

    def test_schema_failures_name_field_without_sensitive_values(self) -> None:
        secret = "AK" + "IA" + "A" * 16
        cases = [
            (["--reason-code", secret], "$.reason_code", "INVALID_REASON_CODE"),
            (["--evidence-ref", "/private/" + secret], "$.evidence_refs[0]", "INVALID_EVIDENCE_REF"),
            (["--next-action-json", json.dumps({"action_id": "next", "action_type": "review",
                "subject_ids": ["CAND-1"], "summary": "Review.", secret: secret})],
                "$.next_actions[0]", "UNEXPECTED_PROPERTY"),
            (["--details-json", json.dumps({"summary": "Fixture.", "metadata": [{"key": "sample", "value": [secret]}]})],
                "$.details.metadata[0].value", "INVALID_FIELD_TYPE"),
        ]
        for extra, field, validator_code in cases:
            with self.subTest(field=field):
                before = self.authority()
                proc, payload = self.write("intake", "observe", extra=extra)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(payload["code"], "EVENT_VALIDATION_FAILED")
                self.assertEqual(payload.get("field_path"), field)
                self.assertEqual(payload.get("validator_code"), validator_code)
                self.assertIn(field, payload["message"])
                self.assertNotIn(secret, proc.stdout + proc.stderr)
                self.assertEqual(before, self.authority())

    def test_precondition_names_real_writer_without_execution(self) -> None:
        fakebin = self.workspace / "fakebin"
        fakebin.mkdir()
        log = self.workspace / "docker-called"
        docker = fakebin / "docker"
        docker.write_text("#!/bin/sh\nprintf called > \"$DOCKER_TEST_LOG\"\nexit 99\n", encoding="utf-8")
        docker.chmod(0o755)
        before = self.authority()
        proc = subprocess.run(["bash", str(ROOT / "scripts/run_verification_case.sh"),
            "--workspace-dir", str(self.workspace), "--case-id", "wrong-stage", "--mode", "docker-run",
            "--image", "fixture:local", "--timeout-seconds", "10", "--allow-exit-zero-oracle", "--", "true"],
            env={**os.environ, "PATH": str(fakebin) + os.pathsep + os.environ.get("PATH", ""),
                 "DOCKER_TEST_LOG": str(log)}, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(proc.returncode, 0)
        result_path = self.workspace / "evidence/wrong-stage/verification-result.json"
        self.assertTrue(result_path.exists(), proc.stdout + proc.stderr)
        result = json.loads(result_path.read_text())
        self.assertEqual(result["code"], "VERIFICATION_STATE_PRECONDITION_FAILED")
        self.assertIn("bin/write-audit-event.py", result["resume_step"])
        self.assertFalse(result["docker_invoked"])
        self.assertFalse(result["workflow_transition_attempted"])
        self.assertFalse(log.exists())
        self.assertEqual(before, self.authority())

    def test_all_edge_diagnostics_match_existing_policy(self) -> None:
        for source in STAGES:
            for kind, mapping in (("advance", FORWARD_STAGE_EDGES), ("skip", FORWARD_STAGE_EDGES),
                                  ("return", RETURN_STAGE_EDGES)):
                edges = mapping[source]
                if kind == "skip":
                    edges = edges & OPTIONAL_STAGES
                if source == "finalization":
                    edges = edges - {"recording"}
                targets = OPTIONAL_STAGES if kind == "skip" else STAGES
                for target in targets:
                    if target == source or target in mapping[source]:
                        continue
                    event = {"from_stage": source, "from_status": "running", "stage": target,
                             "to_status": "completed" if kind == "skip" else "running",
                             "transition_kind": kind, "transition_policy_version": 1,
                             "blocker": None, "resume_step": None,
                             "reason_code": "not_applicable" if kind == "skip" else "validation_failed",
                             "details": {"reason_detail": "Fixture."}, "subjects": ["CAND-1"],
                             "evidence_refs": ["evidence/fixture.json"], "next_actions": [{"fixture": True}]}
                    with self.subTest(source=source, kind=kind, target=target):
                        with self.assertRaises(TransitionPolicyError) as raised:
                            validate_transition(TransitionState(source, "running"), event)
                        self.assertEqual(raised.exception.code, kind.upper() + "_STAGE_EDGE_INVALID")
                        permitted = ", ".join(stage for stage in STAGES if stage in edges) or "none"
                        self.assertIn("permitted next stages: " + permitted + " (", raised.exception.message)


if __name__ == "__main__":
    unittest.main()
