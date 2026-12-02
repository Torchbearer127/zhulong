#!/usr/bin/env python3
"""Deterministic regression checks for Issue 40 state-precondition recovery."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def write_result(workspace: Path, case_id: str, **overrides: object) -> Path:
    path = workspace / "evidence" / case_id / "verification-result.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    document: dict[str, object] = {
        "schema_version": 1,
        "case_id": case_id,
        "mode": "docker-run",
        "status": "blocked_state_precondition",
        "code": "VERIFICATION_STATE_PRECONDITION_FAILED",
        "state_issue_code": "WORKFLOW_STATE_NOT_VERIFICATION_READY",
        "classification_reason": "R2 Docker verification requires a running state or explicit blocked retry.",
        "execution_phase": "pre_execution",
        "docker_invoked": False,
        "poc_command_invoked": False,
        "oracle_matched": False,
        "authority_event_committed": False,
        "workflow_transition_attempted": False,
        "required_state": "verification/running or severity_escalation/running, or an explicit blocked retry for either stage",
        "resume_step": "Use the authoritative writer to return to verification/running before retrying.",
        "timeout_seconds": 10,
        "command": [],
        "docker_boundary_only": True,
        "host_poc_execution_allowed": False,
        # A fixed old timestamp makes event ordering deterministic across hosts.
        "finished_at": "2000-01-01T00:00:00Z",
    }
    document.update(overrides)
    path.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")
    return path


def run_writer(plugin_root: Path, workspace: Path, *args: str, protocol: str = "auto") -> None:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/tmp/zhulong-no-pyc"}
    process = subprocess.run(
        [
            sys.executable,
            str(plugin_root / "scripts/write_audit_event.py"),
            "--workspace-dir",
            str(workspace),
            "--accept-current-revision",
            "--json",
            "--protocol-mode",
            protocol,
            *args,
        ],
        cwd=plugin_root,
        capture_output=True,
        text=True,
        env=env,
    )
    if process.returncode != 0:
        raise SystemExit(f"FAILED: Issue 40 fixture writer failed: {process.stdout}{process.stderr}")


def run_finalizer(plugin_root: Path, workspace: Path, expected: int) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/tmp/zhulong-no-pyc"}
    process = subprocess.run(
        [
            sys.executable,
            str(plugin_root / "scripts/finalize_audit_workspace.py"),
            "--workspace-dir",
            str(workspace),
            "--result",
            "completed_no_confirmed_findings",
            "--language",
            "en-US",
        ],
        cwd=plugin_root,
        capture_output=True,
        text=True,
        env=env,
    )
    if process.returncode != expected:
        raise SystemExit(
            f"FAILED: Issue 40 finalizer exit={process.returncode}, expected={expected}: "
            f"{process.stdout}{process.stderr}"
        )
    return process


def bound_recovery(
    plugin_root: Path,
    workspace: Path,
    case_id: str,
    *,
    from_stage: str = "finalization",
    from_status: str = "running",
    transition_kind: str = "return",
) -> None:
    event_token = case_id.lower().replace("-", "_")
    run_writer(
        plugin_root,
        workspace,
        "--event",
        f"issue40_{event_token}_resumed",
        "--stage",
        "verification",
        "--status",
        "running",
        "--transition-kind",
        transition_kind,
        "--from-stage",
        from_stage,
        "--from-status",
        from_status,
        "--reason-code",
        "verification_blocked",
        "--subject",
        f"verification:{case_id}",
        "--evidence-ref",
        f"evidence/{case_id}/verification-result.json",
        "--next-action-json",
        json.dumps(
            {
                "action_id": "issue40-retry-verification",
                "action_type": "verify",
                "subject_ids": [f"verification:{case_id}"],
                "summary": "Retry Docker-only verification after the authoritative recovery.",
                "evidence_refs": [f"evidence/{case_id}/verification-result.json"],
            },
            sort_keys=True,
        ),
        "--details-json",
        json.dumps(
            {"reason_detail": "The state precondition was recovered through the authoritative return transition."},
            sort_keys=True,
        ),
        "--message",
        "Issue 40 state-precondition recovery fixture.",
    )


def event_only_recovery(plugin_root: Path, workspace: Path, subject: str) -> None:
    run_writer(
        plugin_root,
        workspace,
        "--event",
        "issue40_event_only_recovery",
        "--stage",
        "verification",
        "--status",
        "running",
        "--transition-kind",
        "return",
        "--from-stage",
        "finalization",
        "--from-status",
        "running",
        "--reason-code",
        "verification_blocked",
        "--subject",
        subject,
        "--evidence-ref",
        "asr-config.json",
        "--next-action-json",
        json.dumps(
            {
                "action_id": "issue40-event-only-retry",
                "action_type": "verify",
                "subject_ids": [subject],
                "summary": "Retry verification after the authoritative recovery.",
                "evidence_refs": ["asr-config.json"],
            },
            sort_keys=True,
        ),
        "--details-json",
        json.dumps({"reason_detail": "Event-only blocker fixture recovery."}, sort_keys=True),
        "--message",
        "Issue 40 event-only recovery fixture.",
    )


def event_only_block(
    plugin_root: Path,
    workspace: Path,
    *,
    event_name: str,
    stage: str,
    from_stage: str,
    subject: str,
    event_status: str,
    protocol: str = "auto",
) -> None:
    run_writer(
        plugin_root,
        workspace,
        "--event",
        event_name,
        "--stage",
        stage,
        "--status",
        "blocked",
        "--transition-kind",
        "block",
        "--from-stage",
        from_stage,
        "--from-status",
        "running",
        "--reason-code",
        "verification_blocked",
        "--event-status",
        event_status,
        "--blocker",
        "Issue 40 deterministic blocker fixture.",
        "--resume-step",
        "Resolve the recorded blocker and retry.",
        "--subject",
        subject,
        "--evidence-ref",
        "asr-config.json",
        "--message",
        "Issue 40 event-only blocker fixture.",
        protocol=protocol,
    )


def make_workspace(plugin_root: Path, root: Path, name: str) -> Path:
    # Import the existing terminal fixture builder so Docker availability is
    # always represented by its deterministic local helper stub.
    sys.path.insert(0, str(plugin_root / "scripts"))
    from selftest_rh2_finalization import make_ready_workspace  # type: ignore

    workspace = make_ready_workspace(plugin_root, root, name)
    run_writer(
        plugin_root,
        workspace,
        "--event",
        f"issue40_{name}_finalization_started",
        "--stage",
        "finalization",
        "--status",
        "running",
        "--transition-kind",
        "advance",
        "--reason-code",
        "normal_progress",
        "--message",
        "Issue 40 fixture enters finalization before the historical refusal.",
    )
    return workspace


def make_legacy_workspace(plugin_root: Path, root: Path, name: str) -> Path:
    workspace = root / name
    workspace.mkdir(parents=True, exist_ok=True)
    state = json.loads((plugin_root / "assets/fixtures/audit-state-protocol-r2/legacy-state-r1.json").read_text(encoding="utf-8"))
    state.update({"stage": "candidate_verifying", "status": "running", "workspace": workspace.name, "last_event": "legacy_seed", "last_message": "Issue 40 R1 fixture."})
    event = json.loads((plugin_root / "assets/fixtures/audit-state-protocol-r2/legacy-event-r1.json").read_text(encoding="utf-8"))
    event.update({"stage": "candidate_verifying", "event": "legacy_seed", "status": "running", "message": "Issue 40 R1 fixture."})
    (workspace / "stage-status.json").write_text(json.dumps(state, sort_keys=True) + "\n", encoding="utf-8")
    (workspace / "audit-events.jsonl").write_text(json.dumps(event, sort_keys=True) + "\n", encoding="utf-8")
    return workspace


def detect(plugin_root: Path, workspace: Path) -> dict[str, object]:
    sys.path.insert(0, str(plugin_root / "scripts"))
    from blocked_verification import detect_blocked_verification  # type: ignore

    return detect_blocked_verification(workspace)


def seed_generated_disposition(
    plugin_root: Path,
    workspace: Path,
    blocked_summary: dict[str, object],
) -> None:
    sys.path.insert(0, str(plugin_root / "scripts"))
    from audit_disposition import synthesize_disposition_ledger  # type: ignore

    ledger = synthesize_disposition_ledger(workspace, blocked_summary=blocked_summary)
    (workspace / "audit-disposition.json").write_text(
        json.dumps(ledger, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def require(value: bool, message: str) -> None:
    if not value:
        raise SystemExit(f"FAILED: {message}")


def main() -> None:
    plugin_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="zhulong-issue40-") as tempdir:
        root = Path(tempdir)

        unresolved = make_workspace(plugin_root, root, "unresolved")
        write_result(unresolved, "C40-UNRESOLVED")
        unresolved_summary = detect(plugin_root, unresolved)
        require(unresolved_summary.get("blocked") is True, "unrecovered precondition refusal was ignored")

        recovered = make_workspace(plugin_root, root, "recovered")
        result_path = write_result(recovered, "C40-RECOVERED")
        original_result = result_path.read_bytes()
        historical_blocked_summary = detect(plugin_root, recovered)
        failed = run_finalizer(plugin_root, recovered, expected=1)
        require("blocked_state_precondition" not in failed.stderr, "failure output unexpectedly exposed raw fixture details")
        bound_recovery(
            plugin_root,
            recovered,
            "C40-RECOVERED",
            from_stage="verification",
            from_status="blocked",
            transition_kind="resume",
        )
        recovered_summary = detect(plugin_root, recovered)
        require(recovered_summary.get("blocked") is False, "bound later recovery did not clear the historical refusal")
        require(
            "case:C40-RECOVERED" in recovered_summary.get("resolved_identities", []),
            "recovered precondition identity was not retained for review",
        )
        seed_generated_disposition(plugin_root, recovered, historical_blocked_summary)
        ledger_path = recovered / "audit-disposition.json"
        ledger_before_recovery = ledger_path.read_bytes()
        ledger_document = json.loads(ledger_before_recovery)
        generated_items = [
            item
            for item in ledger_document.get("items", [])
            if isinstance(item, dict) and str(item.get("id") or "").startswith("blocked:structured:")
        ]
        require(generated_items, "the failed finalization did not emit its generated precondition disposition")

        manual_conflict = json.loads(ledger_before_recovery)
        manual_item = dict(generated_items[0])
        manual_item["title"] = "operator_retained_blocker"
        manual_conflict["items"] = [manual_item]
        ledger_path.write_text(json.dumps(manual_conflict, sort_keys=True) + "\n", encoding="utf-8")
        require(
            detect(plugin_root, recovered).get("blocked") is True,
            "a same-ID manual disposition was incorrectly cleared as generated feedback",
        )
        ledger_path.write_bytes(ledger_before_recovery)

        mismatched_id = json.loads(ledger_before_recovery)
        mismatched_item = dict(generated_items[0])
        mismatched_item["id"] = "blocked:structured:" + ("0" * 64)
        mismatched_id["items"] = [mismatched_item]
        ledger_path.write_text(json.dumps(mismatched_id, sort_keys=True) + "\n", encoding="utf-8")
        require(
            detect(plugin_root, recovered).get("blocked") is True,
            "a mismatched generated disposition was incorrectly cleared by recovery",
        )
        ledger_path.write_bytes(ledger_before_recovery)
        run_finalizer(plugin_root, recovered, expected=0)
        require(result_path.read_bytes() == original_result, "historical precondition result was rewritten")
        require(
            "finalization_failed" in (recovered / "audit-events.jsonl").read_text(encoding="utf-8"),
            "the first failed finalization event was not retained",
        )
        ledger = json.loads((recovered / "audit-disposition.json").read_text(encoding="utf-8"))
        require(
            not any(str(item.get("id", "")).startswith("blocked:structured:") for item in ledger.get("items", [])),
            "stale generated precondition disposition was not removed on successful regeneration",
        )

        event_sandbox = make_workspace(plugin_root, root, "event_sandbox")
        event_only_recovery(plugin_root, event_sandbox, "verification:C40-EVENT-SANDBOX")
        event_only_block(
            plugin_root,
            event_sandbox,
            event_name="verification_case_blocked",
            stage="verification",
            from_stage="verification",
            subject="verification:C40-EVENT-SANDBOX",
            event_status="rejected_unsafe_sandbox",
        )
        event_sandbox_summary = detect(plugin_root, event_sandbox)
        require(
            event_sandbox_summary.get("blocked") is True
            and any(item.get("classification") == "rejected_unsafe_sandbox" for item in event_sandbox_summary.get("findings", [])),
            "verification_case_blocked event was not retained as an unresolved safety blocker",
        )

        event_severity = make_workspace(plugin_root, root, "event_severity")
        event_only_recovery(plugin_root, event_severity, "verification:C40-EVENT-SEVERITY")
        run_writer(
            plugin_root,
            event_severity,
            "--event",
            "issue40_severity_started",
            "--stage",
            "severity_escalation",
            "--status",
            "running",
            "--transition-kind",
            "advance",
            "--from-stage",
            "verification",
            "--from-status",
            "running",
            "--reason-code",
            "normal_progress",
            "--message",
            "Issue 40 severity event-only fixture.",
        )
        event_only_block(
            plugin_root,
            event_severity,
            event_name="verification_case_blocked",
            stage="severity_escalation",
            from_stage="severity_escalation",
            subject="verification:C40-EVENT-SEVERITY",
            event_status="rejected_unsafe_sandbox",
        )
        event_severity_summary = detect(plugin_root, event_severity)
        require(
            event_severity_summary.get("blocked") is True
            and any(item.get("classification") == "rejected_unsafe_sandbox" for item in event_severity_summary.get("findings", [])),
            "severity_escalation verification_case_blocked event was not retained",
        )

        event_r1 = make_legacy_workspace(plugin_root, root, "event_r1")
        event_only_block(
            plugin_root,
            event_r1,
            event_name="verification_case_blocked",
            stage="candidate_verifying",
            from_stage="candidate_verifying",
            subject="verification:C40-EVENT-R1",
            event_status="rejected_unsafe_sandbox",
            protocol="legacy-r1",
        )
        event_r1_summary = detect(plugin_root, event_r1)
        require(
            event_r1_summary.get("blocked") is True
            and any(item.get("classification") == "rejected_unsafe_sandbox" for item in event_r1_summary.get("findings", [])),
            "R1 candidate_verifying verification_case_blocked event was not retained",
        )

        event_docker_gate = make_workspace(plugin_root, root, "event_docker_gate")
        event_only_block(
            plugin_root,
            event_docker_gate,
            event_name="docker_gate_blocked",
            stage="finalization",
            from_stage="finalization",
            subject="run:C40-EVENT-DOCKER-GATE",
            event_status="blocked",
        )
        event_docker_summary = detect(plugin_root, event_docker_gate)
        require(
            event_docker_summary.get("blocked") is True
            and any(item.get("classification") == "blocked" for item in event_docker_summary.get("findings", [])),
            "docker_gate_blocked event was not retained as an unresolved Docker blocker",
        )

        finalization_history = make_workspace(plugin_root, root, "finalization_history")
        event_only_recovery(plugin_root, finalization_history, "run:C40-FINALIZATION-HISTORY")
        event_only_block(
            plugin_root,
            finalization_history,
            event_name="finalization_failed",
            stage="verification",
            from_stage="verification",
            subject="run:C40-FINALIZATION-HISTORY",
            event_status="failed",
        )
        require(
            detect(plugin_root, finalization_history).get("blocked") is False,
            "finalization_failed history was incorrectly treated as a verification blocker",
        )

        equal_time = make_workspace(plugin_root, root, "equal_time")
        event_only_recovery(plugin_root, equal_time, "verification:C40-EQUAL-TIME")
        recovery_event = json.loads((equal_time / "audit-events.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        write_result(equal_time, "C40-EQUAL-TIME", finished_at=recovery_event["ts"])
        require(
            detect(plugin_root, equal_time).get("blocked") is True,
            "same-second recovery timestamp was treated as proof of a later recovery",
        )

        unbound = make_workspace(plugin_root, root, "unbound")
        write_result(unbound, "C40-UNBOUND")
        (unbound / "evidence/other-recovery.txt").parent.mkdir(parents=True, exist_ok=True)
        (unbound / "evidence/other-recovery.txt").write_text("bound to another case\n", encoding="utf-8")
        run_writer(
            plugin_root,
            unbound,
            "--event",
            "issue40_unbound_recovery",
            "--stage",
            "verification",
            "--status",
            "running",
            "--transition-kind",
            "return",
            "--from-stage",
            "finalization",
            "--from-status",
            "running",
            "--reason-code",
            "verification_blocked",
            "--subject",
            "verification:OTHER",
            "--evidence-ref",
            "evidence/other-recovery.txt",
            "--next-action-json",
            json.dumps(
                {
                    "action_id": "issue40-unbound-retry",
                    "action_type": "verify",
                    "subject_ids": ["verification:OTHER"],
                    "summary": "Retry another case.",
                    "evidence_refs": ["evidence/other-recovery.txt"],
                },
                sort_keys=True,
            ),
            "--details-json",
            json.dumps({"reason_detail": "Unrelated recovery fixture."}, sort_keys=True),
            "--message",
            "Unbound recovery fixture.",
        )
        require(detect(plugin_root, unbound).get("blocked") is True, "unbound recovery cleared the refusal")

        early = make_workspace(plugin_root, root, "early")
        early_path = early / "evidence/C40-EARLY/verification-result.json"
        early_path.parent.mkdir(parents=True, exist_ok=True)
        (early / "evidence/C40-EARLY/recovery-note.txt").write_text("recovery evidence\n", encoding="utf-8")
        run_writer(
            plugin_root,
            early,
            "--event",
            "issue40_early_recovery",
            "--stage",
            "verification",
            "--status",
            "running",
            "--transition-kind",
            "return",
            "--from-stage",
            "finalization",
            "--from-status",
            "running",
            "--reason-code",
            "verification_blocked",
            "--subject",
            "verification:C40-EARLY",
            "--evidence-ref",
            "evidence/C40-EARLY/recovery-note.txt",
            "--next-action-json",
            json.dumps(
                {
                    "action_id": "issue40-early-retry",
                    "action_type": "verify",
                    "subject_ids": ["verification:C40-EARLY"],
                    "summary": "Retry verification.",
                    "evidence_refs": ["evidence/C40-EARLY/recovery-note.txt"],
                },
                sort_keys=True,
            ),
            "--details-json",
            json.dumps({"reason_detail": "Recovery precedes result."}, sort_keys=True),
            "--message",
            "Early recovery fixture.",
        )
        write_result(early, "C40-EARLY", finished_at="2999-01-01T00:00:00Z")
        require(detect(plugin_root, early).get("blocked") is True, "recovery before refusal was accepted")

        malformed = make_workspace(plugin_root, root, "malformed")
        write_result(
            malformed,
            "C40-MALFORMED",
            code=None,
            workflow_transition_attempted=True,
        )
        bound_recovery(plugin_root, malformed, "C40-MALFORMED")
        require(detect(plugin_root, malformed).get("blocked") is True, "malformed refusal was allowed through recovery")

        docker_blocked = make_workspace(plugin_root, root, "docker_blocked")
        write_result(
            docker_blocked,
            "C40-DOCKER-BLOCKED",
            status="blocked_docker_unavailable",
            code="DOCKER_UNAVAILABLE",
            execution_phase="pre_execution",
            authority_event_committed=True,
            workflow_transition_attempted=True,
            resume_step="Restore Docker and retry.",
        )
        bound_recovery(plugin_root, docker_blocked, "C40-DOCKER-BLOCKED")
        require(detect(plugin_root, docker_blocked).get("blocked") is True, "Docker-unavailable blocker was cleared by stage recovery")

        authority_blocked = make_workspace(plugin_root, root, "authority_blocked")
        write_result(
            authority_blocked,
            "C40-AUTHORITY-BLOCKED",
            status="blocked_authority_event_commit",
            code="AUTHORITY_EVENT_COMMIT_FAILED",
            execution_phase="pre_execution",
            workflow_transition_attempted=False,
            resume_step="Repair the authoritative event commit and retry.",
        )
        bound_recovery(plugin_root, authority_blocked, "C40-AUTHORITY-BLOCKED")
        require(detect(plugin_root, authority_blocked).get("blocked") is True, "authority commit blocker was cleared by stage recovery")

    print("ISSUE 40 PRECONDITION RECOVERY SELFTEST PASSED")


if __name__ == "__main__":
    main()
