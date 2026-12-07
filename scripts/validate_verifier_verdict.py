#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

from audit_text_safety import tested_ref_value_kind

from candidate_identity import SHA256_RE, file_sha256

from validate_candidate import (
    ValidationError as CandidateValidationError,
    check_path_text,
    load_candidate,
    scan_security_text,
    validate_candidate,
)


VERDICTS = {"blocked", "false_positive", "unverified", "confirmed_in_docker"}
EVIDENCE_LEVELS = {
    "code_level_reproduced",
    "entrypoint_reproduced",
    "confirmed_in_docker",
    "blocked_entrypoint_verification",
}
CONFIRMED_EVIDENCE_LEVELS = {"entrypoint_reproduced", "confirmed_in_docker"}
RUNTIME_TYPES = {"docker", "docker-compose", "manual-blocked"}
TOP_LEVEL_KEYS = {
    "schema_version",
    "candidate_id",
    "verdict",
    "verification_status",
    "evidence_level",
    "target_ref",
    "environment",
    "commands",
    "oracle_result",
    "attacker_entrypoint",
    "replay_material",
    "disposition_recommendation",
    "negative_checks",
    "artifacts",
    "reason",
    "verified_at",
    "candidate_binding",
}
PATH_KEYS = {"target_config", "path", "file", "artifact"}


class ValidationError(Exception):
    pass


def fail(message: str) -> None:
    raise ValidationError(message)


def load_verdict(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"verifier verdict file not found: {path}")
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON: {exc}")
    if not isinstance(data, dict):
        fail("verifier verdict root must be an object")
    return data


def reject_unknown(mapping: dict[str, Any], allowed: set[str], path: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        fail(f"{path} has unsupported field(s): {', '.join(unknown)}")


def require_mapping(parent: dict[str, Any], key: str, path: str) -> dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        fail(f"missing required object: {path}.{key}")
    return value


def require_list(parent: dict[str, Any], key: str, path: str) -> list[Any]:
    value = parent.get(key)
    if not isinstance(value, list):
        fail(f"missing required list: {path}.{key}")
    return value


def require_nonempty_string(parent: dict[str, Any], key: str, path: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value.strip():
        fail(f"missing required string: {path}.{key}")
    return value


def require_bool(parent: dict[str, Any], key: str, path: str) -> bool:
    value = parent.get(key)
    if type(value) is not bool:
        fail(f"missing required boolean: {path}.{key}")
    return value


def require_int(parent: dict[str, Any], key: str, path: str) -> int:
    value = parent.get(key)
    if type(value) is not int:
        fail(f"missing required integer: {path}.{key}")
    return value


def validate_attacker_entrypoint(verdict_doc: dict[str, Any]) -> None:
    entrypoint = require_mapping(verdict_doc, "attacker_entrypoint", "$")
    reject_unknown(
        entrypoint,
        {
            "id",
            "kind",
            "route",
            "input_shape",
            "entrypoint_to_sink_path",
            "deterministic_impact_oracle",
        },
        "$.attacker_entrypoint",
    )
    for key in (
        "id",
        "kind",
        "route",
        "input_shape",
        "entrypoint_to_sink_path",
        "deterministic_impact_oracle",
    ):
        require_nonempty_string(entrypoint, key, "$.attacker_entrypoint")


def validate_replay_material(verdict_doc: dict[str, Any]) -> None:
    replay = require_mapping(verdict_doc, "replay_material", "$")
    reject_unknown(replay, {"description", "path", "generation_command"}, "$.replay_material")
    require_nonempty_string(replay, "description", "$.replay_material")
    path = replay.get("path")
    generation_command = replay.get("generation_command")
    if not (
        isinstance(path, str)
        and path.strip()
        or isinstance(generation_command, str)
        and generation_command.strip()
    ):
        fail("$.replay_material requires path or generation_command for reviewer-facing replay material")


def walk_strings(value: Any, path: str = "$", key: str = "") -> None:
    if isinstance(value, dict):
        for child_key, child in value.items():
            child_key_text = str(child_key)
            walk_strings(child, f"{path}.{child_key_text}", child_key_text)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            walk_strings(child, f"{path}[{index}]", key)
    elif isinstance(value, str):
        if key.lower() in PATH_KEYS or key.lower().endswith("_path") or key.lower().endswith("_file"):
            check_path_text(value, path)
        scan_security_text(value, path)


def validate_verdict(verdict_doc: dict[str, Any]) -> dict[str, str]:
    reject_unknown(verdict_doc, TOP_LEVEL_KEYS, "$")
    if verdict_doc.get("schema_version") != 1:
        fail("schema_version must be 1")

    candidate_id = require_nonempty_string(verdict_doc, "candidate_id", "$")
    if not re.fullmatch(r"CAND-[0-9A-Za-z._-]+", candidate_id):
        fail("$.candidate_id must be stable and start with CAND-")

    verdict = require_nonempty_string(verdict_doc, "verdict", "$")
    if verdict not in VERDICTS:
        fail("$.verdict must be one of: blocked, false_positive, unverified, confirmed_in_docker")
    verification_status = require_nonempty_string(verdict_doc, "verification_status", "$")
    if verification_status != verdict:
        fail("$.verification_status must be consistent with verdict")
    evidence_level = str(verdict_doc.get("evidence_level") or "").strip()
    if evidence_level:
        if evidence_level not in EVIDENCE_LEVELS:
            fail(
                "$.evidence_level must be one of: blocked_entrypoint_verification, "
                "code_level_reproduced, entrypoint_reproduced, confirmed_in_docker"
            )
        if evidence_level == "code_level_reproduced" and verdict == "confirmed_in_docker":
            fail("code_level_reproduced evidence is supporting evidence only and cannot produce confirmed_in_docker")
        if evidence_level == "blocked_entrypoint_verification" and verdict == "confirmed_in_docker":
            fail("blocked_entrypoint_verification cannot produce confirmed_in_docker")
    disposition = require_nonempty_string(verdict_doc, "disposition_recommendation", "$")
    if disposition != verdict:
        fail("$.disposition_recommendation must equal the safe disposition derived from verdict")

    target_ref = require_mapping(verdict_doc, "target_ref", "$")
    reject_unknown(target_ref, {"target_config", "tested_ref"}, "$.target_ref")
    require_nonempty_string(target_ref, "target_config", "$.target_ref")
    tested_ref = require_nonempty_string(target_ref, "tested_ref", "$.target_ref")
    tested_ref_kind = tested_ref_value_kind(tested_ref)
    if tested_ref_kind is not None:
        fail(f"$.target_ref.tested_ref contains forbidden source-identity material of category {tested_ref_kind}")

    if "candidate_binding" in verdict_doc:
        binding = require_mapping(verdict_doc, "candidate_binding", "$")
        reject_unknown(binding, {"protocol_mode", "candidate_sha256", "fingerprint"}, "$.candidate_binding")
        mode = require_nonempty_string(binding, "protocol_mode", "$.candidate_binding")
        if mode != "r2":
            fail("$.candidate_binding.protocol_mode must be r2")
        for key in ("candidate_sha256", "fingerprint"):
            value = require_nonempty_string(binding, key, "$.candidate_binding")
            if not SHA256_RE.fullmatch(value):
                fail(f"$.candidate_binding.{key} must be sha256:<lowercase hex>")

    environment = require_mapping(verdict_doc, "environment", "$")
    reject_unknown(
        environment,
        {
            "fresh_container",
            "runtime_type",
            "host_network",
            "privileged",
            "docker_socket_mounted",
            "credential_paths_mounted",
            "egress_policy",
        },
        "$.environment",
    )
    fresh_container = require_bool(environment, "fresh_container", "$.environment")
    runtime_type = require_nonempty_string(environment, "runtime_type", "$.environment")
    if runtime_type not in RUNTIME_TYPES:
        fail("$.environment.runtime_type must be docker, docker-compose, or manual-blocked")
    host_network = require_bool(environment, "host_network", "$.environment")
    privileged = require_bool(environment, "privileged", "$.environment")
    docker_socket_mounted = require_bool(environment, "docker_socket_mounted", "$.environment")
    credential_paths_mounted = require_bool(environment, "credential_paths_mounted", "$.environment")
    require_nonempty_string(environment, "egress_policy", "$.environment")

    commands = require_list(verdict_doc, "commands", "$")
    for index, command_doc in enumerate(commands):
        if not isinstance(command_doc, dict):
            fail(f"$.commands[{index}] must be an object")
        item_path = f"$.commands[{index}]"
        reject_unknown(command_doc, {"name", "command", "exit_code"}, item_path)
        require_nonempty_string(command_doc, "name", item_path)
        require_nonempty_string(command_doc, "command", item_path)
        require_int(command_doc, "exit_code", item_path)

    oracle_result = require_mapping(verdict_doc, "oracle_result", "$")
    reject_unknown(oracle_result, {"type", "success", "summary"}, "$.oracle_result")
    require_nonempty_string(oracle_result, "type", "$.oracle_result")
    oracle_success = require_bool(oracle_result, "success", "$.oracle_result")
    oracle_summary = require_nonempty_string(oracle_result, "summary", "$.oracle_result")

    negative_checks = require_list(verdict_doc, "negative_checks", "$")
    for index, check in enumerate(negative_checks):
        if not isinstance(check, dict):
            fail(f"$.negative_checks[{index}] must be an object")
        item_path = f"$.negative_checks[{index}]"
        reject_unknown(check, {"check", "passed", "reason"}, item_path)
        require_nonempty_string(check, "check", item_path)
        require_bool(check, "passed", item_path)
        if "reason" in check:
            require_nonempty_string(check, "reason", item_path)

    artifacts = require_list(verdict_doc, "artifacts", "$")
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, str) or not artifact.strip():
            fail(f"$.artifacts[{index}] must be a non-empty string")

    if "reason" in verdict_doc:
        require_nonempty_string(verdict_doc, "reason", "$")
    require_nonempty_string(verdict_doc, "verified_at", "$")

    if verdict == "confirmed_in_docker":
        if evidence_level not in CONFIRMED_EVIDENCE_LEVELS:
            fail("confirmed_in_docker requires evidence_level=entrypoint_reproduced or confirmed_in_docker")
        validate_attacker_entrypoint(verdict_doc)
        validate_replay_material(verdict_doc)
        if runtime_type == "manual-blocked":
            fail("confirmed_in_docker requires a Docker-backed runtime")
        if not fresh_container:
            fail("confirmed_in_docker requires environment.fresh_container=true")
        if host_network:
            fail("confirmed_in_docker requires environment.host_network=false")
        if privileged:
            fail("confirmed_in_docker requires environment.privileged=false")
        if docker_socket_mounted:
            fail("confirmed_in_docker requires environment.docker_socket_mounted=false")
        if credential_paths_mounted:
            fail("confirmed_in_docker requires environment.credential_paths_mounted=false")
        if not oracle_success:
            fail("confirmed_in_docker requires oracle_result.success=true")
        if not commands:
            fail("confirmed_in_docker requires non-empty commands")
        if not artifacts:
            fail("confirmed_in_docker requires non-empty artifacts")
    else:
        reason = verdict_doc.get("reason")
        if not (isinstance(reason, str) and reason.strip()) and not oracle_summary.strip():
            fail(f"{verdict} verdict requires a reason or oracle_result.summary explaining the decision")

    walk_strings(verdict_doc)
    return {"candidate_id": candidate_id, "verdict": verdict}


def cross_check_candidate(candidate_path: Path, verdict_doc: dict[str, Any]) -> None:
    try:
        candidate_doc = load_candidate(candidate_path)
        checked = validate_candidate(candidate_doc)
    except CandidateValidationError as exc:
        fail(f"candidate cross-check failed because candidate is invalid: {exc}")

    if verdict_doc.get("candidate_id") != candidate_doc.get("candidate_id"):
        fail("candidate cross-check failed: candidate_id mismatch")
    if verdict_doc.get("target_ref") != candidate_doc.get("target_ref"):
        fail("candidate cross-check failed: target_ref mismatch")
    binding = verdict_doc.get("candidate_binding")
    if checked.get("protocol_mode") == "r2":
        if not isinstance(binding, dict):
            fail("candidate cross-check failed: R2 candidate requires candidate_binding")
        if binding.get("candidate_sha256") != file_sha256(candidate_path):
            fail("candidate cross-check failed: candidate digest mismatch")
        if binding.get("fingerprint") != checked.get("fingerprint"):
            fail("candidate cross-check failed: candidate fingerprint mismatch")
    elif binding is not None:
        fail("candidate cross-check failed: legacy R1 candidate must not claim an R2 candidate_binding")


def describe_verdict_origin(
    workspace: Path | None,
    candidate_path: Path | None,
    verdict_path: Path,
    verdict_doc: dict[str, Any],
    *,
    review_record: str = "",
) -> dict[str, Any]:
    """Describe local artifact associations, never execution or reviewer identity."""
    result: dict[str, Any] = {
        "derived_only": True,
        "evidence_level": verdict_doc.get("evidence_level") or "unknown",
        "verdict": verdict_doc.get("verdict"),
        "verification_status": verdict_doc.get("verification_status"),
        "run_material": {
            "status": "unknown", "issues": [], "checked_artifacts": [],
            "checks": ["artifact_sha256", "candidate_target_input_references", "manifest_listed_file_sha256",
                       "command_case_receipt_associations", "validated_journal_prefix_and_sequences"],
        },
        "review_basis": {},
        "reviewer_identity": "unknown",
    }
    run = result["run_material"]
    if workspace is None:
        run["issues"].append("WORKSPACE_NOT_SUPPLIED")
        return result
    from evidence_io import SafeEvidenceError, safe_read_bytes

    root = workspace.absolute()
    total = 0
    no_digest = object()

    def require(condition: bool, code: str) -> None:
        if not condition:
            raise ValueError(code)

    def read(value: Any, digest: Any = no_digest) -> tuple[bytes, str]:
        nonlocal total
        require(isinstance(value, str) and bool(value), "UNSAFE_MATERIAL_PATH")
        path = PurePosixPath(value)
        require(not path.is_absolute() and "\\" not in value and path.as_posix() == value
                and all(part not in {".", ".."} for part in path.parts), "UNSAFE_MATERIAL_PATH")
        # Paths are emitted only after portability checks and safe file reads.
        try:
            check_path_text(value, "material")
            scan_security_text(value, "material")
        except CandidateValidationError:
            raise ValueError("UNSAFE_MATERIAL_PATH") from None
        raw = safe_read_bytes(root, root / path, max_bytes=16 * 1024 * 1024)
        total += len(raw)
        require(total <= 256 * 1024 * 1024, "MATERIAL_LIMIT_EXCEEDED")
        sha = "sha256:" + hashlib.sha256(raw).hexdigest()
        require(digest is no_digest or digest == sha, "MATERIAL_DIGEST_MISMATCH")
        run["checked_artifacts"].append({"path": value, "sha256": sha})
        return raw, sha

    def document(value: Any, digest: Any = no_digest) -> dict[str, Any]:
        raw, _ = read(value, digest)
        doc = json.loads(raw)
        require(isinstance(doc, dict), "MATERIAL_SHAPE_INVALID")
        return doc

    if review_record:
        try:
            _, digest = read(review_record)
            result["review_basis"]["operator_supplied_reference"] = {"path": review_record, "sha256": digest}
        except (ValueError, OSError, SafeEvidenceError):
            result["review_basis"]["operator_supplied_reference"] = {"issue": "REVIEW_REFERENCE_UNAVAILABLE"}
    artifacts = verdict_doc.get("artifacts", [])
    bindings = [item for item in artifacts if isinstance(item, str) and PurePosixPath(item).name == "run-binding.json"]
    if not bindings:
        run["issues"].append("RUN_BINDING_NOT_DECLARED")
        return result
    run["status"] = "inconsistent"
    try:
        require(len(bindings) == 1, "RUN_BINDING_AMBIGUOUS")
        binding = document(bindings[0])
        run_id, case_id = binding.get("run_id"), binding.get("case_id")
        require(isinstance(run_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", run_id) is not None
                and isinstance(case_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", case_id) is not None,
                "RUN_BINDING_ID_INVALID")
        prefix = f"verifier/{verdict_doc['candidate_id']}/runs/{run_id}"
        require(binding.get("schema_version") == 1 and type(binding.get("schema_version")) is int
                and bindings[0] == f"{prefix}/run-binding.json"
                and verdict_path.absolute() == root / f"verifier/{verdict_doc['candidate_id']}/verifier-verdict.json",
                "RUN_BINDING_LOCATION_MISMATCH")
        require(candidate_path is not None and candidate_path.absolute() == root / binding["candidate_path"],
                "RUN_CANDIDATE_MISMATCH")
        candidate = document(binding["candidate_path"], binding["candidate_sha256"])
        require(candidate.get("candidate_id") == verdict_doc["candidate_id"]
                and candidate.get("target_ref") == verdict_doc["target_ref"], "RUN_CANDIDATE_MISMATCH")
        require(binding["target_config_path"] == verdict_doc["target_ref"]["target_config"], "RUN_TARGET_MISMATCH")
        read(binding["target_config_path"], binding["target_config_sha256"])
        execution = document(binding["execution_input_path"], binding["execution_input_sha256"])
        document(f"{prefix}/inputs/execution-input.json", binding["execution_input_sha256"])
        for name, key in (("candidate.json", "candidate_sha256"), ("target-config.raw", "target_config_sha256"), ("poc.py", "poc_sha256")):
            read(f"{prefix}/inputs/{name}", binding[key])
        for key in ("candidate_sha256", "target_config_sha256", "poc_sha256", "tested_commit"):
            require(execution.get(key) == binding[key], "RUN_INPUT_MISMATCH")
        require(binding["tested_commit"] == verdict_doc["target_ref"]["tested_ref"], "RUN_TARGET_MISMATCH")
        read(f"poc/{run_id}/poc/reproduce.py", binding["poc_sha256"])
        snapshot = binding["source_snapshot"]
        require(snapshot["path"] == f"poc/{run_id}/source" and snapshot["manifest_path"] == f"{prefix}/source-manifest.json",
                "RUN_SNAPSHOT_MISMATCH")
        manifest = document(snapshot["manifest_path"], snapshot["manifest_sha256"])
        require(manifest.get("tested_commit") == binding["tested_commit"] and isinstance(manifest.get("files"), list)
                and 0 < len(manifest["files"]) <= 10000, "RUN_SNAPSHOT_MISMATCH")
        source_digests = {}
        for item in manifest["files"]:
            require(isinstance(item, dict) and item["path"] not in source_digests, "RUN_SNAPSHOT_MISMATCH")
            read(f"{snapshot['path']}/{item['path']}", item["sha256"])
            source_digests[item["path"]] = item["sha256"]
        require(isinstance(execution.get("source_refs"), list) and bool(execution["source_refs"])
                and all(ref.get("sha256") == source_digests.get(ref.get("path")) for ref in execution["source_refs"]),
                "RUN_REVIEW_BASIS_MISMATCH")
        require(isinstance(execution.get("review"), dict), "RUN_REVIEW_BASIS_MISMATCH")
        result["review_basis"]["input_review_metadata"] = {
            "path": f"{prefix}/inputs/execution-input.json", "sha256": binding["execution_input_sha256"],
        }
        outputs = binding["output_digests"]
        expected = {f"evidence/{case_id}/{name}" for name in ("verification-result.json", "command.json", "stdout.log", "stderr.log")}
        require(isinstance(outputs, dict) and expected < set(outputs) and len(outputs) == 5
                and set(outputs) <= set(artifacts), "RUN_OUTPUT_SET_MISMATCH")
        output_docs = {path: read(path, digest)[0] for path, digest in outputs.items()}
        wrapper = json.loads(output_docs[f"evidence/{case_id}/verification-result.json"])
        command = json.loads(output_docs[f"evidence/{case_id}/command.json"])
        receipt_path = next(iter(set(outputs) - expected))
        receipt = json.loads(output_docs[receipt_path])
        require(wrapper.get("case_id") == case_id and receipt.get("case_id") == case_id
                and isinstance(command, list) and bool(binding["container_argv"])
                and wrapper.get("command") == command
                and command[-len(binding["container_argv"]):] == binding["container_argv"]
                and json.loads(verdict_doc["commands"][0]["command"]) == binding["container_argv"]
                and wrapper.get("docker_case_lifecycle", {}).get("receipt_sha256") == outputs[receipt_path].removeprefix("sha256:"),
                "RUN_OUTPUT_ASSOCIATION_MISMATCH")
        from audit_state_io import AuditStateError, read_workspace_snapshot
        try:
            journal = read_workspace_snapshot(root, mode_policy="r2").journal
        except AuditStateError:
            raise ValueError("RUN_JOURNAL_UNAVAILABLE") from None
        link = binding["journal"]
        revision = link["baseline_revision"]
        require(type(revision) is int and revision >= 1 and link["start_seq"] == revision + 1
                and link["completion_seq"] == revision + 2, "RUN_JOURNAL_MISMATCH")
        baseline = b"".join(journal.raw_bytes.splitlines(keepends=True)[:revision])
        digest = "sha256:" + hashlib.sha256(baseline).hexdigest()
        require(link["baseline_sha256"] == digest == link["validated_prefix_sha256"], "RUN_JOURNAL_MISMATCH")
        for seq, event_name, material in ((revision + 1, "verification_case_started", "command.json"),
                                           (revision + 2, "verification_case_completed", "verification-result.json")):
            event = journal.events[seq - 1]
            require(event.get("seq") == seq and event.get("event_name") == event_name
                    and f"verification:{case_id}" in event.get("subjects", [])
                    and f"evidence/{case_id}/{material}" in event.get("evidence_refs", []), "RUN_JOURNAL_MISMATCH")
        run["status"] = "consistent"
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, OSError, SafeEvidenceError) as exc:
        run["issues"].append(str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[A-Z_]+", str(exc)) else "RUN_MATERIAL_UNAVAILABLE")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate a Zhulong verifier-verdict.json file.")
    parser.add_argument("--candidate", help="Optional candidate.json path for candidate_id and target_ref cross-check")
    parser.add_argument("--workspace-dir", help="Workspace root for read-only local source-material checks")
    parser.add_argument("--review-record", default="", help="Explicit workspace-relative operator-supplied record reference")
    parser.add_argument("--json", action="store_true", help="Include derived-only source-material diagnostics as JSON")
    parser.add_argument("verdict", help="Path to verifier-verdict.json")
    args = parser.parse_args()

    try:
        verdict_doc = load_verdict(Path(args.verdict))
        result = validate_verdict(verdict_doc)
        if args.candidate:
            cross_check_candidate(Path(args.candidate), verdict_doc)
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)

    origin = describe_verdict_origin(Path(args.workspace_dir) if args.workspace_dir else None,
                                    Path(args.candidate) if args.candidate else None, Path(args.verdict), verdict_doc,
                                    review_record=args.review_record)
    if args.json:
        print(json.dumps({"ok": True, **result, "origin": origin}, indent=2, sort_keys=True))
    else:
        print(f"OK: verifier-verdict valid; candidate_id={result['candidate_id']} verdict={result['verdict']}")
        print(f"Source material: {origin['run_material']['status']}; reviewer_identity=unknown; derived_only=true")


if __name__ == "__main__":
    main()
