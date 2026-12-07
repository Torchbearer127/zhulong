#!/usr/bin/env python3
"""Offline checks for bounded, render-local validator reuse."""
from __future__ import annotations

import collections
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import workspace_state as state


ROOT = Path(__file__).resolve().parent.parent


class RenderValidationTests(unittest.TestCase):
    def test_identity_mutability_and_unsafe_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zhulong-render-reuse-") as raw:
            root = Path(raw)
            workspace = root / "workspace"
            scripts = root / "scripts"
            workspace.mkdir()
            scripts.mkdir()
            source = workspace / "input.json"
            source.write_text("good")
            validator = scripts / "validator.py"
            validator.write_text("pass")
            command = [sys.executable, str(validator), str(source)]
            results = state.RenderValidationResults()
            calls: list[str] = []

            def action() -> dict:
                calls.append(source.read_text())
                return {"value": calls[-1], "nested": []}

            value = results.run(workspace, command, action)
            value["nested"].append("consumer mutation")
            self.assertEqual(results.run(workspace, command, action)["nested"], [])
            self.assertEqual(len(calls), 1)
            old = source.stat()
            source.write_text("evil")
            os.utime(source, ns=(old.st_atime_ns, old.st_mtime_ns))
            self.assertEqual(results.run(workspace, command, action)["value"], "evil")
            self.assertEqual(len(calls), 2)
            results.run(workspace, command + ["--different"], action)
            validator.write_text("fail")
            results.run(workspace, command, action)
            other = root / "other"
            other.mkdir()
            results.run(other, command, action)
            self.assertEqual(len(calls), 5)
            for kind in ("symlink", "fifo", "hardlink"):
                unsafe = workspace / kind
                if kind == "symlink":
                    unsafe.symlink_to(source)
                elif kind == "fifo":
                    os.mkfifo(unsafe)
                else:
                    os.link(source, unsafe)
                results.run(workspace, command, action)
                results.run(workspace, command, action)
                unsafe.unlink()
            self.assertEqual(len(calls), 11)
            with mock.patch("evidence_io.safe_read_bytes", side_effect=OSError("unreadable")):
                results.run(workspace, command, action)
                results.run(workspace, command, action)
            self.assertEqual(len(calls), 13)
            for limit in ("MAX_FILE_BYTES", "MAX_TOTAL_BYTES", "MAX_ENTRIES", "MAX_DEPTH"):
                with mock.patch.object(state.RenderValidationResults, limit, 0):
                    results.run(workspace, command, action)
                    results.run(workspace, command, action)
            self.assertEqual(len(calls), 21)
            escaped_command = [sys.executable, str(validator), str(workspace / ".." / "external")]
            results.run(workspace, escaped_command, action)
            results.run(workspace, escaped_command, action)
            self.assertEqual(len(calls), 23)
            for index in range(10):
                (workspace / f"wide-{index}").write_text("fixture")
            original_scandir = os.scandir
            enumerated = []

            @contextmanager
            def counted_scandir(path):
                with original_scandir(path) as children:
                    def observed():
                        for child in children:
                            enumerated.append(child.name)
                            yield child
                    yield observed()

            with mock.patch.object(os, "scandir", counted_scandir), mock.patch.object(state.RenderValidationResults, "MAX_ENTRIES", 2):
                self.assertIsNone(results._input_signature(workspace, validator))
            self.assertEqual(len(enumerated), 3)

    def test_change_during_validator_is_not_saved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zhulong-render-drift-") as raw:
            root = Path(raw)
            workspace = root / "workspace"
            scripts = root / "scripts"
            workspace.mkdir()
            scripts.mkdir()
            source = workspace / "input"
            source.write_text("good")
            validator = scripts / "validator.py"
            validator.write_text("pass")
            results = state.RenderValidationResults()
            calls = []

            def action() -> str:
                value = source.read_text()
                calls.append(value)
                source.write_text("evil")
                return value

            command = [sys.executable, str(validator)]
            self.assertEqual(results.run(workspace, command, action), "good")
            self.assertEqual(results.run(workspace, command, action), "evil")
            self.assertEqual(calls, ["good", "evil"])

    def test_render_deduplicates_but_fresh_derivation_rechecks(self) -> None:
        from selftest_audit_timeline import build_workspace
        from audit_timeline import derive_timeline
        from render_handoff_summary import render
        from next_actions import generate_next_actions

        with tempfile.TemporaryDirectory(prefix="zhulong-render-integration-") as raw:
            workspace = build_workspace(ROOT, Path(raw), "completed-confirmed")
            repo = workspace.parent
            original_run = subprocess.run
            calls: list[tuple[str, ...]] = []

            def observed(command, *args, **kwargs):
                if isinstance(command, list) and len(command) > 1 and Path(str(command[1])).name.startswith("validate"):
                    calls.append(tuple(map(str, command)))
                return original_run(command, *args, **kwargs)

            with mock.patch.object(subprocess, "run", side_effect=observed):
                rendered = render(workspace, repo, workspace / "handoff-summary.md")
                self.assertTrue(calls)
                self.assertEqual(max(collections.Counter(calls).values()), 1)
                generate_next_actions(workspace, repo)
                calls.clear()
                timeline = derive_timeline(workspace, repo)
                self.assertEqual(max(collections.Counter(calls).values()), 1)
                calls.clear()
                first = state.derive_handoff_state(workspace, repo)
                second = state.derive_handoff_state(workspace, repo)
                self.assertEqual(first, second)
                self.assertGreater(max(collections.Counter(calls).values()), 1)
                self.assertEqual(timeline["bundles"]["validated"], 1)
                self.assertIn("Confirmed bundles: 1", rendered)
                evidence = next((workspace / "confirmed").glob("*/verification-evidence.json"))
                original = evidence.read_bytes()
                import finalize_audit_workspace as finalizer
                self.assertEqual(finalizer.run_bundle_validator(workspace, workspace / "confirmed", "auto")["summary"]["bundle_validated"], 1)
                evidence.write_text("{}")
                self.assertEqual(finalizer.run_bundle_validator(workspace, workspace / "confirmed", "auto")["summary"]["validation_failed"], 1)
                changed = render(workspace, repo, workspace / "handoff-summary.md")
                self.assertIn("Confirmed bundles: 0", changed)
                evidence.write_bytes(original)
                restored = render(workspace, repo, workspace / "handoff-summary.md")
                self.assertEqual(rendered, restored)
                target = workspace / "target/zhulong-target.yaml"
                target.write_text("invalid: true\n")
                rejected = state.derive_handoff_state(workspace, repo)
                self.assertIn("TARGET_CONTRACT_INVALID", {item["code"] for item in rejected["integrity"]["issues"]})

    def test_finalization_strict_helper_refreshes_instead_of_trusting_status(self) -> None:
        import finalize_audit_workspace as finalizer

        with tempfile.TemporaryDirectory(prefix="zhulong-render-finalization-") as raw:
            workspace = Path(raw)
            (workspace / "bin").mkdir()
            (workspace / "docker").mkdir()
            (workspace / "docker/docker-resource-baseline.json").write_text("{}")
            control = workspace / "docker/fixture-clean.json"
            control.write_text("true")
            helper = workspace / "bin/manage-docker-resources.py"
            helper.write_text(
                "import json, os, sys\nfrom pathlib import Path\n"
                "w = Path(sys.argv[sys.argv.index('--workspace-dir') + 1])\n"
                "assert '--strict' in sys.argv and '--verify-clean' in sys.argv\n"
                "p = w / 'docker/docker-cleanliness-status.json'\n"
                "old = p.stat().st_mtime_ns if p.exists() else 0\n"
                "p.write_text(json.dumps({'clean': json.loads((w / 'docker/fixture-clean.json').read_text()), 'strict': True}))\n"
                "os.utime(p, ns=(old + 1000000000, old + 1000000000))\n"
            )
            self.assertTrue(finalizer.run_docker_verify_clean(workspace, strict=True)["clean"])
            control.write_text("false")
            self.assertFalse(finalizer.run_docker_verify_clean(workspace, strict=True)["clean"])
            helper.write_text("pass\n")
            self.assertIn("refusing to trust stale status", finalizer.run_docker_verify_clean(workspace, strict=True)["error"])


if __name__ == "__main__":
    unittest.main()
