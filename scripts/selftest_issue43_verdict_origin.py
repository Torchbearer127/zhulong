#!/usr/bin/env python3
"""Offline source-material diagnostics through the production consumers."""
import hashlib
import json
import os
from pathlib import Path
import site
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class VerdictOrigin(unittest.TestCase):
    def test_historical_and_unverifiable_sources(self):
        dependencies = list(dict.fromkeys(path for path in [*site.getsitepackages(), site.getusersitepackages()]
                                         if path in sys.path and Path(path).is_dir()))
        with tempfile.TemporaryDirectory(prefix="zhulong-verdict-origin-") as temporary:
            root = Path(temporary)
            home = root / "home"
            home.mkdir()
            tools = root / "tools"
            tools.mkdir()
            docker_log = root / "docker.log"
            docker = tools / "docker"
            docker.write_text('#!/bin/sh\nprintf called >> "$ZHULONG_DOCKER_LOG"\nexit 97\n')
            docker.chmod(0o755)
            env = {**os.environ, "HOME": str(home), "PYTHONPATH": os.pathsep.join(dependencies),
                   "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                   "ZHULONG_DOCKER_LOG": str(docker_log), "PYTHONDONTWRITEBYTECODE": "1"}
            ws = root / "workspace"
            candidate_path = ws / "candidates/CAND-0001/candidate.json"
            candidate_path.parent.mkdir(parents=True)
            candidate_path.write_bytes((ROOT / "assets/examples/candidate.example.json").read_bytes())
            verdict_path = ws / "verifier/CAND-0001/verifier-verdict.json"
            verdict_path.parent.mkdir(parents=True)
            original = json.loads((ROOT / "assets/examples/verifier-verdict.example.json").read_text())
            original.update(verdict="false_positive", verification_status="false_positive",
                            disposition_recommendation="false_positive", reason="Fixture counterevidence.")
            unsafe_binding = ws / "unsafe/run-binding.json"
            unsafe_binding.parent.mkdir()
            unsafe_binding.symlink_to(candidate_path)
            malformed = ws / "verifier/CAND-0001/runs/malformed/run-binding.json"
            malformed.parent.mkdir(parents=True)
            malformed.write_text("[]")
            nested = ws / "verifier/CAND-0001/runs/nested/run-binding.json"
            nested.parent.mkdir(parents=True)
            nested.write_text("[" * 2000 + "0" + "]" * 2000)
            # Some Python decoders accept this depth. A decoded list still
            # fails the binding's object requirement.
            try:
                json.loads(nested.read_bytes())
            except RecursionError:
                nested_issue = "RUN_MATERIAL_UNAVAILABLE"
            else:
                nested_issue = "MATERIAL_SHAPE_INVALID"

            def invoke(script, arguments):
                code = (f"import sys,runpy; sys.path.extend({dependencies!r}); "
                        f"sys.path.insert(0,{str(ROOT / 'scripts')!r}); "
                        f"sys.argv=[{str(ROOT / 'scripts' / script)!r},*sys.argv[1:]]; "
                        f"runpy.run_path({str(ROOT / 'scripts' / script)!r},run_name='__main__')")
                proc = subprocess.run([sys.executable, "-I", "-B", "-c", code, *arguments],
                                      cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                return json.loads(proc.stdout)

            base_args = ["--candidate", str(candidate_path), "--workspace-dir", str(ws), "--json", str(verdict_path)]
            cases = [
                ("historical", original, "unknown", "RUN_BINDING_NOT_DECLARED"),
                ("self-labelled", {**original, "reason": "controlled run; reviewed by human"}, "unknown", "RUN_BINDING_NOT_DECLARED"),
                ("missing", {**original, "artifacts": ["verifier/CAND-0001/runs/missing/run-binding.json"]}, "inconsistent", "RUN_MATERIAL_UNAVAILABLE"),
                ("ambiguous", {**original, "artifacts": ["a/run-binding.json", "b/run-binding.json"]}, "inconsistent", "RUN_BINDING_AMBIGUOUS"),
                ("unsafe", {**original, "artifacts": ["unsafe/run-binding.json"]}, "inconsistent", "RUN_MATERIAL_UNAVAILABLE"),
                ("malformed", {**original, "artifacts": [malformed.relative_to(ws).as_posix()]}, "inconsistent", "MATERIAL_SHAPE_INVALID"),
                ("nested", {**original, "artifacts": [nested.relative_to(ws).as_posix()]}, "inconsistent", nested_issue),
            ]
            for name, verdict, status, issue in cases:
                with self.subTest(name=name):
                    verdict_path.write_text(json.dumps(verdict))
                    before = verdict_path.read_bytes(), candidate_path.read_bytes()
                    output = invoke("validate_verifier_verdict.py", base_args)
                    self.assertEqual(output["origin"]["run_material"]["status"], status)
                    self.assertIn(issue, output["origin"]["run_material"]["issues"])
                    self.assertTrue(output["origin"]["derived_only"])
                    self.assertEqual(output["origin"]["reviewer_identity"], "unknown")
                    self.assertEqual(before, (verdict_path.read_bytes(), candidate_path.read_bytes()))
            verdict_path.write_text(json.dumps(original))
            record = ws / "existing-review.md"
            record.write_text("Operator-supplied historical review; identity is not authenticated.\n")
            checked = invoke("validate_verifier_verdict.py", [*base_args, "--review-record", record.name])
            reference = checked["origin"]["review_basis"]["operator_supplied_reference"]
            self.assertEqual(reference, {"path": record.name, "sha256": "sha256:" + hashlib.sha256(record.read_bytes()).hexdigest()})
            self.assertNotIn("Operator-supplied", json.dumps(checked))
            checked = invoke("validate_verifier_verdict.py", [*base_args, "--review-record", "../outside.md"])
            self.assertEqual(checked["origin"]["review_basis"]["operator_supplied_reference"], {"issue": "REVIEW_REFERENCE_UNAVAILABLE"})
            ledger = invoke("audit_disposition.py", ["--workspace-dir", str(ws), "--update-from-verdict",
                                                    "--candidate", candidate_path.relative_to(ws).as_posix(),
                                                    "--verdict", verdict_path.relative_to(ws).as_posix(), "--json"])
            self.assertEqual(ledger["verifier_origins"]["CAND-0001"]["run_material"]["status"], "unknown")
            self.assertNotIn("verifier_origins", json.loads((ws / "audit-disposition.json").read_text()))
            self.assertFalse(docker_log.exists(), "read-only consumers reached Docker")


if __name__ == "__main__":
    unittest.main()
