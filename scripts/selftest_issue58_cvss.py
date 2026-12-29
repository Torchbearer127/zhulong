#!/usr/bin/env python3
"""Offline CVSS base-score checks; synthetic bundles are not runtime proof."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from docx import Document

import cvss_validation as scoring
import render_confirmed_vuln_docx as renderer
import selftest_plugin as fixtures
import validate_bundle_contract as contract_validator
import validate_report_bundle as validator


ROOT = Path(__file__).resolve().parent.parent
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
V40_CRITICAL = V40.replace("VI:N", "VI:H")


class CVSSBaseTests(unittest.TestCase):
    def test_real_base_scores_and_no_mutation(self):
        for version, vector, score in (("3.1", V31, 8.2), ("4.0", V40, 8.7),
                                       ("4.0", V40_CRITICAL, 9.3)):
            declaration = {"version": version, "vector": vector, "score": score}
            before = copy.deepcopy(declaration)
            self.assertEqual(scoring.validate_cvss_base(declaration, require_version=True), score)
            self.assertEqual(declaration, before)
        template = json.loads((ROOT / "assets/references/bundle-contract-template.json").read_text())
        self.assertEqual(scoring.validate_cvss_base(template["validity_review"]["cvss"]), 5.3)

    def test_malformed_unsupported_and_nonfinite_inputs(self):
        for vector in ("CVSS:4.0/garbage", V40.replace("/UI:N", ""), V40 + "/PR:N",
                       V40.replace("/AV:N", "/AV:INVALID"), V40 + "/ZZ:N", V40 + "/",
                       V31.replace("3.1", "3.0"), V31 + "/E:X", V40 + "/E:P",
                       V40 + "/MVC:L", V40 + "/U:Red"):
            with self.subTest(vector=vector), self.assertRaises(scoring.CVSSValidationError) as caught:
                scoring.validate_cvss_base({"vector": vector, "score": 8.7})
            self.assertEqual(caught.exception.code, "CVSS_INVALID")
        for score in (True, None, "nan", float("inf"), -1, 11, [], "bad"):
            with self.subTest(score=score), self.assertRaises(scoring.CVSSValidationError):
                scoring.validate_cvss_base({"vector": V40, "score": score})
        for declaration in ({}, None, [], {"vector": V40, "score": 8.7, "version": "3.1"}):
            with self.subTest(declaration=declaration), self.assertRaises(scoring.CVSSValidationError):
                scoring.validate_cvss_base(declaration)

    def test_same_and_cross_tier_mismatches_in_both_gates(self):
        for vector in (V40, V40_CRITICAL, V31):
            declaration = {"version": "3.1" if vector == V31 else "4.0", "vector": vector, "score": 7.1}
            contract = fixtures.valid_bundle_contract()
            contract["validity_review"]["cvss"] = declaration
            issues = contract_validator.IssueCollector(all_errors=True)
            contract_validator.check_impact_and_validity(contract, {}, issues)
            self.assertIn("CVSS_SCORE_MISMATCH", [issue.code for issue in issues.issues])
            finding = {"cvss": declaration, "severity": "High"}
            with self.assertRaisesRegex(SystemExit, "differs from computed score"):
                validator.validate_severity_consistency(Path("High"), Path("High.docx"), finding, "en-US")

    def test_missing_dependency_fails_only_when_cvss_declared(self):
        with mock.patch.object(scoring.importlib, "import_module", side_effect=ModuleNotFoundError("cvss")):
            validator.validate_severity_consistency(Path("plain"), Path("plain.docx"), {}, "en-US")
            with self.assertRaisesRegex(SystemExit, "requires the cvss==3.6"):
                validator.validate_severity_consistency(Path("High"), Path("High.docx"),
                    {"cvss": {"vector": V40, "score": 8.7}}, "en-US")
            contract = fixtures.valid_bundle_contract()
            contract["validity_review"]["cvss"] = {"version": "4.0", "vector": V40, "score": 8.7}
            issues = contract_validator.IssueCollector(all_errors=True)
            contract_validator.check_impact_and_validity(contract, {}, issues)
            self.assertIn("CVSS_DEPENDENCY_MISSING", [issue.code for issue in issues.issues])

    def test_final_rejects_invalid_declarations_and_contract_requires_version(self):
        for declaration in ({}, None, {"vector": "CVSS:4.0/garbage", "score": 7.1},
                            {"vector": V40 + "/E:P", "score": 8.7},
                            {"vector": V40, "score": "nan"}):
            with self.subTest(declaration=declaration), self.assertRaises(SystemExit):
                validator.validate_severity_consistency(Path("High"), Path("High.docx"),
                                                       {"cvss": declaration}, "en-US")
        contract = fixtures.valid_bundle_contract()
        contract["validity_review"]["cvss"] = {"vector": V40, "score": 8.7}
        issues = contract_validator.IssueCollector(all_errors=True)
        contract_validator.check_impact_and_validity(contract, {}, issues)
        self.assertIn("CVSS_INVALID", [issue.code for issue in issues.issues])

    def test_historical_version_inference_and_flat_fields(self):
        for finding in ({"cvss": {"vector": V31, "score": "8.2", "severity": "High"}},
                        {"cvss_vector": V31, "cvss_score": "8.2", "severity": "High"}):
            validator.validate_severity_consistency(Path("High"), Path("High.docx"), finding, "en-US")
        zero = V31.replace("C:H/I:L", "C:N/I:N")
        validator.validate_severity_consistency(Path("Informational"), Path("Informational.docx"),
            {"cvss": {"vector": zero, "score": 0, "severity": "Informational"}}, "en-US")

    def test_missing_cvss_exception_api_is_a_dependency_error(self):
        class BrokenLibrary:
            @staticmethod
            def CVSS3(vector):
                raise ValueError("broken calculator")

        with mock.patch.object(scoring.importlib, "import_module", return_value=BrokenLibrary):
            with self.assertRaises(scoring.CVSSValidationError) as caught:
                scoring.validate_cvss_base({"vector": V31, "score": 8.2})
            self.assertEqual(caught.exception.code, "CVSS_DEPENDENCY_MISSING")

    def test_numeric_zero_renders_in_both_languages(self):
        for lang, label in (("zh-CN", "基础评分： "), ("en-US", "Base Score: ")):
            for value in (0, 0.0, "0"):
                with self.subTest(lang=lang, value=value):
                    text = renderer.render_cvss_paragraph({"score": value}, lang)
                    self.assertIn(label + str(value), text.splitlines())
                    legacy = renderer.transform_legacy_finding(
                        {"report_language": lang, "vuln_type": "Path Traversal", "cvss_score": value})
                    self.assertEqual(legacy["cvss"]["score"], str(value))
            self.assertNotIn(label, renderer.render_cvss_paragraph({"score": None}, lang))

    def test_flat_zero_cannot_claim_critical_severity(self):
        for key, vector in (("cvss", V31.replace("C:H/I:L", "C:N/I:N")), ("cvss4", V40.replace("VC:H", "VC:N"))):
            for value in (0, 0.0, "0"):
                finding = {key + "_vector": vector, key + "_score": value, "severity": "Informational"}
                with self.subTest(key=key, value=value, source="body"):
                    validator.validate_severity_consistency(Path("Informational"), Path("Informational.docx"), finding, "en-US")
                    with self.assertRaisesRegex(SystemExit, "body severity"):
                        validator.validate_report_body_severity_consistency(
                            Path("Informational"), Path("Informational.docx"), ["Severity: Critical"], finding, "en-US")
                with self.subTest(key=key, value=value, source="finding"):
                    finding["severity"] = "Critical"
                    with self.assertRaisesRegex(SystemExit, "severity implied"):
                        validator.validate_severity_consistency(Path("Critical"), Path("Critical.docx"), finding, "en-US")

    def test_builder_preflight_and_final_cli_tampering(self):
        with tempfile.TemporaryDirectory(prefix="zhulong-cvss-", dir="/tmp") as tmp:
            root = Path(tmp)
            tools = root / "tools"
            tools.mkdir()
            denied = root / "docker-denied.log"
            for name in ("docker", "docker-compose"):
                guard = tools / name
                guard.write_text('#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$CVSS_DOCKER_DENIED"\nexit 97\n')
                guard.chmod(0o755)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ.get("PATH", ""),
                       CVSS_DOCKER_DENIED=str(denied), DOCKER_HOST="unix:///nonexistent/cvss.sock",
                       PYTHONDONTWRITEBYTECODE="1")
            repo, workspace = fixtures.new_build_wrapper_workspace(root, "target")
            slug = fixtures.build_wrapper_source_finding(ROOT, repo, workspace)
            path = fixtures.build_wrapper_contract(workspace, slug)
            original = json.loads(path.read_text())
            command = [sys.executable, str(ROOT / "scripts/build_confirmed_bundle.py"),
                       "--repo-root", str(repo), "--workspace-dir", str(workspace), "--contract", str(path)]
            for vector in (V40, V40_CRITICAL, "CVSS:4.0/garbage"):
                changed = copy.deepcopy(original)
                changed["validity_review"]["cvss"].update(vector=vector, score=7.1)
                path.write_text(json.dumps(changed))
                result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=90)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("CVSS_", result.stdout + result.stderr)
                self.assertFalse((workspace / "confirmed" / slug).exists())
                self.assertFalse(denied.exists(), "invalid CVSS reached Docker CLI")
            path.write_text(json.dumps(original))
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            bundle = workspace / "confirmed" / slug
            report = next(bundle.glob("*.docx"))
            original_docx = report.read_bytes()
            final_command = [sys.executable, str(ROOT / "scripts/validate_report_bundle.py"),
                             "--bundle-dir", str(bundle), "--all-errors", "--json"]
            doc = Document(report)
            doc.add_paragraph("基础评分：9.8")
            doc.save(report)
            result = subprocess.run(final_command, env=env, capture_output=True, text=True, timeout=90)
            report.write_bytes(original_docx)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for duplicate in ("score", "section"):
                with self.subTest(duplicate=duplicate):
                    doc = Document(report)
                    if duplicate == "section":
                        doc.add_heading("漏洞危险性评估", level=1)
                        doc.add_paragraph("基础评分：9.8")
                    else:
                        next(p for p in doc.paragraphs if V40 in p.text).add_run("\n基础评分：9.8")
                    doc.save(report)
                    result = subprocess.run(final_command, env=env, capture_output=True, text=True, timeout=90)
                    report.write_bytes(original_docx)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("CVSS_SCORE_MISMATCH", result.stdout)
            for old, new in (("8.7", "7.1"), (V40, V40_CRITICAL)):
                with self.subTest(docx_change=old):
                    doc = Document(report)
                    paragraph = next(p for p in doc.paragraphs if V40 in p.text)
                    self.assertIn(old, paragraph.text)
                    paragraph.text = paragraph.text.replace(old, new)
                    doc.save(report)
                    result = subprocess.run(final_command, env=env, capture_output=True, text=True, timeout=90)
                    report.write_bytes(original_docx)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("CVSS_SCORE_MISMATCH", result.stdout)
            finding_path = bundle / "findings.json"
            payload = json.loads(finding_path.read_text())
            for change, code in (({"score": "7.1"}, "CVSS_SCORE_MISMATCH"),
                                 ({"vector": V40_CRITICAL}, "CVSS_SCORE_MISMATCH"),
                                 ({"vector": "CVSS:4.0/garbage"}, "CVSS_INVALID")):
                changed = copy.deepcopy(payload)
                changed["findings"][0]["cvss"].update(change)
                finding_path.write_text(json.dumps(changed))
                result = subprocess.run(final_command, env=env, capture_output=True, text=True, timeout=90)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(code, result.stdout + result.stderr)
                self.assertIn(code, validator.COLLECTABLE_ISSUE_CODES)

    def test_bootstrap_and_refresh_ship_shared_check(self):
        import selftest_issue33_workspace_cli as workspace_fixtures
        with tempfile.TemporaryDirectory(prefix="zhulong-cvss-layout-", dir="/tmp") as tmp:
            root = Path(tmp)
            tools = root / "tools"
            tools.mkdir()
            for name in ("docker", "docker-compose"):
                guard = tools / name
                guard.write_text("#!/bin/sh\nexit 97\n")
                guard.chmod(0o755)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ.get("PATH", ""),
                       DOCKER_HOST="unix:///nonexistent/cvss.sock", PYTHONDONTWRITEBYTECODE="1")
            workspace = workspace_fixtures.bootstrap(ROOT, root / "repo", env)
            helper = workspace / "bin/cvss_validation.py"
            self.assertEqual(helper.read_bytes(), (ROOT / "scripts/cvss_validation.py").read_bytes())
            helper.unlink()
            workspace_fixtures.refresh(ROOT, workspace, env)
            self.assertEqual(helper.read_bytes(), (ROOT / "scripts/cvss_validation.py").read_bytes())
            result = subprocess.run([sys.executable, str(workspace / "bin/validate-report-bundle.py"), "--help"],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
