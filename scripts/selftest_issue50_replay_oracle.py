#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import render_confirmed_vuln_docx as renderer
import manage_docker_resources as resources
import validate_report_bundle as validator
from dependency_resolution import FILES


MARKER = "ISSUE50_LIVE_RESPONSE"


def finding(commands: list[str]) -> dict:
    return {
        "project_name": "replay-fixture", "version_affected": "1.0",
        "vulnerability_name": "Replay oracle regression",
        "vulnerability_name_zh": "\u56de\u653e\u5224\u636e\u56de\u5f52",
        "vuln_type": "Evidence integrity",
        "vuln_type_zh": "\u8bc1\u636e\u5b8c\u6574\u6027",
        "code_context": [{"location": "fixture.py:1", "snippet": "value = request.value",
                          "source": "request", "sink": "response", "summary": "Fixture context"}],
        "verification_evidence": {"oracle_token": MARKER, "finding_slug": "replay-fixture"},
        "reproduction": [{"title": "Check the response", "commands": commands,
                          "observed": [MARKER], "results": [MARKER]}],
    }


class ReplayOracleTests(unittest.TestCase):
    def replay_declared_inputs(self, *, mutation: str | None = None, object_kind: str = "append"):
        with tempfile.TemporaryDirectory(prefix="zhulong-input-hash-") as raw:
            root = Path(raw)
            spec = {"kind": "npm-static-build-v1", "purpose": "build_only", "tested_ref": "a" * 40,
                    "service": "app", "build_image": "node@sha256:" + "1" * 64,
                    "runtime_image": "nginx@sha256:" + "2" * 64,
                    "registry": "https://registry.example.invalid", "output_dir": "dist"}
            import hashlib
            for role, name in zip(FILES, ("source.tar", "compat.json", "compat-lock.json", "Dockerfile", "compose.yaml")):
                (root / name).write_bytes(("synthetic-" + role).encode())
                spec[role] = {"path": name, "sha256": hashlib.sha256((root / name).read_bytes()).hexdigest()}
            for key, name in (("original_manifest", "package.json"), ("original_lock", "package-lock.json")):
                spec[key] = {"path": name, "sha256": "a" * 64}
            sample = finding(["docker compose -f compose.yaml run --rm attacker"])
            sample["dependency_resolution"] = spec
            script = root / "run-sample.sh"
            script.write_text(renderer.build_generated_recording_shell(sample, "en-US", {},
                              {"generator_options": {"modes": ["quick"]}}))
            if mutation is not None:
                path = root / spec[mutation]["path"]
                if object_kind == "append":
                    path.write_bytes(path.read_bytes() + b"changed after generation")
                else:
                    original = path.read_bytes()
                    path.unlink()
                    if object_kind == "directory":
                        path.mkdir()
                    elif object_kind == "fifo":
                        os.mkfifo(path)
                    elif object_kind in {"symlink", "hardlink"}:
                        preserved = root / "preserved-input"
                        preserved.write_bytes(original)
                        if object_kind == "symlink":
                            path.symlink_to(preserved)
                        else:
                            os.link(preserved, path)
            fake = root / "bin"
            fake.mkdir()
            docker = fake / "docker"
            docker.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALL_LOG\"\nprintf '%s\\n' " + MARKER + "\n")
            docker.chmod(0o755)
            call_log = root / "calls.log"
            env = {k: v for k, v in os.environ.items() if not k.startswith("ZHULONG_RECORDING_")}
            env.update(PATH=str(fake) + os.pathsep + env.get("PATH", ""), CALL_LOG=str(call_log),
                       REVIEWER_PAUSE_SHORT="0", REVIEWER_PAUSE_LONG="0")
            def input_state():
                result = {}
                for role in FILES:
                    path = root / spec[role]["path"]
                    if not path.exists() and not path.is_symlink():
                        result[role] = None
                        continue
                    info = path.lstat()
                    result[role] = (info.st_mode, info.st_ino, info.st_nlink,
                                    path.read_bytes() if stat.S_ISREG(info.st_mode) else None)
                return result
            before = input_state()
            result = subprocess.run(["/bin/sh", str(script), "quick", "docker"], cwd=root, env=env,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(before, input_state())
            return result, call_log.read_text() if call_log.exists() else ""

    def test_declared_build_inputs_are_compared_before_any_docker_call(self):
        for role in FILES:
            with self.subTest(role=role):
                result, calls = self.replay_declared_inputs(mutation=role)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("REPLAY_INPUT_HASH_MISMATCH", result.stderr)
                self.assertEqual(calls, "")

    def test_declared_build_inputs_matching_digests_allow_replay(self):
        result, calls = self.replay_declared_inputs()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("run --build --rm attacker", calls)

    def test_declared_input_missing_or_unsafe_objects_stop_before_docker(self):
        for kind in ("missing", "directory", "fifo", "symlink", "hardlink"):
            with self.subTest(kind=kind):
                result, calls = self.replay_declared_inputs(mutation="source_archive", object_kind=kind)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("REPLAY_INPUT_HASH_MISMATCH", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(calls, "")

    def replay(self, *, output: str = "no response marker", status: int = 0,
               language: str = "en-US", command: str | None = None,
               project_runs: list[str] | None = None):
        with tempfile.TemporaryDirectory(prefix="zhulong-replay-oracle-") as raw:
            root = Path(raw)
            evidence = root / "attachments/evidence"
            evidence.mkdir(parents=True)
            history = evidence / "replay-output.log"
            history.write_text(MARKER + "\nDIRECT_IMPACT_CONFIRMED\n", encoding="utf-8")
            before = history.read_bytes()
            # An old runtime result and descriptive strings must not prove this run.
            (evidence / "replay-runtime-output.log").write_text(MARKER + "\n", encoding="utf-8")
            fakebin = root / "bin"
            fakebin.mkdir()
            docker = fakebin / "docker"
            docker.write_text(
                "#!" + sys.executable + "\nimport json, os, sys\n"
                "with open(os.environ['CALL_LOG'], 'a') as f: f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "with open(os.environ['PROJECT_LOG'], 'a') as f: f.write(json.dumps(os.environ.get('COMPOSE_PROJECT_NAME', '')) + '\\n')\n"
                "if 'run' in sys.argv[1:]:\n"
                "    if os.environ.get('CHECK_PROJECT_HEADER'):\n"
                "        with open('attachments/evidence/replay-runtime-output.log') as f:\n"
                "            if f.readlines()[2].strip() != '[compose-project] ' + os.environ['COMPOSE_PROJECT_NAME']: sys.exit(91)\n"
                "    print(os.environ['CASE_OUTPUT'])\n"
                "    sys.exit(int(os.environ['CASE_STATUS']))\n", encoding="utf-8")
            docker.chmod(0o755)
            script = root / "run-fixture.sh"
            script.write_text(renderer.build_generated_recording_shell(
                finding([command or "docker run --rm fixture:local true"]), language, {},
                {"generator_options": {"modes": ["quick"]}}), encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if not k.startswith("ZHULONG_RECORDING_")}
            env.update(PATH=str(fakebin) + os.pathsep + str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", ""),
                       CASE_OUTPUT=output, CASE_STATUS=str(status), CALL_LOG=str(root / "calls.jsonl"),
                       PROJECT_LOG=str(root / "projects.jsonl"),
                       CHECK_PROJECT_HEADER="1" if project_runs is not None else "",
                       REVIEWER_PAUSE_SHORT="0", REVIEWER_PAUSE_LONG="0")
            result = subprocess.run(["/bin/sh", str(script), "quick", "docker"], env=env,
                                    cwd=root, text=True, capture_output=True, timeout=30)
            self.assertEqual(history.read_bytes(), before)
            calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
            if project_runs is not None:
                project_runs.extend(json.loads(line) for line in (root / "projects.jsonl").read_text().splitlines())
            return result, (evidence / "replay-runtime-output.log").read_text(), calls

    def test_project_trace_precedes_normal_and_interrupted_commands(self):
        for status in (0, 130):
            with self.subTest(status=status):
                observed = []
                result, runtime, calls = self.replay(
                    command="docker compose run --rm app", output=MARKER, status=status, project_runs=observed)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertTrue(any("run" in args for args in calls))
                project = runtime.splitlines()[2].removeprefix("[compose-project] ")
                self.assertRegex(project, r"^zhulong-replay-[0-9a-f]{32}$")
                self.assertEqual(set(observed), {project})
                self.assertIn("[compose-project] " + project, result.stderr.splitlines())

                label = "com.docker.compose.project"
                baseline = {"volumes": [{"name": "existing", "labels": {label: project}}]}
                snapshot = {
                    "volumes": baseline["volumes"] + [
                        {"name": "data", "labels": {label: project}},
                        {"name": project + "_other", "labels": {label: project + "-other"}},
                        {"name": "anonymous"}],
                    "images": [{"id": "derived", "labels": {label: project}}, {"id": "shared"}],
                    "containers": [{"id": "busy", "state": "running", "labels": {label: project}}],
                    "build_cache": [{"id": "unknown", "reclaimable": True}, {"id": "busy", "reclaimable": False}],
                }
                default = resources.build_cleanup_plan(baseline, snapshot, "fixture")
                self.assertEqual(default["volumes"], [])
                self.assertEqual(default["images"], [])
                plan = resources.build_cleanup_plan(baseline, snapshot, "fixture", adopted_compose_projects={project})
                self.assertEqual([v["name"] for v in plan["volumes"]], ["data"])
                self.assertEqual([i["id"] for i in plan["images"]], ["derived"])
                skipped = plan["unattributed_new_skipped"]
                self.assertEqual({v["name"] for v in skipped["volumes"]}, {"anonymous", project + "_other"})
                self.assertEqual(skipped["images"], [{"id": "shared"}])
                self.assertEqual(plan["containers"]["running_owned_skipped"], snapshot["containers"])
                self.assertEqual(plan["build_cache"]["adopted_reclaimable"], [])
                self.assertEqual(plan["build_cache"]["unattributed_new_skipped"], snapshot["build_cache"][:1])
                self.assertEqual(plan["build_cache"]["non_reclaimable_new_skipped"], snapshot["build_cache"][1:])

    def test_descriptions_and_history_do_not_prove_success(self):
        for language in ("en-US", "zh-CN"):
            with self.subTest(language=language):
                result, runtime, _ = self.replay(language=language)
                self.assertNotEqual(result.returncode, 0, runtime)

    def test_generated_compose_project_is_fresh_and_fixed_overrides_are_removed(self):
        projects = []
        for _ in range(2):
            observed = []
            result, _, calls = self.replay(
                output=MARKER, project_runs=observed,
                command="docker compose -p shared --project-name=also-shared -f attachments/compose.yaml run --rm attacker")
            self.assertEqual(result.returncode, 0, result.stderr)
            run = next(args for args in calls if "run" in args)
            self.assertNotIn("-p", run)
            self.assertFalse(any(arg.startswith("--project-name") for arg in run))
            self.assertNotIn("shared", run)
            self.assertRegex(observed[-1], r"^zhulong-replay-[0-9a-f]{32}$")
            projects.append(observed[-1])
        self.assertNotEqual(projects[0], projects[1])

    def test_generated_replay_does_not_require_an_external_source_tree(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for command in (
                'ZHULONG_SOURCE_DIR=${ZHULONG_SOURCE_DIR:?set source tree} docker compose -f attachments/compose.yaml up -d app',
                'SOURCE_DIR="${SOURCE_DIR:?set source tree}"',
                ': "${ZHULONG_SOURCE_DIR:?set source tree}"',
            ):
                with self.subTest(command=command):
                    with self.assertRaisesRegex(SystemExit, "REPLAY_PROVISIONING_UNSUPPORTED"):
                        renderer.build_generated_recording_shell(finding([command]), "en-US", {}, {})
                    for line in (command, 'run_logged_command ' + renderer.shell_quote(command)):
                        with self.assertRaisesRegex(SystemExit, "REPLAY_PROVISIONING_UNSUPPORTED"):
                            validator.validate_root_script_static_artifact_paths(root / 'run-demo.sh', root, line)
            # Double-quoted POSIX \$ inside run_logged_command is also rejected; heredoc display text is not.
            with self.assertRaisesRegex(SystemExit, "REPLAY_PROVISIONING_UNSUPPORTED"):
                validator.validate_root_script_static_artifact_paths(
                    root / 'run-demo.sh', root,
                    'run_logged_command "ZHULONG_SOURCE_DIR=\\${ZHULONG_SOURCE_DIR:?set} docker compose up -d"\n',
                )
            snippet_finding = finding(["docker run --rm fixture:local true"])
            snippet_finding["code_context"][0]["snippet"] = ': "${SOURCE_DIR:?required by target build script}"'
            generated = renderer.build_generated_recording_shell(snippet_finding, "en-US", {}, {})
            validator.validate_root_script_static_artifact_paths(root / 'run-demo.sh', root, generated)
            self.assertIn("REPLAY_PROVISIONING_UNSUPPORTED", validator.COLLECTABLE_ISSUE_CODES)

    def test_wait_qualification_excludes_oneshot_service_without_healthcheck(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            image = "fixture@sha256:" + "a" * 64
            (root / "compose.yaml").write_text(json.dumps({"services": {
                "app": {"image": image, "healthcheck": {"test": ["CMD", "true"]}},
                "oneshot": {"image": image, "command": ["true"]},
            }}))
            for args in (("up", "--wait"), ("up", "--wait", "oneshot")):
                with self.subTest(args=args), self.assertRaisesRegex(SystemExit, "REPLAY_HEALTHCHECK_MISSING"):
                    validator.validate_replay_compose_inputs(root, list(args), require_standalone=True)
            validator.validate_replay_compose_inputs(root, ["up", "--wait", "app"], require_standalone=True)
            validator.validate_replay_compose_inputs(root, ["run", "--rm", "oneshot"], require_standalone=True)

    def test_project_scoping_preserves_files_and_container_literals(self):
        for command in (
            "docker compose -p fixed -f 'attachments/test compose.yaml' run --rm attacker sh -c 'echo $TARGET | cat'",
            "docker compose --project-name=fixed --file=attachments/compose.yaml down --volumes",
            "docker-compose --project-name fixed -f attachments/compose.yaml ps",
        ):
            scoped = renderer.replay_project_command(command)
            self.assertNotIn("fixed", scoped)
            self.assertNotIn("--project-name", scoped)
        for bad in ("docker compose -p", "docker compose -p -f file.yaml run attacker",
                    "docker compose -pshared run attacker", "docker compose --project-name= -f file.yaml run attacker",
                    "docker compose down; echo unsafe",
                    "COMPOSE_PROJECT_NAME=shared docker compose run attacker",
                    "export COMPOSE_PROJECT_NAME=shared; docker compose run attacker",
                    "FOO=1 COMPOSE_PROJECT_NAME=shared docker compose run attacker"):
            with self.subTest(command=bad), self.assertRaises(SystemExit):
                renderer.replay_project_command(bad)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "attachments").mkdir()
            (root / "attachments/compose.yaml").write_text(json.dumps({"services": {
                "app": {"image": "fixture@sha256:" + "a" * 64, "healthcheck": {"test": ["CMD", "true"]}},
            }}), encoding="utf-8")
            sa_finding = finding(["docker compose --project-name=shared -f attachments/compose.yaml up -d app"])
            artifact = {"output_name": "run-demo.sh", "generator": "reviewer-recording-shell", "generator_options": {"modes": ["quick"]}}
            sa_finding["bundle_root_artifacts"] = [artifact]
            (root / "findings.json").write_text(json.dumps({"findings": [sa_finding]}), encoding="utf-8")
            (root / "run-demo.sh").write_text(renderer.build_generated_recording_shell(sa_finding, "en-US", {}, artifact), encoding="utf-8")
            validator.validate_standalone_replay_inputs(root)

    def test_command_text_is_not_observed_output(self):
        result, _, _ = self.replay(command=f"docker run --rm fixture:local echo {MARKER}")
        self.assertNotEqual(result.returncode, 0)

    def test_actual_success_does_not_fabricate_impact_evidence(self):
        result, runtime, _ = self.replay(output=MARKER)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MARKER, runtime)
        self.assertNotIn("DIRECT_IMPACT_CONFIRMED", runtime)

    def test_nonzero_exit_cannot_be_overridden_by_marker(self):
        result, _, _ = self.replay(output=MARKER, status=7)
        self.assertEqual(result.returncode, 7)

    def test_compose_run_rebuilds_the_requested_image(self):
        result, _, calls = self.replay(output=MARKER,
                                      command="docker compose -f attachments/compose.yaml run --rm attacker")
        self.assertEqual(result.returncode, 0, result.stderr)
        run = next(args for args in calls if "run" in args)
        self.assertIn("--build", run)

    def test_historical_transcript_cannot_be_a_generated_proof_command(self):
        with self.assertRaisesRegex(SystemExit, "REPLAY_ORACLE_HISTORY_FORBIDDEN"):
            renderer.build_generated_recording_shell(
                finding([f"grep {MARKER} attachments/evidence/replay-output.log"]), "en-US", {},
                {"generator_options": {"modes": ["quick"]}})

    def test_shared_gate_rejects_legacy_self_attestation_and_old_log_checks(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            script = root / "run-fixture.sh"
            text = renderer.build_generated_recording_shell(
                finding(["docker run --rm fixture:local true"]), "en-US", {}, {})
            validator.validate_root_script_oracle_sources(script, root, text)
            for changed, message in (
                (text.replace('    marker="$1"\n    # Compatibility',
                              '    log_line "$DIRECT_IMPACT_MARKER"\n    marker="$1"\n    # Compatibility'), "display text"),
                (text.replace('    printf \'%s%s%s\\n\' "$C_GREEN" "$marker" "$C_RESET"',
                              '    printf \'%s\\n\' "$marker" >> attachments/evidence/replay-runtime-output.log'), "display text"),
                (text.replace('    printf \'%s%s%s\\n\' "$C_GREEN" "$marker" "$C_RESET"',
                              '    printf \'%s\\n\' "$marker" | tee -a attachments/evidence/replay-runtime-output.log >/dev/null'), "display text"),
                (text + '\ngrep -Fq marker attachments/evidence/replay-output.log\n', "historical transcripts"),
                (text + '\ngrep -F marker attachments/evidence/replay-output.log >/dev/null\n', "historical transcripts"),
                (text + '\ngrep --quiet -F marker attachments/evidence/replay-output.log\n', "historical transcripts"),
                (text + '\nHIST_LOG="$EVIDENCE_DIR/replay-output.log"\ngrep -Fq marker "$HIST_LOG"\n', "historical transcripts"),
                (text + '\ncat attachments/evidence/replay-output.log >> "$REPLAY_LOG"\n', "historical transcripts"),
                (text.replace('if [ "$marker" = "$SUCCESS_MARKER" ] && [ "$OBSERVED_SUCCESS" -eq 1 ]; then',
                              'if grep -Fq -- "$marker" "$REPLAY_LOG"; then'), "display text"),
                (text.replace('if [ "$marker" = "$SUCCESS_MARKER" ] && [ "$OBSERVED_SUCCESS" -eq 1 ]; then',
                              'if grep -Fq -- "$marker" "$REPLAY_LOG"; then')
                     .replace('    log_line "$1"\n', ''), "display text"),
                (text.replace('if [ "$marker" = "$SUCCESS_MARKER" ] && [ "$OBSERVED_SUCCESS" -eq 1 ]; then',
                              'if grep -Fq -- "$marker" "$REPLAY_LOG"; then')
                     .replace('    log_line "$1"\n', '    printf \'%s\\n\' "$1" >> "$REPLAY_LOG"\n'), "display text"),
            ):
                with self.subTest(message=message), self.assertRaisesRegex(SystemExit, message):
                    validator.validate_root_script_oracle_sources(script, root, changed)
            # Pure display references to the historical transcript path remain allowed.
            validator.validate_root_script_oracle_sources(
                script, root, text + '\nprintf \'%s\\n\' "Historical proof: attachments/evidence/replay-output.log" >&2\n'
            )

    def test_mixed_log_oracles_are_rejected_in_every_scope(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            script = root / "run-fixture.sh"
            text = renderer.build_generated_recording_shell(
                finding(["docker run --rm fixture:local true"]), "en-US", {}, {})
            for log in ('"$REPLAY_LOG"', '"${REPLAY_LOG}"',
                        'attachments/evidence/replay-runtime-output.log'):
                for check in ('grep -Fq -- "$SUCCESS_MARKER"',
                              'grep --quiet -F -- "$SUCCESS_MARKER"'):
                    oracle = f'{check} {log} && OBSERVED_SUCCESS=1'
                    for suffix in (oracle, f'boost_observed() {{\n    {oracle}\n}}\nboost_observed'):
                        with self.subTest(suffix=suffix), self.assertRaisesRegex(
                                SystemExit, "replay success must come from observed command output"):
                            validator.validate_root_script_oracle_sources(script, root, text + '\n' + suffix + '\n')
            # Displaying the path and appending fresh output remain legitimate.
            validator.validate_root_script_oracle_sources(
                script, root, text + '\nprintf \'%s\\n\' "$REPLAY_LOG" >&2\n'
                'cat "$command_stdout" >> "$REPLAY_LOG"\n')

    def test_build_is_a_run_option_not_a_container_argument(self):
        command = "docker compose run --rm attacker echo --build"
        tokens = renderer.replay_startup_command(command).split()
        self.assertEqual(tokens[3], "--build")
        self.assertEqual(
            renderer.replay_startup_command("docker compose run --rm --build attacker"),
            "docker compose run --rm --build attacker",
        )
        with self.assertRaisesRegex(SystemExit, "REPLAY_STARTUP_INVALID"):
            renderer.replay_startup_command("docker compose run --rm --no-build attacker")
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "attachments/poc").mkdir(parents=True)
            (root / "attachments/compose.yaml").write_text(
                "services:\n  attacker:\n    build:\n      context: ./poc\n      dockerfile: Dockerfile\n",
                encoding="utf-8",
            )
            (root / "attachments/poc/Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            for bad_cmd in (
                "docker compose -f attachments/compose.yaml run --rm attacker echo --build",
                "docker compose -f attachments/compose.yaml run -e --build attacker true",
                "docker compose -f attachments/compose.yaml run --build --rm --no-build attacker",
            ):
                (root / "run-handwritten.sh").write_text(f"#!/bin/sh\nset -eu\n{bad_cmd}\n", encoding="utf-8")
                with self.subTest(bad_cmd=bad_cmd), self.assertRaisesRegex(SystemExit, "REPLAY_PROVISIONING_UNPINNED"):
                    validator.validate_standalone_replay_inputs(root)
            (root / "run-handwritten.sh").write_text(
                "#!/bin/sh\nset -eu\ndocker compose -f attachments/compose.yaml run --rm --build attacker\n",
                encoding="utf-8",
            )
            validator.validate_standalone_replay_inputs(root)

    def test_compose_run_allows_quoted_container_payload_and_rejects_host_operators(self):
        for valid_cmd in (
            "docker compose -f attachments/compose.yaml run --rm attacker python3 -c 'import os; print(1)'",
            "docker compose -f attachments/compose.yaml run --rm attacker sh -c 'echo hi | cat'",
            "docker compose -f attachments/compose.yaml run --rm attacker sh -c 'echo $TARGET'",
        ):
            with self.subTest(valid_cmd=valid_cmd):
                rewritten = renderer.replay_startup_command(valid_cmd)
                self.assertIn("run --build --rm attacker", rewritten)
        for invalid_cmd in (
            "docker compose -f attachments/compose.yaml run --rm attacker; true",
            "docker compose -f attachments/compose.yaml run --rm attacker | cat",
            'docker compose -f attachments/compose.yaml run --rm "$SERVICE"',
            "docker compose -f attachments/compose.yaml run --rm attacker > out.log",
        ):
            with self.subTest(invalid_cmd=invalid_cmd), self.assertRaisesRegex(SystemExit, "REPLAY_STARTUP_INVALID"):
                renderer.replay_startup_command(invalid_cmd)


if __name__ == "__main__":
    unittest.main()
