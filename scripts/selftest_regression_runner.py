#!/usr/bin/env python3
"""Offline tests of regression orchestration, using harmless child scripts."""
import json
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import os
import signal
import shutil
import time
import unittest
from unittest import mock

import run_regression as runner
import selftest_plugin as fixtures


class RunnerTests(unittest.TestCase):
    def test_runner_reuses_external_cache_and_enables_live_progress(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source"
            source.mkdir()
            (source / "cache_probe.py").write_text("VALUE = 42\n")
            (source / "probe.py").write_text(
                "import argparse,json,os,sys\nfrom pathlib import Path\nimport cache_probe\n"
                "p=Path(argparse.__cached__); source=Path(cache_probe.__file__); st=source.stat()\n"
                "print(json.dumps({'cache':str(p),'mtime':p.stat().st_mtime_ns if p.exists() else None,"
                "'unbuffered':os.environ.get('PYTHONUNBUFFERED'),'progress':os.environ.get('ZHULONG_SELFTEST_PROGRESS'),"
                "'disabled':sys.dont_write_bytecode,'value':cache_probe.VALUE,"
                "'mutable_cached':Path(cache_probe.__cached__).exists()}))\n"
                "source.write_text('VALUE = 43\\n'); os.utime(source,ns=(st.st_atime_ns,st.st_mtime_ns))\n")
            with mock.patch.dict(os.environ, {"PYTHONDONTWRITEBYTECODE": "1"}):
                code = runner.run_checks(source, {"first": "probe.py", "second": "probe.py"},
                                         ["first", "second"], root / "out", True, 10)
            self.assertEqual(code, 0)
            a, b = [json.loads((root / "out" / (n + ".stdout.log")).read_text()) for n in ("first", "second")]
            self.assertTrue(a["disabled"])
            self.assertEqual((a["unbuffered"], a["progress"], a["value"]), ("1", "1", 42))
            self.assertIsNotNone(a["mtime"])
            self.assertEqual((a["cache"], a["mtime"]), (b["cache"], b["mtime"]))
            self.assertEqual(b["value"], 43)
            self.assertFalse(a["mutable_cached"] or b["mutable_cached"])
            Path(a["cache"]).relative_to((root / "out/pycache").resolve())
            self.assertFalse((source / "__pycache__").exists())

    def test_aggregate_helper_preserves_selected_cache_prefix(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            output = root / "environment.json"
            script = root / "probe.py"
            script.write_text("import json,os,sys\nfrom pathlib import Path\n"
                              f"Path({str(output)!r}).write_text(json.dumps([sys.pycache_prefix,sys.dont_write_bytecode]))\n")
            env = dict(os.environ, PYTHONPYCACHEPREFIX=str(root / "cache"))
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            with mock.patch.dict(os.environ, env, clear=True):
                fixtures.run([sys.executable, str(script)], root)
            self.assertEqual(json.loads(output.read_text()), [str(root / "cache"), True])

    def test_progress_and_nested_output_survive_interruption(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            nested = root / "selftest_nested.py"
            nested.write_text("import time\nprint('NESTED_LIVE_MARKER',flush=True)\ntime.sleep(30)\n")
            code = ("import sys; from pathlib import Path; "
                    f"sys.path.insert(0,{str(Path(fixtures.__file__).parent)!r}); import selftest_plugin as s\n"
                    "def exercise_wait():\n"
                    f"    s.run([sys.executable,{str(nested)!r}],Path({str(root)!r}))\n"
                    "s._trace_selftest_stage(exercise_wait)()\n")
            env = dict(os.environ, ZHULONG_SELFTEST_PROGRESS="1", PYTHONUNBUFFERED="1",
                       PYTHONPYCACHEPREFIX=str(root / "cache"))
            with (root / "stdout").open("w") as stdout, (root / "stderr").open("w") as stderr:
                child = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=stdout, stderr=stderr,
                                         start_new_session=True)
                try:
                    deadline = time.monotonic() + 10
                    while child.poll() is None and time.monotonic() < deadline:
                        if "NESTED_LIVE_MARKER" in (root / "stdout").read_text():
                            break
                        time.sleep(.02)
                    self.assertIsNone(child.poll())
                    self.assertIn("NESTED_LIVE_MARKER", (root / "stdout").read_text())
                    self.assertIn("stage START exercise_wait", (root / "stderr").read_text())
                    self.assertIn("command START", (root / "stderr").read_text())
                    os.killpg(child.pid, signal.SIGTERM)
                    child.wait(timeout=10)
                    self.assertNotEqual(child.returncode, 0)
                    self.assertNotIn("stage END exercise_wait", (root / "stderr").read_text())
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait()

    def test_progress_preserves_capture_and_failure_semantics(self):
        with mock.patch.dict(os.environ, {"ZHULONG_SELFTEST_PROGRESS": "1"}), \
                contextlib.redirect_stderr(io.StringIO()) as progress:
            command = [sys.executable, "-c", "import sys; print('payload'); print('diagnostic',file=sys.stderr)"]
            self.assertEqual(fixtures.run_capture(command, Path.cwd()), "payload\ndiagnostic")
            with self.assertRaisesRegex(SystemExit, "FAILED:.*"):
                fixtures.run([sys.executable, "-c", "print('failed child'); raise SystemExit(7)"], Path.cwd())
            with tempfile.TemporaryDirectory() as raw, contextlib.redirect_stdout(io.StringIO()) as streamed:
                nested = Path(raw) / "selftest_quick.py"
                nested.write_text("import sys\nprint('nested stdout')\nprint('nested stderr',file=sys.stderr)\nraise SystemExit(7)\n")
                result = fixtures._run_selftest_command([sys.executable, str(nested)], Path(raw))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (7, "nested stdout\n", "nested stderr\n"))
                self.assertEqual(streamed.getvalue(), "nested stdout\n")
            def exercise_failure():
                raise ValueError("unchanged failure")
            with self.assertRaisesRegex(ValueError, "unchanged failure"):
                fixtures._trace_selftest_stage(exercise_failure)()
            self.assertIn("stage END exercise_failure status=error", progress.getvalue())

    def exercise(self, keep_going):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            checks = {}
            for name, code in (("bad", 7), ("also_bad", 3), ("good", 0)):
                path = root / (name + ".py")
                path.write_text(f"print({name!r})\nraise SystemExit({code})\n")
                checks[name] = path.name
            code = runner.run_checks(root, checks, list(checks), root / "results", keep_going, 10)
            return code, json.loads((root / "results/summary.json").read_text())

    def test_collects_failures_and_keeps_actual_exits(self):
        code, report = self.exercise(True)
        self.assertEqual(code, 1)
        self.assertEqual([r["exit_code"] for r in report["checks"]], [7, 3, 0])
        self.assertEqual([r["status"] for r in report["checks"]], ["failed", "failed", "passed"])

    def test_fail_fast_marks_unrun_checks(self):
        code, report = self.exercise(False)
        self.assertEqual(code, 1)
        self.assertEqual([r["status"] for r in report["checks"]], ["failed", "not_run", "not_run"])

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with self.assertRaises(FileExistsError):
                runner.run_checks(root, {}, [], root, True, 10)

    def test_timeout_is_not_passed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "sleep.py").write_text("import time\ntime.sleep(20)\n")
            self.assertEqual(runner.run_checks(root, {"slow": "sleep.py"}, ["slow"], root / "out", True, .1), 1)
            row = json.loads((root / "out/summary.json").read_text())["checks"][0]
            self.assertEqual(row["status"], "timeout")

    def test_cli_list_and_unknown_selection(self):
        script = Path(runner.__file__)
        p = subprocess.run([sys.executable, str(script), "--list"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(set(json.loads(p.stdout)), set(runner.CHECKS))
        p = subprocess.run([sys.executable, str(script), "--check", "missing"], capture_output=True)
        self.assertEqual(p.returncode, 2)

    def test_single_and_batch_use_same_child_and_result(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "ok.py").write_text("print('same check')\n")
            for folder, checks in (("single", ["ok"]), ("batch", ["ok", "other"])):
                self.assertEqual(runner.run_checks(root, {"ok": "ok.py", "other": "ok.py"}, checks, root / folder, True, 10), 0)
            a = json.loads((root / "single/summary.json").read_text())["checks"][0]
            b = json.loads((root / "batch/summary.json").read_text())["checks"][0]
            for key in ("command", "script_sha256", "exit_code", "status", "stdout_sha256", "stderr_sha256"):
                self.assertEqual(a[key], b[key])

    def test_docker_guard_does_not_delegate(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "probe.py").write_text("import subprocess\nassert subprocess.run(['docker', 'info']).returncode == 97\n")
            self.assertEqual(runner.run_checks(root, {"probe": "probe.py"}, ["probe"], root / "out", True, 10), 0)
            self.assertIn("info", (root / "out/docker-denied.log").read_text())

    def test_cli_cancellation_reaps_its_child_and_records_not_run(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "scripts").mkdir()
            script = root / "scripts/run_regression.py"
            shutil.copyfile(runner.__file__, script)
            (root / "scripts/selftest_issue25_disposition_ids.py").write_text(
                "import os,time\nfrom pathlib import Path\nPath('started').write_text(str(os.getpid()))\ntime.sleep(30)\n")
            child = subprocess.Popen([sys.executable, str(script), "--check", "disposition-ids",
                "--check", "source-path-semantics", "--keep-going", "--output-dir", str(root / "out")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                deadline = time.monotonic() + 10
                while not (root / "started").exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertTrue((root / "started").exists())
                pid = int((root / "started").read_text())
                child.terminate()
                child.communicate(timeout=10)
                self.assertNotEqual(child.returncode, 0)
                report = json.loads((root / "out/summary.json").read_text())
                self.assertEqual([r["status"] for r in report["checks"]], ["interrupted", "not_run"])
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate()
                if (root / "started").exists():
                    try:
                        os.killpg(int((root / "started").read_text()), signal.SIGTERM)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
