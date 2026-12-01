#!/usr/bin/env python3
"""Serial orchestration of existing selftests; no verification authority."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import signal
import subprocess
import sys
import time

CHECKS = {
    "runner": "scripts/selftest_regression_runner.py",
    "disposition-ids": "scripts/selftest_issue25_disposition_ids.py",
    "source-path-semantics": "scripts/selftest_source_path_semantics.py",
    "plugin": "scripts/selftest_plugin.py",
}


def run_checks(root: Path, catalog: dict[str, str], selected: list[str], output: Path,
               keep_going: bool, timeout: float) -> int:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    tools = output / "tools"
    tools.mkdir()
    for name in ("docker", "docker-compose"):
        guard = tools / name
        guard.write_text('#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$ZHULONG_REGRESSION_DOCKER_DENIED"\nexit 97\n')
        guard.chmod(0o755)
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ.get("PATH", ""),
               DOCKER_HOST="unix:///nonexistent/zhulong-regression.sock", PYTHONUNBUFFERED="1",
               PYTHONDONTWRITEBYTECODE="1",
               ZHULONG_SELFTEST_PROGRESS="1",
               PYTHONPYCACHEPREFIX=str(output / "pycache"),
               ZHULONG_REGRESSION_DOCKER_DENIED=str(output / "docker-denied.log"))
    # Warm only stable dependencies, never mutable selftest fixtures.
    warm_env = dict(env, PYTHONPATH="")
    warm_env.pop("PYTHONDONTWRITEBYTECODE", None)
    warm_code = ("import importlib\n"
                 "for name in ('argparse', 'json', 'subprocess', 'ast', 'xml.etree.ElementTree', 'docx', 'PIL.Image', 'yaml'):\n"
                 "    try: importlib.import_module(name)\n"
                 "    except ImportError: print(name + ': unavailable')\n")
    with (output / "cache-warmup.stdout.log").open("xb") as out, (output / "cache-warmup.stderr.log").open("xb") as err:
        try:
            warm_exit = subprocess.run([sys.executable, "-c", warm_code], cwd=tools, env=warm_env,
                                       stdout=out, stderr=err, timeout=30).returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            warm_exit = type(exc).__name__
    summary = {"platform": platform.platform(), "machine": platform.machine(),
               "python": sys.version, "python_executable": sys.executable,
               "root": str(root), "offline_docker_guard": True,
               "pycache_prefix": env["PYTHONPYCACHEPREFIX"], "cache_warmup_exit": warm_exit,
               "selftest_progress": True, "checks": []}
    failed = False
    for name in selected:
        script = root / catalog[name]
        row = {"id": name, "command": [sys.executable, str(script)],
               "script_sha256": hashlib.sha256(script.read_bytes()).hexdigest() if script.is_file() else None,
               "status": "not_run", "exit_code": None, "seconds": 0.0}
        if not failed or keep_going:
            print(f"{name}: started", flush=True)
            stdout, stderr = output / (name + ".stdout.log"), output / (name + ".stderr.log")
            started = time.monotonic()
            with stdout.open("xb") as out, stderr.open("xb") as err:
                try:
                    child = subprocess.Popen(row["command"], cwd=root, env=env, stdout=out, stderr=err,
                                             start_new_session=True)
                    try:
                        row["exit_code"] = child.wait(timeout=timeout)
                        row["status"] = "passed" if child.returncode == 0 else "failed"
                    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                        row["status"] = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "interrupted"
                        if row["status"] == "interrupted":
                            keep_going = False
                        os.killpg(child.pid, signal.SIGTERM)
                        try:
                            row["exit_code"] = child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(child.pid, signal.SIGKILL)
                            row["exit_code"] = child.wait()
                except OSError as exc:
                    row.update(status="error", error_type=type(exc).__name__)
            row.update(seconds=time.monotonic() - started, stdout=stdout.name, stderr=stderr.name,
                       stdout_sha256=hashlib.sha256(stdout.read_bytes()).hexdigest(),
                       stderr_sha256=hashlib.sha256(stderr.read_bytes()).hexdigest())
            failed |= row["status"] != "passed"
        summary["checks"].append(row)
        summary["exit_code"] = int(failed)
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(f"{name}: {row['status']} (exit={row['exit_code']})", flush=True)
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List suite IDs without executing tests")
    parser.add_argument("--check", action="append", choices=CHECKS, help="Select a suite; repeat to select several")
    parser.add_argument("--output-dir", type=Path, help="New directory for logs and summary.json")
    parser.add_argument("--keep-going", action="store_true", help="Continue other selected suites after a failure")
    parser.add_argument("--timeout-seconds", type=float, default=5400, help="Per-suite timeout (default: 5400)")
    args = parser.parse_args()
    if args.list:
        print(json.dumps(CHECKS, indent=2))
        return 0
    if args.output_dir is None:
        parser.error("--output-dir is required")
    if not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be finite and positive")
    selected = list(dict.fromkeys(args.check or CHECKS))
    def interrupted(signum, frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        return run_checks(Path(__file__).resolve().parent.parent, CHECKS, selected,
                          args.output_dir, args.keep_going, args.timeout_seconds)
    except FileExistsError:
        parser.error("output directory already exists; choose a new directory")


if __name__ == "__main__":
    raise SystemExit(main())
