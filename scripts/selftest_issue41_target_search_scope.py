#!/usr/bin/env python3
"""Deterministic Issue 41 workspace search-scope selftest."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "configure_target_search_scope.py"


def run(command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged.update(env)
    return subprocess.run(command, cwd=cwd, env=merged, capture_output=True, text=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAILED: {message}")


def init_repo(path: Path, filename: str = "src/app.py") -> None:
    path.mkdir()
    require(run(["git", "init", "-q", str(path)]).returncode == 0, "git init failed")
    source = path / filename
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("print('target')\n", encoding="utf-8")
    require(run(["git", "-C", str(path), "add", filename]).returncode == 0, "git add failed")
    require(
        run(
            [
                "git",
                "-C",
                str(path),
                "-c",
                "user.email=issue41@example.invalid",
                "-c",
                "user.name=Issue41",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            ]
        ).returncode
        == 0,
        "git commit failed",
    )


def invoke(target: Path, workspace_name: str, *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return run(
        [
            "python3",
            "-B",
            str(HELPER),
            "--target-dir",
            str(target),
            "--workspace-name",
            workspace_name,
            "--json",
        ],
        env=env,
    )


def rg_files(target: Path) -> list[str]:
    result = run(["rg", "--files"], cwd=target)
    require(result.returncode == 0, f"rg --files failed: {result.stderr.strip()}")
    return sorted(line for line in result.stdout.splitlines() if line)


def test_helper_matrix(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    repo = root / "repo"
    init_repo(repo)
    nested_source = repo / "src" / "security-research-test" / "nested.py"
    nested_source.parent.mkdir(parents=True)
    nested_source.write_text("nested source\n", encoding="utf-8")
    require(run(["git", "-C", str(repo), "add", "src/security-research-test/nested.py"]).returncode == 0, "nested source add failed")
    require(
        run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.email=issue41@example.invalid",
                "-c",
                "user.name=Issue41",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "nested-source",
            ]
        ).returncode
        == 0,
        "nested source commit failed",
    )
    exclude = repo / ".git" / "info" / "exclude"
    exclude.write_bytes(b"# operator rule\ncache/\n")
    (repo / "security-research-test/src/copy.py").parent.mkdir(parents=True)
    (repo / "security-research-test/src/copy.py").write_text("workspace\n", encoding="utf-8")
    (repo / ".asr-latest-workspace").write_text("security-research-test\n", encoding="utf-8")
    first = invoke(repo, "security-research-test")
    require(first.returncode == 0, first.stdout + first.stderr)
    before_repeat = exclude.read_bytes()
    second = invoke(repo, "security-research-test")
    require(second.returncode == 0 and '"changed": false' in second.stdout, "Git repeat was not idempotent")
    require(exclude.read_bytes() == before_repeat, "Git exclude changed on repeat")
    require(run(["git", "-C", str(repo), "status", "--short"]).stdout == "", "Git status is dirty")
    require(
        rg_files(repo) == ["src/app.py", "src/security-research-test/nested.py"],
        "Git rg hid a nested same-name source or leaked generated files",
    )
    require(exclude.read_bytes().startswith(b"# operator rule\ncache/\n"), "user Git rules changed")

    base = root / "base"
    init_repo(base, "main.py")
    worktree = root / "worktree"
    wt_add = run(["git", "-C", str(base), "worktree", "add", "-q", str(worktree)])
    require(wt_add.returncode == 0, wt_add.stderr)
    (worktree / "security-research-worktree/src/copy.py").parent.mkdir(parents=True)
    (worktree / ".asr-latest-workspace").write_text("security-research-worktree\n", encoding="utf-8")
    wt_result = invoke(worktree, "security-research-worktree")
    require(wt_result.returncode == 0 and '"scope_kind": "git"' in wt_result.stdout, "linked worktree failed")
    require(
        b"security-research-worktree/\n" in (base / ".git" / "info" / "exclude").read_bytes(),
        "linked worktree did not use common info/exclude",
    )

    nongit = root / "nongit"
    nongit.mkdir()
    (nongit / "src/app.py").parent.mkdir()
    (nongit / "src/app.py").write_text("source\n", encoding="utf-8")
    (nongit / ".ignore").write_bytes(b"# operator rule\ncache/\n")
    (nongit / "security-research-nongit/src/copy.py").parent.mkdir(parents=True)
    (nongit / ".asr-latest-workspace").write_text("security-research-nongit\n", encoding="utf-8")
    nongit_result = invoke(nongit, "security-research-nongit")
    require(nongit_result.returncode == 0 and '"scope_kind": "non-git"' in nongit_result.stdout, "non-Git target failed")
    require(rg_files(nongit) == ["src/app.py"], "non-Git rg leaked generated files")
    require((nongit / ".ignore").read_bytes().startswith(b"# operator rule\ncache/\n"), "user .ignore rules changed")

    outer = root / "outer"
    init_repo(outer, "outer.txt")
    nested = outer / "nested"
    nested.mkdir()
    (nested / "src/app.py").parent.mkdir()
    (nested / "src/app.py").write_text("source\n", encoding="utf-8")
    (nested / "security-research-nested/src/copy.py").parent.mkdir(parents=True)
    (nested / ".asr-latest-workspace").write_text("security-research-nested\n", encoding="utf-8")
    outer_exclude = (outer / ".git" / "info" / "exclude").read_bytes()
    inherited = {
        "GIT_DIR": str(outer / ".git"),
        "GIT_WORK_TREE": str(outer),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.worktree",
        "GIT_CONFIG_VALUE_0": str(root / "wrong"),
    }
    nested_result = invoke(nested, "security-research-nested", env=inherited)
    require(nested_result.returncode == 0 and '"scope_kind": "non-git-parent"' in nested_result.stdout, "outer Git boundary failed")
    require((outer / ".git" / "info" / "exclude").read_bytes() == outer_exclude, "outer Git metadata changed")
    require(rg_files(nested) == ["src/app.py"], "nested rg leaked generated files")

    unsafe = root / "unsafe"
    init_repo(unsafe)
    outside = root / "outside-exclude"
    outside.write_text("do not touch\n", encoding="utf-8")
    (unsafe / ".git" / "info" / "exclude").unlink()
    (unsafe / ".git" / "info" / "exclude").symlink_to(outside)
    unsafe_result = invoke(unsafe, "security-research-unsafe")
    require(unsafe_result.returncode == 2 and "UNSAFE_METADATA_SYMLINK" in unsafe_result.stdout, "unsafe symlink was accepted")
    require(outside.read_text(encoding="utf-8") == "do not touch\n", "symlink target changed")


def test_startup(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    repo = root / "startup-repo"
    init_repo(repo)
    workspace_name = "security-research-start"
    fakebin = root / "fakebin"
    fakebin.mkdir()
    docker_log = root / "docker.log"
    docker = fakebin / "docker"
    docker.write_text(
        "#!/bin/sh\nprintf 'docker-stub-called\\n' >> \"$ZHULONG_DOCKER_LOG\"\nexit 1\n",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    env = {"PATH": str(fakebin) + os.pathsep + os.environ.get("PATH", ""), "ZHULONG_DOCKER_LOG": str(docker_log)}
    bootstrap = run(
        [
            "bash",
            str(ROOT / "scripts" / "bootstrap_verification_workspace.sh"),
            "--target-dir",
            str(repo),
            "--workspace-name",
            workspace_name,
        ],
        env=env,
    )
    require(bootstrap.returncode == 0, bootstrap.stdout + bootstrap.stderr)
    workspace = repo / workspace_name
    require((workspace / "bin" / "configure-target-search-scope.py").is_file(), "bootstrap omitted helper")
    require((workspace / "scripts" / "configure-target-search-scope.py").is_file(), "bootstrap omitted adapter")
    require(run(["git", "-C", str(repo), "status", "--short"]).stdout == "", "bootstrap left dirty Git status")
    require(rg_files(repo) == ["src/app.py"], "bootstrap left generated files in rg")

    refresh = run(
        ["bash", str(ROOT / "scripts" / "refresh_workspace_helpers.sh"), "--workspace", str(workspace)],
        env={**env, "SKILL_DIR": str(ROOT)},
    )
    require(refresh.returncode == 0, refresh.stdout + refresh.stderr)
    start = run(
        [
            "bash",
            str(ROOT / "scripts" / "asr_start.sh"),
            "--repo-root",
            str(repo),
            "--workspace-name",
            workspace_name,
            "--skip-plan",
            "--json",
        ],
        env=env,
    )
    require(start.returncode == 0, start.stdout + start.stderr)
    require(run(["git", "-C", str(repo), "status", "--short"]).stdout == "", "repeat startup left dirty Git status")
    require(rg_files(repo) == ["src/app.py"], "repeat startup leaked generated files")
    require(docker_log.exists() and docker_log.read_text(encoding="utf-8").count("docker-stub-called") >= 1, "startup did not use the deterministic Docker stub")


def main() -> int:
    require(HELPER.is_file(), "helper is missing")
    require(shutil.which("git") is not None, "git is required for Issue 41 selftest")
    require(shutil.which("rg") is not None, "rg is required for Issue 41 selftest")
    with tempfile.TemporaryDirectory(prefix="zhulong-issue41-") as raw:
        root = Path(raw)
        test_helper_matrix(root / "matrix")
        test_startup(root / "startup")
    print("Issue 41 target-search-scope selftest: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
