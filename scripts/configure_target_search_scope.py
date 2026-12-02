#!/usr/bin/env python3
"""Keep generated audit workspaces out of a target's default source search.

This helper deliberately changes only repository-local ignore metadata.  It
does not edit tracked files, HEAD, or a parent repository's Git metadata.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


WORKSPACE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
GIT_ENV_KEYS = {
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_WORK_TREE",
}
MANAGED_PREFIX = b"# >>> zhulong generated workspace ignore: "
MANAGED_END = b"# <<< zhulong generated workspace ignore"


class ScopeError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def fail(code: str, message: str) -> None:
    raise ScopeError(code, message)


def lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def require_real_directory(path: Path, *, field: str) -> None:
    info = lstat_or_none(path)
    if info is None:
        fail("MISSING_DIRECTORY", f"{field} does not exist")
    if stat.S_ISLNK(info.st_mode):
        fail("UNSAFE_SYMLINK", f"{field} must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        fail("UNSAFE_TYPE", f"{field} must be a directory")


def canonical_target(raw: str) -> Path:
    if not raw.strip():
        fail("INVALID_TARGET", "target directory is required")
    candidate = Path(raw).expanduser()
    info = lstat_or_none(candidate)
    if info is None:
        fail("MISSING_TARGET", "target directory does not exist")
    if stat.S_ISLNK(info.st_mode):
        fail("UNSAFE_SYMLINK", "target directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        fail("UNSAFE_TYPE", "target directory must be a directory")
    target = candidate.resolve(strict=True)
    require_real_directory(target, field="target directory")
    return target


def validate_workspace_name(name: str) -> str:
    if not name or len(name) > 128 or name in {".", ".."}:
        fail("INVALID_WORKSPACE_NAME", "workspace name must be one stable ASCII component")
    if name.startswith(".") or not WORKSPACE_NAME_RE.fullmatch(name):
        fail("INVALID_WORKSPACE_NAME", "workspace name must be one stable ASCII component")
    return name


def git_environment() -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("GIT_CONFIG_"):
            env.pop(key, None)
    for key in GIT_ENV_KEYS:
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def run_git(target: Path, args: list[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(target), *args],
            env=git_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, ""
    output = completed.stdout.strip()
    if "\n" in output or "\r" in output:
        fail("GIT_OUTPUT_UNSAFE", "Git returned a multi-line path")
    return completed.returncode, output


def validate_git_marker(target: Path) -> bool:
    """Validate a present .git marker before asking Git to resolve it."""

    marker = target / ".git"
    info = lstat_or_none(marker)
    if info is None:
        return False
    if stat.S_ISLNK(info.st_mode):
        fail("UNSAFE_GIT_MARKER", ".git must not be a symlink")
    if stat.S_ISDIR(info.st_mode):
        return True
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        fail("UNSAFE_GIT_MARKER", ".git must be a regular directory or worktree file")
    try:
        raw = marker.read_bytes()
    except OSError as exc:
        fail("GIT_MARKER_READ_FAILED", f"cannot read .git worktree marker: {exc}")
    if len(raw) > 16 * 1024 or b"\x00" in raw:
        fail("UNSAFE_GIT_MARKER", ".git worktree marker is not a safe text file")
    first_line = raw.splitlines()[0].decode("utf-8", errors="strict") if raw.splitlines() else ""
    if not first_line.startswith("gitdir:") or not first_line[len("gitdir:") :].strip():
        fail("UNSAFE_GIT_MARKER", ".git worktree marker has no gitdir entry")
    marker_target = Path(first_line[len("gitdir:") :].strip())
    if not marker_target.is_absolute():
        marker_target = target / marker_target
    marker_target = Path(os.path.normpath(os.path.abspath(str(marker_target))))
    validate_path_chain(marker_target, allow_missing_leaf=False)
    return True


def resolve_git_path(raw: str, target: Path) -> Path:
    if not raw:
        fail("GIT_PATH_UNAVAILABLE", "Git did not return a metadata path")
    path = Path(raw)
    if not path.is_absolute():
        path = target / path
    try:
        return path.resolve(strict=False)
    except OSError as exc:
        fail("GIT_PATH_UNSAFE", f"Git metadata path cannot be resolved: {exc}")


def validate_declared_git_path(raw: str, target: Path, *, allow_missing_leaf: bool) -> None:
    """Inspect Git's lexical path before resolution can hide a symlink."""

    declared = Path(raw)
    if not declared.is_absolute():
        declared = target / declared
    lexical = Path(os.path.normpath(os.path.abspath(str(declared))))
    validate_path_chain(lexical, allow_missing_leaf=allow_missing_leaf)


def path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_path_chain(path: Path, *, allow_missing_leaf: bool) -> None:
    """Reject symlink/non-directory components in a resolved metadata path."""

    current = Path(path.anchor)
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current /= part
        info = lstat_or_none(current)
        if info is None:
            if allow_missing_leaf and index == len(parts) - 1:
                return
            fail("MISSING_METADATA_PARENT", "metadata parent directory is missing")
        if stat.S_ISLNK(info.st_mode):
            fail("UNSAFE_METADATA_SYMLINK", "metadata path contains a symlink")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            fail("UNSAFE_METADATA_PARENT", "metadata path parent is not a directory")


def detect_target_kind(target: Path) -> tuple[str, Path | None]:
    has_git_marker = validate_git_marker(target)
    inside_code, inside = run_git(target, ["rev-parse", "--is-inside-work-tree"])
    top_code, top_raw = run_git(target, ["rev-parse", "--show-toplevel"])
    if inside_code != 0 or top_code != 0 or inside != "true":
        if has_git_marker:
            fail("GIT_METADATA_INVALID", "target has .git metadata but Git cannot resolve a work tree")
        return "non-git", None
    top = resolve_git_path(top_raw, target)
    if top != target:
        # A directory below an outer repository is not itself a Git target.
        return "non-git-parent", None
    if not has_git_marker:
        fail("GIT_MARKER_MISSING", "Git resolved the target root without a local .git marker")
    git_dir_code, git_dir_raw = run_git(target, ["rev-parse", "--git-dir"])
    common_code, common_raw = run_git(target, ["rev-parse", "--git-common-dir"])
    info_code, info_raw = run_git(target, ["rev-parse", "--git-path", "info/exclude"])
    if git_dir_code != 0 or common_code != 0 or info_code != 0:
        fail("GIT_METADATA_INVALID", "Git metadata paths could not be resolved")
    git_dir = resolve_git_path(git_dir_raw, target)
    common_dir = resolve_git_path(common_raw, target)
    info_path = resolve_git_path(info_raw, target)
    validate_declared_git_path(git_dir_raw, target, allow_missing_leaf=False)
    validate_declared_git_path(common_raw, target, allow_missing_leaf=False)
    validate_declared_git_path(info_raw, target, allow_missing_leaf=True)
    require_real_directory(git_dir, field="Git directory")
    require_real_directory(common_dir, field="Git common directory")
    validate_path_chain(common_dir, allow_missing_leaf=False)
    validate_path_chain(info_path.parent, allow_missing_leaf=False)
    if not path_is_within(info_path.parent, common_dir):
        fail("GIT_INFO_PATH_UNSAFE", "Git info/exclude is outside the common Git directory")
    if not path_is_within(info_path, common_dir):
        fail("GIT_INFO_PATH_UNSAFE", "Git info/exclude is outside the common Git directory")
    return "git", info_path


def tracked_by_parent(target: Path, ignore_path: Path, parent_root: Path) -> bool:
    try:
        relative = ignore_path.relative_to(parent_root).as_posix()
    except ValueError:
        return False
    code, _ = run_git(parent_root, ["ls-files", "--error-unmatch", "--", relative])
    return code == 0


def read_existing(path: Path) -> tuple[bytes, int, bool]:
    info = lstat_or_none(path)
    if info is None:
        return b"", 0o644, False
    if stat.S_ISLNK(info.st_mode):
        fail("UNSAFE_IGNORE_SYMLINK", "ignore file must not be a symlink")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        fail("UNSAFE_IGNORE_FILE", "ignore file must be an unshared regular file")
    try:
        content = path.read_bytes()
    except OSError as exc:
        fail("IGNORE_READ_FAILED", f"cannot read ignore file: {exc}")
    if b"\x00" in content:
        fail("UNSAFE_IGNORE_FILE", "ignore file contains NUL bytes")
    return content, stat.S_IMODE(info.st_mode), True


def normalized_lines(content: bytes) -> set[bytes]:
    return {line.rstrip(b"\r\n") for line in content.splitlines()}


def managed_block(name: str, missing_rules: list[bytes]) -> bytes:
    prefix = MANAGED_PREFIX + name.encode("ascii") + b"\n"
    body = b"".join(rule + b"\n" for rule in missing_rules)
    return prefix + body + MANAGED_END + b"\n"


def update_ignore(path: Path, workspace_name: str) -> bool:
    parent = path.parent
    require_real_directory(parent, field="ignore parent directory")
    validate_path_chain(parent, allow_missing_leaf=False)
    directory_fd = os.open(str(parent), os.O_RDONLY)
    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX)
        content, mode, existed = read_existing(path)
        present = normalized_lines(content)
        required_rules = [b"/" + workspace_name.encode("ascii") + b"/", b"/.asr-latest-workspace"]
        missing = [rule for rule in required_rules if rule not in present]
        marker = MANAGED_PREFIX + workspace_name.encode("ascii")
        if not missing:
            return False
        if marker in content.splitlines():
            fail("INCOMPLETE_MANAGED_BLOCK", "existing Zhulong ignore block is incomplete")
        suffix = b"" if not content or content.endswith((b"\n", b"\r")) else b"\n"
        new_content = content + suffix + managed_block(workspace_name, missing)
        # Re-read before replacement so a non-cooperating writer's update is
        # never silently overwritten. The directory lock covers cooperating
        # Zhulong processes; this content check covers ordinary user edits.
        current_content, current_mode, current_exists = read_existing(path)
        if (current_content, current_mode, current_exists) != (content, mode, existed):
            fail("IGNORE_RACE", "ignore file changed during update")
        temporary_fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.zhulong-", dir=str(parent))
        temporary_path: Path | None = Path(temporary_name)
        try:
            os.fchmod(temporary_fd, mode if existed else 0o644)
            written = 0
            payload = new_content
            while written < len(payload):
                written += os.write(temporary_fd, payload[written:])
            os.fsync(temporary_fd)
            os.close(temporary_fd)
            temporary_fd = -1
            os.replace(temporary_path, path)
            temporary_path = None
            os.fsync(directory_fd)
        finally:
            if temporary_fd >= 0:
                os.close(temporary_fd)
            if temporary_path is not None:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass
        return True
    finally:
        fcntl.flock(directory_fd, fcntl.LOCK_UN)
        os.close(directory_fd)


def configure(target: Path, workspace_name: str) -> dict[str, object]:
    kind, git_ignore = detect_target_kind(target)
    if kind == "git":
        assert git_ignore is not None
        changed = update_ignore(git_ignore, workspace_name)
        ignore_path = git_ignore
    else:
        ignore_path = target / ".ignore"
        outer_root = None
        if kind == "non-git-parent":
            code, top_raw = run_git(target, ["rev-parse", "--show-toplevel"])
            if code == 0 and top_raw:
                outer_root = resolve_git_path(top_raw, target)
                if tracked_by_parent(target, ignore_path, outer_root):
                    fail("TRACKED_IGNORE_FILE", "target .ignore is tracked by an outer repository")
        changed = update_ignore(ignore_path, workspace_name)
    return {
        "target_repo": str(target),
        "workspace_name": workspace_name,
        "scope_kind": kind,
        "ignore_path": str(ignore_path),
        "changed": changed,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--workspace-name", required=True)
    parser.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        target = canonical_target(args.target_dir)
        workspace_name = validate_workspace_name(args.workspace_name)
        result = configure(target, workspace_name)
    except ScopeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}, ensure_ascii=False))
        else:
            print(f"target search scope failed: {exc.code}: {exc.message}", file=sys.stderr)
        return 2
    except (OSError, ValueError, UnicodeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": "IO_ERROR", "message": str(exc)}, ensure_ascii=False))
        else:
            print(f"target search scope failed: IO_ERROR: {exc}", file=sys.stderr)
        return 1
    result["ok"] = True
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        state = "updated" if result["changed"] else "already configured"
        print(f"target search scope {state}: {result['scope_kind']} ({result['ignore_path']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
