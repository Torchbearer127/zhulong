# Regression Checks

The existing full aggregate remains available:

```bash
python3 scripts/selftest_plugin.py
```

The thin runner adds selectable suites and saved results without changing that
aggregate's internal assertions or failure behavior:

```bash
python3 scripts/run_regression.py --list
python3 scripts/run_regression.py --check disposition-ids --output-dir /tmp/zhulong-single
python3 scripts/run_regression.py --keep-going --output-dir /tmp/zhulong-full
```

Choose a new output directory outside the source tree for each attempt; existing
directories are refused.
Without `--check`, all four suites run serially: runner tests, disposition IDs,
source-path semantics, and the existing plugin aggregate. The aggregate includes
its existing temporary Claude/Codex installed-layout checks. These two additional
standalone suites are not retroactively claimed to be part of the old command.

`--keep-going` continues other selected suites after a failure. It does not make
the aggregate continue its internal checks after its first failure. Without the
flag, remaining suites are `not_run`. Any failure, timeout or execution error
returns nonzero. `--timeout-seconds` sets a per-suite limit (default 5400 seconds).
On timeout, only that runner-owned child process group is terminated.
Cancellation during a suite records `interrupted`, terminates its child group,
and leaves remaining suites `not_run`, even with `--keep-going`.

`summary.json` records platform, Python, suite command and script digest, actual
exit code, status, duration, and stdout/stderr file names and digests. A Git HEAD
alone would not identify dirty input bytes; the script digests are not a complete
source-tree provenance proof. Logs and a reusable Python bytecode cache stay in
the output root. A separate, at-most-30-second preparation step warms stable
dependencies there; actual suites retain disabled bytecode writes so edited test
fixtures cannot acquire stale timestamp caches. The aggregate's shared command
helper preserves the selected prefix and its existing bytecode-write prohibition. Preparation
diagnostics are saved separately; they do not attest dependency availability or
suite success. Commands that explicitly isolate
Python or override their environment may not inherit it. A hard kill may leave a partial summary
from the last completed suite, even with `exit_code: 0`; use the runner's process
exit status and expected suite coverage, not the summary alone, to judge completion.
The runner enables unbuffered Python output and `ZHULONG_SELFTEST_PROGRESS=1`.
The aggregate logs exercise and shared-helper command starts, exits and durations;
nested selftest output is relayed as it arrives. Ordinary CLI output remains
captured for assertions. These progress lines are diagnostics, not pass evidence.
For the original aggregate entry, the same logs can be enabled with
`ZHULONG_SELFTEST_PROGRESS=1 PYTHONUNBUFFERED=1 python3 scripts/selftest_plugin.py`.
The 5400-second suite limit is unchanged and includes the aggregate's temporary
installed-layout checks, not a separate allowance for each layout.
The runner places Docker-denial shims first on PATH and supplies an unavailable
Docker socket. Tests may install their own controlled substitutes. This is an
offline test convention, not an OS network sandbox or real Docker acceptance.

## CI Baseline

The `Regression Baseline` GitHub Actions workflow initially supports manual
dispatch with `focused` or `full`, on Ubuntu 24.04 and macOS 15. Focused runs the
three short standalone suites; full also runs the existing aggregate. Both use
the same commands and result format, not duplicate test implementations.

The workflow installs pinned test dependencies and preserves logs for 14 days,
including failed suite logs. Environment setup failures remain visible in the
job log even if no suite summary was created. No repository write permission,
secrets or real Docker workload is needed. Actions are pinned to commit IDs.

Publishing this YAML is not evidence that hosted CI has passed. First collect
both hosts' full timing and failure records; only then choose PR/scheduled
triggers and an appropriate fast/full split. Triggering hosted runs requires
maintainer authorization. See the [release checklist](RELEASE_CHECKLIST.md).
