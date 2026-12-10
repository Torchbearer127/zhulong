# Usage Guide

This page explains how to start Zhulong and which prompt to use. It is written
for operators who want to run an authorized code audit, not for plugin
maintainers.

## Choose A Start Mode

| Situation | Recommended mode |
| --- | --- |
| You use a local AI coding agent that can load the Zhulong skill | Use the short agent prompt below. |
| You want to prepare a repository from the terminal first | Use `scripts/zhulong_audit.sh`. |
| You are testing Zhulong on several repositories before a release | Use the trial-run prompt below. |
| You already have a cloned repository | Use either the local-repository prompt or `--repo-root`. |

## Standard Agent Prompt

Use this when you want Zhulong to audit a repository through your local agent:

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this repository:
https://github.com/owner/repo

Output language: en-US.
```

For Simplified Chinese output:

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this repository:
https://github.com/owner/repo

Output language: zh-CN.
```

For an existing local checkout:

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this local repository:
/path/to/repo

Output language: en-US.
```

## Output Language

Use an explicit locale-style value in the prompt:

| Value | Use when |
| --- | --- |
| `en-US` | You want English workspace summaries, confirmed vulnerability reports, reproduction notes, and handoff files. |
| `zh-CN` | You want Simplified Chinese workspace summaries, confirmed vulnerability reports, reproduction notes, and handoff files. |

The terminal launcher exposes the same choice through `--output-language` and
`--summary-language`. Keep them the same unless you have a specific reason to
separate final reports from short summaries.

## Trial-Run Prompt

Use this when you are evaluating Zhulong on a real project and want a careful
audit run without pressure to produce a confirmed vulnerability:

```text
Please use the zhulong skill to perform an end-to-end trial security-focused code audit on this repository:
https://github.com/owner/repo

Output language: en-US.
Preferences:
- Treat this as a product validation run, not a quota-driven bug hunt.
- Do not force a confirmed finding; "no confirmed vulnerabilities" is acceptable when Docker evidence does not support any candidate.
- Record confirmed findings, false positives, unverified leads, non-security defects, hardening notes, Docker blockers, and usability issues in the generated workspace files.
- Keep playbooks and checklists as starting points. If this repository has project-specific frameworks, data flows, sinks, or deployment assumptions, document them in the audit workspace.
- At the end, summarize what was confirmed, what was rejected, what remains unverified, and whether the generated evidence is enough for a human reviewer to resume.
```

## Useful Prompt Preferences

Add preferences only when they help the current run:

```text
Preferences:
- Continue as a single-agent run if multi-agent runtime state is not clean.
- Focus first on XML/parser input handling and object-shape mutation bugs.
- Keep plausible but unverified issues in the audit notes instead of treating them as confirmed vulnerabilities.
```

Avoid copying a long policy checklist into every prompt. Zhulong already carries
its repeatable safety and reporting rules in the installed skill, reference
docs, and automated checks.

## Codex Support

The Codex skill layout contract is documented in
[`CODEX_SKILL_ADAPTATION.md`](CODEX_SKILL_ADAPTATION.md). Codex user-level sync
installs the same Zhulong skill runtime into `~/.agents/skills/zhulong/`:

```bash
bash scripts/sync_to_codex_skill.sh
python3 ~/.agents/skills/zhulong/scripts/selftest_plugin.py
```

This verifies the installed layout only; it does not run Codex, Docker, PoCs,
network lookups, package registries, GitHub calls, or LLM calls.

In a source checkout, repository-root `AGENTS.md` may point Codex to `$zhulong`,
while installed skill behavior remains owned by `SKILL.md`.

## DeepSeek Harness

The tested dsh setup discovers Zhulong from the shared agent skill directory.
Start dsh using your configured entry point, then ask it to use the installed
`zhulong` skill for the target repository. For example:

```text
Use the installed zhulong skill to audit this local repository:
/path/to/repo

Output language: en-US.
```

This is not a dsh-specific command syntax; the active dsh configuration must
enable skill discovery and invocation. Check which source was loaded when
same-name skills may exist in more than one configured directory.
The reviewed headless configuration had no per-command or per-path allowlist.
Skill instructions do not enforce tool permissions. Run only within the
explicitly authorized target and scope, and review consequential tool actions
and results. If a permission check rejects an operation, stop that operation;
do not route around the rejection. If Docker is unavailable or rejected,
preserve the workspace and pause verification; never run a PoC on the host. See
[`DSH_SKILL_ADAPTATION.md`](DSH_SKILL_ADAPTATION.md) for the tested scope,
source checks, and recovery limits.

## Manual Terminal Startup

The agent prompt is the normal path. The terminal launcher is useful when you
want to clone or prepare the repository first, or when you want a machine-readable
startup summary.

Default output shows workspace paths, Docker/runtime status, and one next-step
block derived from the existing handoff and `next-actions.json`. Use `--verbose`
for tooling detection and toolchain plan details, or `--json` for the unchanged
machine-readable summary. Errors remain visible, including helper diagnostics
written to stdout (forwarded to stderr by the launcher on failure). Direct
`bootstrap_verification_workspace.sh --verbose` also shows per-file write/preserve
details; direct bootstrap and local prepare keep their failure diagnostics.
If advice cannot be derived, startup displays `guidance unavailable` and keeps
the diagnostics without changing authority gates or the existing startup exit semantics.
In Claude Code host mode, `--verbose` or `--prompt-runtime-pid-review` shows
any current-session teammate PIDs found by the OMC check. Those processes must not be terminated as stale
residue; PID review does not signal processes.

Start from a remote repository:

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo
```

Start from `owner/repo` shorthand:

```bash
bash scripts/zhulong_audit.sh --source owner/repo
```

Start from an existing local checkout:

```bash
bash scripts/zhulong_audit.sh --repo-root /path/to/repo
```

Use a specific branch or tag:

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo --ref main
```

Emit startup information as JSON:

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo --json
```

Show suspicious multi-agent worker processes for manual review:

```bash
bash scripts/zhulong_audit.sh --repo-root /path/to/repo --host claude-code --prompt-runtime-pid-review
```

This option only prints review information. It does not clean up or terminate
processes.

## Launcher Options

| Option | Use When | Notes |
| --- | --- | --- |
| `--source VALUE` | Starting from a URL, local path, or `owner/repo` shorthand. | Use either `--source` or `--repo-root`, not both. |
| `--repo-root DIR` | Starting from an already cloned repository. | Use either `--source` or `--repo-root`, not both. |
| `--host HOST` | Select `claude-code`, `codex`, `dsh`, or `generic`. | Overrides `ZHULONG_HOST`; the default and unknown values resolve to `generic`. Only `claude-code` runs the read-only OMC check. |
| `--workspace-root DIR` | You want remote clones placed under a specific directory. | Defaults to the current directory. |
| `--workspace-name NAME` | You want a fixed audit workspace name. | Otherwise Zhulong creates `security-research-YYYYMMDD-HHMMSS`. |
| `--output-language LANG` | You want report artifacts in `zh-CN` or `en-US`. | Use explicit locale values, not free-form language names. |
| `--summary-language LANG` | You want summaries in `zh-CN` or `en-US`. | Usually the same as `--output-language`. |
| `--ref REF` | You need a specific branch or tag. | Applies to remote sources. |
| `--force` | You need to recreate safe conflicting files during setup. | Do not use it to hide Docker residue or overwrite evidence. |
| `--skip-plan` | You are debugging startup and want to skip tool planning. | Normal audit runs should not need it. |
| `--verbose` | You need tooling detection and toolchain plan details. | JSON output takes precedence. |
| `--prompt-runtime-pid-review` | You want a visible terminal reminder about suspicious multi-agent worker processes. | Review-only; no process cleanup. |
| `--json` | You want machine-readable startup output. | Useful for wrappers or scripts. |
| `--print-skill-root` | You want to inspect the resolved source or installed skill root. | Safe diagnostic; does not start an audit. |
| `-h`, `--help` | You want the built-in help text. | Prints launcher usage. |

## What Happens After Startup

Zhulong creates a timestamped audit workspace inside the target repository:

```text
<repo>/security-research-YYYYMMDD-HHMMSS/
```

The workspace stores candidate findings, false positives, unverified leads,
handoff notes, Docker status, runtime status, evidence, and confirmed
vulnerability packages if any are confirmed.

### Default Source Search Scope

For a target that is itself a Git work-tree, startup keeps the audit workspace
inside the target repository and configures its local search scope so generated
workspace files do not appear in that Git root's default `git status --short`
or `rg --files` view. Zhulong adds exact rules for the current workspace and
`.asr-latest-workspace` to the repository-private `.git/info/exclude`; it does
not edit `.gitignore`, tracked source, `HEAD`, or existing user rules. A linked
worktree uses its resolved common Git metadata, so the rule also applies to
other worktrees using that common metadata; a root directory with the same
workspace name is ignored there as well. For a non-Git target, Zhulong writes
the same rules to a target-local `.ignore`, which `rg --files` reads. A
directory below an outer Git repository is treated as non-Git for this
purpose: only the child directory's `.ignore` is considered, and outer Git
metadata is not changed. In that case, the outer repository's own
`git status --short` may still show the new workspace directory,
`.asr-latest-workspace`, and the child `.ignore`; no clean Git-status guarantee
is made.

If the helper cannot safely configure the target-local search scope, bootstrap,
refresh, or startup exits non-zero. Workspace creation may already be partial;
this does not mean the search scope was cleaned. Zhulong does not remove an
existing or user workspace and does not follow unsafe metadata to force
cleanup. Correct the target-local configuration, then reuse or refresh the
workspace.
This behavior is verified for the default Git and ripgrep views; external
scanners may use different ignore semantics and are not assumed to follow it.

If Docker is unavailable or the verification environment is unsafe, Zhulong
should record the blocker and pause verification instead of running proof-of-
concept commands directly on the host.

## Advanced Resume Commands

Most users do not need these commands directly, but they are useful when
resuming or debugging an audit workspace:

```bash
bash <audit-workspace>/bin/run-initial-probes.sh --repo-root /path/to/repo
bash <audit-workspace>/bin/check-docker-gate.sh --repo-root /path/to/repo
python3 <audit-workspace>/bin/render-handoff-summary.py --workspace-dir <audit-workspace> --repo-root /path/to/repo
```

## Template Location

The short prompt template lives at:

```text
assets/references/claude-code-invocation-template.md
```

The sync script does not copy it outside the package by default. If you want a
convenience copy, opt in explicitly:

```bash
bash scripts/sync_to_claude_skill.sh --prompt-template-output ./claude-code-zhulong-prompt-template.md
```
