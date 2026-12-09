# Confirmed Vulnerability DOCX Format

Write only for vulnerabilities that were reproduced successfully inside Docker.

## Core Goal

The report must let a human reviewer do two things without reading the chat transcript:

- accurately locate the vulnerable code context
- reproduce the environment setup and vulnerability verification step by step

If either goal is not met, the report is incomplete.

## Claude Code DOCX Editing Rule

Inside Claude Code, use a split workflow:

- `scripts/render_confirmed_vuln_docx.py` remains the canonical first-pass renderer for deterministic bundle generation
- if the generated `.docx` needs targeted wording repair, reviewer-driven edits, or final polish, use Claude Code's built-in `Documents` skill on the actual bundle-root `.docx`

Do not treat these as competing systems. The renderer owns initial generation and bundle structure. The `Documents` skill owns in-place document editing quality.

## Portability Rule

The report must be portable across machines and reviewers.

- Vulnerable source-code locations should stay project-root-relative.
- Files shipped inside the per-vulnerability submission folder should be referenced with paths relative to that folder, for example `attachments/<audit-workspace>/docker/test-buffer-overread.js`.
- Do not use the operator's absolute local paths such as `/Users/...`.
- Do not embed submitter workspaces, template paths, `file://` URLs, external source checkouts, or parent-repository paths such as `submitter-workspace`, `/pkg/index.js`, or `/pkg/security-research...` in confirmed deliverables.
- Embed key reproduction file content when that content is necessary to reproduce the result.
- Output one separate attachment-directory note file in the same per-vulnerability submission folder as the `.docx`, rather than placing attachment instructions inside the Word document.
- Public issue text and public workflow notes must stay sanitized: describe the defect class, not unpublished project names, package names, vulnerability titles, bundle paths, attachment filenames, PoC commands, or payloads.

## Language

- Keep the reusable Claude Code prompt / invocation template in English.
- Choose the report output language separately.
- Default report language: Simplified Chinese (`zh-CN`).
- Optional report language: English (`en-US`).
- Do not mix Chinese and English inside the same final deliverable set unless bilingual output is explicitly requested.

## Tone

- Use concise, engineering-style prose.
- Prefer direct statements over speculation.
- Separate observed facts from impact inference.
- Optimize for reviewability rather than operator shorthand.

## Required Sections

### 1. 标题

Use:

```text
<项目名> 库存在 <漏洞名称> 漏洞报告
```

Filename recommendation:

```text
<project>_<vuln-type>_<severity-cn>漏洞报告.docx
```

### 2. 漏洞描述

Use 1-2 paragraphs covering:

- what the project or component is
- where the flaw sits
- what attacker control reaches the sink
- what security impact is confirmed

### 3. 影响版本

Use one paragraph with line breaks:

```text
影响包/项目：
影响组件：
影响版本：
仓库链接：
```

If the exact introduction version is unknown, say `至少包括 <tested-version>` and explain the boundary briefly.

### 4. 漏洞危险性评估

Use a mainstream CVSS version. Prefer CVSS 4.0; if the submission target, CNA/CNVD-style process, or reviewer template still expects the older mainstream format, use CVSS 3.1 instead. Do not use CVSS 2.0.

Use:

```text
CVSS 4.0 向量： 或 CVSS 3.1 向量：
基础评分：
等级判定：
```

Follow with one paragraph beginning with `评估依据：`.

### 5. 漏洞分析

This section must be detailed enough for a human to locate and understand the vulnerable code path.

Do not compress this section into one summary sentence. A report that only says "input reaches function X and triggers Y" is incomplete even if the PoC is real.

Start this section with the quality-gate triplet in the selected report language:

- `攻击者条件：...` / `Attacker Condition: ...`
- `服务端条件：...` / `Server Condition: ...`
- `安全影响：...` / `Security Impact: ...`

Each line must be non-empty and concrete. `攻击者条件` states who can attack,
from where, with what privilege, and what input is controllable. `服务端条件`
states the required default setting, feature flag, plugin, OS/environment, or
server configuration. `安全影响` states a confirmed CIA impact or equivalent
concrete effect such as data exposure, unauthorized modification, DoS, SSRF
internal access, or information disclosure.

Prefer this structure:

- `位置：<相对于项目根目录的文件路径:行号>`
- `入口/可控输入：...`
- `危险函数/危险操作：...`
- `触发路径：从输入到危险操作的调用或执行路径`
- `根因：...`
- `现有校验为何失效：...`

Then add a dedicated `关键代码上下文` subsection in prose or structured notes.
This subsection is mandatory for confirmed reports and must contain real code
context, not a placeholder heading. Include at least one project-relative source
path, line number or line range when available, a code snippet, and a
code-level explanation that ties the snippet to attacker-controlled input,
propagation path, dangerous operation, missing guard or validation, why adjacent
checks are insufficient or out of scope, and the verified impact boundary. If
line numbers are genuinely unavailable, say so explicitly and provide enough
location detail for a reviewer to find the code.

The `关键代码上下文` / `Key Code Context` section must be reviewer-readable code,
not a prose summary. Include compact snippets that cover the attacker-controlled
entry, important branch/condition, dangerous sink, and adjacent missing guard or
failed validation. Split long context into multiple small snippets when needed,
but do not hide the relevant logic behind repeated `// ...`, `...`, `省略`,
`omitted`, or similar abbreviation placeholders. Newly generated DOCX reports
use SimSun for Chinese and Times New Roman for Latin text and numbers, including
code. Code need not be monospaced. Compact snippets, about 8-9 pt, with tight
spacing are recommended for readability; avoid oversized blue quote/display
blocks. Font, size and quote styling are recommendations, not bundle validation
gates. These font declarations do not install or embed fonts or guarantee their
availability on the rendering machine. Content, source binding and evidence
checks still apply regardless of styling.

Add a dedicated real-world exploitability section in the report body, using a
heading such as `实际场景中的危害与利用方式` or `Real-World
Exploitability`. This section may be short, but it must concretely state:

- who the attacker is and how they can influence the relevant input or metadata
- what server-side configuration, runtime condition, feature flag, dependency
  usage, debug/logging behavior, or deployment assumption makes the path
  reachable
- how the internal effect becomes visible or security-relevant, such as logs,
  error reporting, debug pages, response data, stored state, callback traffic,
  or operator-visible artifacts
- which impact is actually verified by Docker/PoC evidence and which stronger
  impact is not claimed

If a PoC writes or directly executes attacker-controlled code, assumes attacker
control of a local source file, or points metadata directly at a secret file,
explain why the PoC is still testing the target component boundary rather than
assuming a stronger unrelated capability.

### 6. 漏洞复现

This section must be detailed enough for another engineer to repeat the setup and verification.

Do not leave this section as only `结果证据：` plus a final verdict. The report body itself must include the shortest repeatable Docker path, not only an external shell script.

Structure as:

- `1. 环境准备`
- `2. 启动目标服务`
- `3. 执行 PoC / 发送攻击载荷`
- `4. 验证结果`
- `最终判定：`

If reviewer feedback or the vulnerability class suggests stronger evidence is needed, also cover the relevant one of the following in either the report body or the bundled reproduction supplement:

- actual harm in a realistic deployment path
- a typical exploitation path
- attack-success proof
- denial-of-service proof

For each step, include as applicable:

- the project-root-relative working directory
- the Docker image, container name, or compose service name
- files created or copied during setup
- exact commands in execution order
- PoC script path
- expected success oracle
- observed result

### 7. 验证环境关键文件

When reproducibility depends on a local file such as `Dockerfile`, `docker-compose.yml`, verification script, or PoC script, embed the critical file content in the report.

## Attachment Directory Note

In addition to the DOCX, output two Markdown companions in the same per-vulnerability submission folder:

- one attachment-directory note file
- one reproduction supplement note for reviewers

Recommended layout:

```text
<docx-stem>/
├── <docx-stem>.docx
├── run-<slug>-recording.sh
├── verification-evidence.json
├── <docx-stem>_补充复现说明.md
├── <docx-stem>_附件目录说明.md
└── attachments/...
```

One directory means one vulnerability. If two confirmed findings exist, create two sibling directories under `confirmed/`; do not put both findings into one bundle-local `findings.json`.

Docker-confirmed evidence is not by itself a completed deliverable. A directory
under `confirmed/` that contains `verification-evidence.json` or `findings.json`
but lacks the report DOCX, attachment index, reproduction supplement,
`attachments/`, or bundle-root reproduction helper is a partial confirmed
bundle. Report it as `Docker-confirmed but bundle incomplete` until
`validate-all-report-bundles.py` passes.

Use `attachments/` for final delivery files. `evidence/`, `poc/`, and `docker/` can exist in the audit workspace while researching, but files that support the final report must be copied into the per-vulnerability bundle under `attachments/`.

Final bundles must not contain runtime state or source-control/cache directories such as `.omc/`, `.git/`, `node_modules/`, `.venv/`, or `__pycache__/`.

For confirmed vulnerabilities, include one bundle-root reproduction helper script such as `run-<slug>-recording.sh` or `run-<slug>-repro.sh`.
The helper must be executable, pass a static shell syntax check, and use only Docker/Docker Compose reproduction paths.
It must derive `SCRIPT_DIR`, `BUNDLE_ROOT`, `ATTACH_DIR`, and any PoC/Compose/Dockerfile paths from the script location, then either start the reproduction environment from bundle-local attachments or fail early with a clear bundle-local command such as `docker compose -f "$ATTACH_DIR/poc/docker-compose.zhulong.yml" up -d`.
If Dockerfile, Compose, PoC, or helper files are bundled under nested attachment directories such as `attachments/poc/`, the root helper must run correctly from the bundle root without requiring a manual `cd`; Compose discovery should search bundle-local attachment subdirectories and Docker/Compose examples should use bundle-local paths or execute from the owning attachment directory.
The helper must be standalone-copy friendly: Docker mounts, file reads, PoC commands, and evidence paths stay under the delivered bundle after the folder is copied to a clean temporary directory.
At the beginning of replay, before proof steps, the helper must print a highlighted target identity card containing the target software/package name and the tested or affected version.
The helper is a reviewer-facing recording artifact: before proof commands it must show target identity, code context, code-level vulnerability analysis, and real-world exploitability / verified impact-boundary screens; it must print concrete commands before execution, keep overrideable pauses, and end with a concise evidence summary/conclusion block.
The code-context screen should use bundled finding data such as `code_context` and must not depend on a parent repository checkout to show source snippets.
The helper must capture raw command stdout/stderr to a bundle-local runtime `.log` file under `attachments/evidence/`.
Generated helpers and recording automation write runtime output to `attachments/evidence/replay-runtime-output.log`; that runtime log is not a substitute for the registered proof transcript and must not overwrite it.
`attachments/evidence/replay-output.log` is the historical reviewer proof transcript path when supplied by source finding evidence. It must be copied/preserved as first-run proof and registered in `verification-evidence.json` or `attachments/reviewer-evidence-index.json`.
`bundle-build-manifest.json` records build provenance, not extra delivered evidence. New manifests keep build-only inputs under `build_inputs[]` and staging/final locations under `promotion`, each scoped as workspace-relative metadata with `delivered=false`. Its `status.static_validation` and `status.promotion` values do not prove target build, target startup, health checks, local replay, or clean-room replay; the builder writes those phases as `not_executed`. Attaching a log or matching digest does not authorize setting them to `passed`.
Placeholder text such as `Zhulong reviewer replay log placeholder`, `Run the bundle-root replay script to refresh this file`, generic `placeholder`, `待补充`, or `占位` is invalid for confirmed bundles even if the placeholder mentions a direct-impact marker.
Bundle-root helpers must be helper-closed: helper-like calls such as `run_*`, `verify_*`, `assert_*`, `show_*`, `print_*`, or `require_*` must be defined in the same script unless they are normal shell/system commands.
If the helper includes reviewer pauses, it must honor `REVIEWER_PAUSE_SHORT` and `REVIEWER_PAUSE_LONG`; reviewer automation should be able to run `REVIEWER_PAUSE_SHORT=0 REVIEWER_PAUSE_LONG=0 ./run-*.sh quick docker` without fixed sleeps.
Reviewer pauses are visual-only holds for recording readability. Service
readiness, health polling, process startup, retry, and backoff waits must use
independent settings such as `ZHULONG_READY_TIMEOUT_SECONDS`, and
quick mode must not derive functional waits from `REVIEWER_PAUSE_*` or
`PAUSE_*`.
The helper must not recursively invoke itself from the proof path; call the underlying Docker/Docker Compose proof command directly.
If a PoC uses a non-zero exit code as its expected "vulnerability confirmed" result, the root helper must normalize that expected result into script-level success evidence before printing final confirmation.
For time-based availability or performance proofs, store exact timings in fresh logs and use thresholds, ranges, order-of-magnitude wording, or latest-log references in reviewer-facing DOCX/Markdown/JSON summaries.
If it calls `docker exec`, check the target container first and print a diagnostic when it is missing.
Avoid naked `2>/dev/null` on critical Docker, curl, or token-generation commands; capture and print errors with context.
Do not rely on pre-existing database state such as `ApiToken.objects.first()` unless the helper explicitly creates or validates that state.
Every final confirmation banner must be guarded by a programmatic, fail-closed success-marker check: `grep -q`, `grep -Fq`, `jq -e`, HTTP status checks, JSON field checks, or equivalent assertions must `exit 1` on failure before printing `VULNERABILITY CONFIRMED`, `ATTACK SUCCESS`, `漏洞已确认`, or `攻击成功`.
Docker Compose files shipped under `attachments/` must be self-consistent: relative `env_file` entries and relative bind-mount sources must exist relative to the Compose file, named volumes are allowed, and absolute host paths are not allowed in final bundles.

Before promotion, the builder checks every path in the contract's `files`
declarations and `replay.root_script.path` against actual staging files. The
declared entrypoint must be a delivered bundle-root shell script. A declaration
does not create a file, and missing files are not silently omitted.

Direct Compose commands in root helpers must resolve their inputs inside the
bundle. Default Compose discovery requires a file at the bundle root; explicit
`-f` paths must name delivered files. Local build contexts and Dockerfiles must
also be present. These static checks do not prove image availability, successful
builds, or arbitrary shell-script dependency closure. Compose YAML checks require
PyYAML in the validator's Python environment; a missing parser is not a pass.
With multiple `-f` files, relative paths use the first file's directory.
The static checker recognizes direct calls and a whole command passed as one
quoted argument to `run_logged_command`. It does not recognize the unquoted
form `run_logged_command docker compose ...`; handwritten wrappers need separate
review. Generated helpers use the quoted form. Validation success is not a
general shell dependency or execution guarantee.

Generated detached Compose startup uses `up --wait --wait-timeout` before the
next proof command. Started services must declare an enabled healthcheck;
merely reaching the running state is not sufficient. Set
`ZHULONG_READY_TIMEOUT_SECONDS` to an integer from 1 to 600 (default 30).
Reviewer pauses do not control this timeout. A failed wait stops replay with
the command's nonzero exit status. Use separate direct startup commands rather
than compound shell expressions. This requires a Compose version supporting
`--wait`; an unsupported version fails rather than skipping readiness.

For SSRF confirmed bundles, separate the impact tier clearly. A listener `HIT`
or callback can support a bounded outbound-request reachability claim only when
the report, supplement, evidence JSON, replay script, and replay log explicitly
say the verified impact is callback/reachability and do not claim response
content, configuration, credentials, or sensitive-data exposure. If the bundle
claims internal response exposure or data leakage, it must include a concrete
oracle token or evidence line showing response content reached target-controlled
output, logs, returned data, files, pages, or another reviewer-observable
location. Include `DIRECT_IMPACT_CONFIRMED` or an equivalent direct-impact
marker in either tier.

## Verification Evidence JSON

Each confirmed bundle must include `verification-evidence.json` in the bundle root. This file is an auxiliary machine-checkable index only. It does not replace `findings.json`, the finding-specific `.docx`, the attachment index, the reproduction supplement, `attachments/`, or the bundle-root recording helper script.

Minimum schema:

```json
{
  "schema_version": 1,
  "finding_slug": "example-slug",
  "verification_status": "confirmed_in_docker",
  "docker_required": true,
  "docker_image": "node:20-alpine",
  "docker_command": "docker run ...",
  "poc_path": "attachments/poc/repro.py",
  "expected_observation": "Expected success oracle.",
  "observed_observation": "Observed success oracle.",
  "oracle_token": "VULNERABILITY CONFIRMED",
  "direct_impact_marker": "DIRECT_IMPACT_CONFIRMED",
  "evidence_files": [
    "attachments/poc/repro.py",
    "attachments/evidence/output.log"
  ],
  "severity_escalation_attempted": true,
  "severity_escalation_result": "Escalation attempted in Docker; no stronger impact was confirmed."
}
```

Allowed `verification_status` values:

- `confirmed_in_docker`: the only value accepted under `confirmed/`
- `high_confidence_unverified_due_to_sandbox_limitation`: reserved for a future separate `high-confidence-unverified/` pool; never place this status under `confirmed/`

All `poc_path` and `evidence_files` entries must be bundle-relative paths that stay inside the bundle root and point to real files. Do not use absolute paths, `file://` URLs, or `..` escapes.

Script requirements:

- use portable shell syntax that works on macOS and Linux
- use Docker / Docker Compose execution only; do not offer host fallback modes
- support the shortest-path reproducible case, not a long forensic workflow
- before proof commands, show reviewer-facing screens for target identity, code context, code-level vulnerability analysis, and real-world exploitability / verified impact boundary
- derive code context from bundled finding data such as `code_context`; the helper must not require a parent repository checkout to show snippets
- print clear step markers so the script is easy to screen-record
- keep human-readable script text aligned with the selected output language; only code snippets, tool names, shell keywords, and exact success-oracle tokens may stay in English when needed
- pause briefly around key review checkpoints so a reviewer can see code hints, build completion, and final success evidence without the terminal flashing past too fast
- use ANSI color highlighting for dangerous lines and final success evidence when stdout is interactive, with a plain-text fallback when color is unavailable
- fail fast with a readable message when Docker is unavailable
- use only bundle-relative or project-relative paths; never embed operator-local absolute paths
- never depend on deep parent traversal such as `../../../../..` to find the
  submitter's full repository; final scripts must work after a reviewer
  downloads only the per-vulnerability bundle
- avoid `npm install`, `yarn install`, or `pnpm install` in the shortest
  reviewer path unless lifecycle scripts are disabled with `--ignore-scripts`,
  dependencies are vendored/local/offline, or the supplement explains why
  network installation is unavoidable

The note file should explain:

- the bundled path inside the submission folder
- the original project-relative path
- what the file is used for

Do not add a separate `说明` field in the Markdown attachment note.

## Reproduction Supplement Note

The reproduction supplement note should help a reviewer quickly answer:

- what is the shortest trustworthy reproduction path
- what exact output proves successful reproduction
- what exact output proves successful exploitation when exploitation is part of the claim

Recommended sections:

- `补充目的` / `Purpose`
- `复现环境` / `Verification Environment`
- `建议的最短复现路径` / `Recommended Shortest Reproduction Path`
- `关键成功证据` / `Key Success Evidence`
- `实际场景中的危害与利用方式` / `Practical Impact and Exploitation Path`
- `补充材料说明` / `Bundled Materials`
- `结论` / `Conclusion`

The `关键成功证据` / `Key Success Evidence` section must include direct success oracles copied from the actual verification output, not only generic prose.

If the review claim is stronger than "technical trigger", the supplement should also explain why the observed oracle supports that stronger claim, while staying conservative and not overstating unproven impact.

Keep PoC labels, success oracles, direct-impact markers, impact boundary, and
runtime identity aligned across the DOCX, supplement, attachment note,
`verification-evidence.json`, reviewer evidence index, registered replay logs,
and root recording helper. If the materials refer to `PoC-4`, the root helper
should also cover or mention `PoC-4`. If a video was recorded before the current
report, supplement, evidence JSON, or root helper was updated, treat it as stale
and record a new video before final submission.

Reviewer-facing prose must not contain raw Python/JSON-like intermediate
objects such as `{'key': ...}` or `[{...}]`; render structured finding data as
normal paragraphs, bullets, code blocks, or machine-readable JSON files. Runtime
identity must not rely only on mutable labels such as `latest`, floating image
tags, `main`, `master`, or vague "current version" wording unless the same
claim includes a stable tested package version, commit, digest, or tested date.
If a root replay helper includes readiness or health checks, they must target
the same runtime path exercised by the proof commands, not an unrelated service.

## Reviewer Evidence Addendum and Index

For reviewer-sensitive bundles, add a concise bundle-root
`reviewer-evidence-and-impact.md`. This is recommended when the confirmed
finding involves a library/package vulnerability, fixture-based reproduction, a
custom minimal Docker fixture, strong attacker-capability assumptions, multiple
PoC variants, non-obvious success oracles, or reviewer-facing impact spread
across DOCX, scripts, JSON, logs, screenshots, or video.

The addendum should answer:

- what attacker capability and input boundary are assumed
- what server, deployment, or runtime preconditions are needed
- what impact is verified and what stronger impact is explicitly not claimed
- which success-oracle tokens matter
- which files or scripts contain each oracle
- the shortest command a reviewer can run from the bundle root
- whether the replay uses the full upstream app, vendored source, a local
  tarball, or a minimal fixture

When the evidence map is non-trivial, also include
`attachments/reviewer-evidence-index.json`. This file is a reviewer map, not a
cryptographic hash manifest. Use bundle-relative artifact paths only, ensure
each referenced path exists in the submitted bundle, keep the replay command
bundle-root local, list success-oracle tokens, and make sure every listed token
appears in a reasonable source such as a root replay script, evidence log,
reproduction supplement, reviewer addendum, or `verification-evidence.json`.

For minimal fixtures and vendored subsets, explain the source provenance: which
upstream file or vulnerable pattern is preserved, why the fixture is sufficient
to reproduce the boundary, where the original/vendored source is attached, and
which impacts are not claimed. For library/package findings, explain the public
API/function boundary, attacker-controlled argument/key/filename/metadata/config
field, consuming-application pattern needed for reachability, local library
effect versus application-level impact, and non-claims such as no direct network
endpoint exposed by the library itself.

## Evidence Rules

- Mention Docker explicitly when describing verification.
- State explicitly that the PoC was executed in Docker or Docker Compose, not on the host.
- Mention the PoC artifact path if one exists, and use the bundled relative path when the file is shipped inside `attachments/`.
- Mention the exact vulnerable source file and, when available, line numbers.
- Mention only confirmed behavior. Do not claim shell access, file read, or RCE unless the oracle proves it.
- Prefer one clear expected-result sentence and one clear observed-result sentence over scattered fragments.
- Include at least one explicit success-evidence block in the reproduction steps, for example exact output lines proving “vulnerability confirmed”, “attack success”, “sensitive file read succeeded”, or another concrete oracle matching the claim.
- Prefer relative paths everywhere in the report body.

## Structured Input for the Generator Script

The generator at `scripts/render_confirmed_vuln_docx.py` accepts a JSON object or a JSON array.

In a generated audit workspace, use the workspace helper copy instead of the
installed-skill source path:

```bash
python3 <audit-workspace>/bin/render-confirmed-vuln-docx.py \
  --input <audit-workspace>/confirmed/findings.json \
  --output-dir <audit-workspace>/confirmed \
  --language zh-CN
```

`--output-dir` must be the top-level `confirmed/` directory. Do not point it at
`confirmed/<bundle>/`; the renderer owns creating the one-folder-per-vulnerability
bundle shape. After rendering, validate the generated bundle with
`validate-report-bundle.py` and optionally use `--write-audit-event` to record
`bundle_validated`.

Before final summary, run `validate-all-report-bundles.py` over the top-level
`confirmed/` directory. If it reports `partial confirmed bundle` or
`validation_failed`, list the failure and remediation step instead of calling
that directory a confirmed deliverable.

In addition to the basic fields, strongly prefer these richer fields:

```json
{
  "project_root": "is-utf8",
  "bundle_root_artifacts": [
    {
      "output_name": "run-is-utf8-buffer-overread-recording.sh",
      "generator": "reviewer-recording-shell",
      "purpose": "macOS 与 Linux 可直接执行的最小复现脚本"
    }
  ],
  "environment_files": [
    {
      "path": "security-research-demo/docker/Dockerfile",
      "purpose": "构建验证镜像",
      "snippet": "FROM node:18-alpine\nWORKDIR /app"
    }
  ],
  "attachments": [
    {
      "path": "security-research-demo/docker/test-buffer-overread.js",
      "purpose": "执行 PoC",
      "note": "建议与 docx 一并提交"
    }
  ]
}
```

Additional generator rules:

- For the opt-in build-only npm static frontend form, declare `dependency_resolution` in the generation contract and deliver its original source archive, separate compatibility manifest and lock, Dockerfile and Compose file through existing artifact declarations. The supported complete template consumes the compatibility lock with `npm ci`; keeping an unused constraint beside the bundle is insufficient. See [Build-Only Dependency Compatibility](../../docs/WORKFLOW_DETAILS.md#build-only-dependency-compatibility) for supported inputs and limits. Static qualification does not establish independent runtime replay.

- If your source JSON is still an older minimal shape such as `{"findings":[...]}`, normalize it to the richer schema before rendering, or use a renderer version that performs that normalization explicitly.
- Mark a finding as confirmed only when `docker_verified` is `true`. If Docker verification is incomplete, do not generate a confirmed `.docx`.
- If a confirmed vulnerability ships a one-command reproduction helper, declare it in `bundle_root_artifacts` so the renderer copies it to the bundle root and the validator can check it.
- Every `bundle_root_artifacts` declaration is required at final validation: `output_name` selects the delivered path, with the source basename as the fallback. The file must remain inside the bundle and be a regular file, not a symlink or hardlink. This checks delivery completeness, not runtime success or the existence of original build-source paths.
- If you do not already have a polished helper shell script, you may set `bundle_root_artifacts[].generator` to `reviewer-recording-shell`. The renderer will generate a Docker-only reviewer-facing script skeleton from `reproduction` and `code_context`, including localized step markers, short pauses, and ANSI color highlighting.
- Generated or handwritten helpers should self-bootstrap from bundle-local attachments when practical. If they intentionally require a prerequisite environment start, they must fail early with the exact bundle-local command and must not silently assume containers or database rows already exist.
- If reviewer feedback later requires wording fixes or stronger explanation inside the `.docx`, edit the generated bundle-root report with Claude Code's built-in `Documents` skill and then re-run bundle validation.
- If a generated helper script should expose extra mode aliases such as `record-dos` or `quick-dos`, add `bundle_root_artifacts[].generator_options.modes`, for example `["record", "quick", "record-dos", "quick-dos"]`.
- In the `cvss` block, use a mainstream vector string beginning with `CVSS:4.0/` or `CVSS:3.1/`. Do not emit `CVSS:2.0`.
- When the project layout is not a default audit workspace such as `security-research-YYYYMMDD-HHMMSS/...`, set `project_root_dir` and keep file paths project-root-relative so the renderer can rewrite them into bundled `attachments/...` references without leaking `/tmp/...` or operator-local absolute paths.
- If you want one `findings.json` file to support both Chinese and English rendering, provide language-specific fields such as `title_en`, `title_zh`, `filename_en`, `filename_zh`, `vuln_type_en`, `vuln_type_zh`, `description_en`, `analysis_en`, `final_verdict_en`, `impact.affected_versions_en`, `impact.extra_en`, `cvss.rationale_en`, `reproduction[].title_en`, and `reproduction[].details_en`. The renderer will prefer the selected language and only fall back to generic fields when safe.
- If your current draft is still single-language, use `scripts/scaffold_bilingual_findings.py` to copy the current generic fields into `*_zh` or `*_en` keys first, then manually fill the opposite language.

## Final recording is a separate opt-in deliverable

Recording a reviewer-facing screen capture is not implied by Docker confirmation
or by a passing ordinary bundle validator. Desktop recording belongs to the
separate `zhulong-record-bundle` skill, invoked explicitly with `--zhulong-root`.
The core retains recording identity, schema and `scripts/validate_recording_evidence.py`;
its former `scripts/auto_record_bundle.py` is only a migration notice.

The generated bundle-root helper must emit recorder-owned `identity`,
`code_or_trigger_context`, and `final_impact` checkpoints. Those checkpoints
carry the canonical software name, stable tested ref, finding slug, source-bound
code/trigger context, oracle, and direct-impact marker. The adapter binds the
OBS source/window, captures temporary live images outside the bundle, and
acknowledges each stage. A handwritten helper without the protocol fails closed
in recording mode, while ordinary replay without recording variables remains
non-blocking.

The accepted encoded video is the only source for the final screenshot files:

```text
attachments/evidence/screenshots/01-target-identity.png
attachments/evidence/screenshots/02-code-or-trigger-context.png
attachments/evidence/screenshots/03-final-impact.png
```

The recording manifest records hashes, dimensions, timestamps, source-frame
similarity, OBS/window identity, replay status, registration targets, and archive
readiness. The recording validator recomputes file/media properties and rejects
black or empty frames, identity/impact omissions, duplicates, unregistered
files, and source mismatches. The recording gate runs after the ordinary report
validator and does not upgrade a confirmed finding by itself.

The recorder validates the staged report and recording manifest before
promoting the bundle with its video. Recording-only delivery needs no ZIP
and is not a submission archive. Only an explicit archive request adds a
temporary ZIP to validation and promotion. Failed replay, archive, or promotion leaves the
original confirmed bundle and ZIP byte-identical and retains only labelled
unpromoted diagnostic state outside the deliverable.

Operational note for Docker-based verification:

- Use one foreground build command with readable logs when preparing the verification environment.
- Avoid launching duplicate background `docker build` or `docker pull` commands for the same artifact, because that can create misleading “hung task” symptoms and waste disk through repeated cache growth.
- In environment notes or reproduction prerequisites, prefer recording the active runtime context when it matters, for example `docker context show -> orbstack`, so another reviewer can tell which backend was used.

### Source quotations and generated prose

Do not use a recursive placeholder grep over the entire bundle as a substitute
for `validate_report_bundle.py`. Ordinary copied source attachments are not
inputs to the report placeholder or untranslated-prose rules. Generated report
narrative, attachment purposes, and reproduction instructions remain subject to
those rules. Shell and Compose attachments retain their existing syntax,
portability, path, and oracle checks regardless of directory or declared role.

To quote upstream comments without treating them as unfinished report prose:

- Include the original source file in `attachments` and use a project-relative
  `code_context.location`, such as `src/importer.py:1-7`.
- Bind that same path and exact range in `source_binding.source_references`.
  Contract preflight checks the file against the tested Git blob, range, digest,
  and exact token. Keep `code_context.snippet` identical to those source lines.
- The renderer records a bundle-relative `source_attachment` locator, preserves
  repository paths in `source_binding`, and does not rewrite quoted path strings.
  The locator is not a trust flag: validation safely rereads the attached file
  (up to 2 MiB), checks the range and bound digest, then matches the quote's exact
  text and position within the DOCX code-context section. Missing or inconsistent
  material is rejected with `SOURCE_QUOTE_MISMATCH`.

Only the matched quote paragraphs are excluded from placeholder, abbreviated-code,
and untranslated-prose checks. Summaries, explanations, and identical text outside
the quote remain checked. Paths, portability, evidence, and confirmation checks
still receive the complete document. Unbound legacy snippets keep the existing
checks; directory names, source roles, monospace styling, and self-reported hashes
alone grant no exemption. Do not edit upstream comments or logs to pass validation.

Portable validation establishes consistency with the source binding produced by
contract preflight; it does not authenticate a repository from bundle metadata
alone or establish runtime success. Source examples of success remain source
material, never execution evidence.
