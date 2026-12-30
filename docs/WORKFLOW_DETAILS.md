# Zhulong Workflow Details

This document collects the detailed operational notes that are useful after a
reader already understands the README-level positioning.

For Simplified Chinese, see [`WORKFLOW_DETAILS.zh-CN.md`](WORKFLOW_DETAILS.zh-CN.md).

## Human-Agent Collaboration

Zhulong treats the audit workspace as a shared working surface between agents
and humans. The important state is written to small, named files instead of
being trapped in a long chat transcript or raw scanner output.

- Agents can resume from `handoff-summary.md`, `stage-status.json`, and
  `audit-disposition.json`.
- Humans can review `attack-surface.md`, `candidate-findings.md`,
  `false-positives.md`, `unverified-leads.md`, and `SUMMARY.md` without reading
  every raw log.
- Maintainers can evolve behavior by editing scripts, reference contracts, and
  validators rather than inflating launch prompts.
- Reviewers can inspect confirmed bundles without reconstructing which
  evidence, command, payload, and report claim belong together.

## Audit State Protocol R2

For an initial R2 workspace, next-actions can suggest preparing the target contract
and Recon without accepting unknown target scope. A missing-contract index remains
`blocked_invalid_authority`; its optional `checkout_commit` is only a read-only Git
checkout hint, never a verified `tested_ref`. Invalid or conflicting authority still
fails closed. With a valid target contract but no Recon, the index suggests preparing
`recon-result.json`. These suggestions neither execute steps nor advance state.

Startup calls `check-docker-gate.sh --advisory`: Docker unavailability is recorded
in the audit log and an observation event without changing stage/status or clearing
an existing blocker. Source-only Recon may finish after target and coverage validation.
Without `--advisory`, the check remains a blocking gate. Dynamic verification still
requires Docker; real verification blockers, strict Docker cleanliness and workspace
finalization checks are unchanged. Startup observations do not repair an unavailable
Docker baseline or authorize later stages or host-side verification.

The R2 protocol defines audit-events.jsonl as the authoritative append-only
journal and stage-status.json as a derived materialized current-state view.
Shape-valid records do not prove a vulnerability, Docker confirmation, bundle
validity, or workspace completion. New R2 writes use a locked writer with
explicit CAS/current-revision intent and an explicit transition intent.
The authoritative R2 transition policy records source stage and controls local
state changes, conservative forward/return/optional-stage relationships, and
evidence-bearing resume/skip/return/reopen actions. Old R2 records remain visibly
classified as pre-policy history, while valid R1 workspaces remain read/write
compatible without silent migration. R2 also provides a shared byte-aware
inspector, field-level drift diagnostics, read-only R1 migration preflight, and
an explicit double-digest-CAS command that can atomically rebuild only
stage-status.json. Consumers never auto-repair, and audit-events.jsonl is never
truncated, rewritten, or synthesized. See
[audit-state-protocol-r2.md](runner-contracts/audit-state-protocol-r2.md).
Before any new R2 journal append, the canonical locked writer also screens its
published event text for local host paths, `file:` URIs, and common credential
or private-key shapes. Rejection reports only a stable category and leaves both
journal and state bytes unchanged; direct writers and stage finalizers share
this boundary. Historical journal bytes are never sanitized in place.
The recovery CLI reports `STATE_CAS_INTENT_CONFLICT` in JSON before taking a lock
when both state-CAS intents are supplied. LF and CRLF journals are accepted as
distinct exact-byte inputs; recovery never normalizes their line endings. Historical
anchored plugin-version metadata is explicitly identified as prefix provenance, not
as the latest plugin version. The offline protocol closure fixtures exercise these
rules without Docker, PoC, replay, network, or package-manager execution.

## Recon Coverage Result

Recon coverage is carried in a separate, portable JSON contract. Read
[`recon-result-contract-r1.md`](runner-contracts/recon-result-contract-r1.md)
before creating or reviewing `recon-result.json`.

Candidate triage is a separate advisory batch contract. Read
[`triage-batch-contract-r1.md`](runner-contracts/triage-batch-contract-r1.md)
before creating `triage-batch.json` or recording a Recon/triage terminal state.
Triage cannot update a disposition or claim confirmation. The narrow stage
finalizer uses exact result and revision CAS to append only a same-stage R2
complete/pause/block event; it never advances work or executes next actions.

Candidate Contract R2 adds deterministic identity, structured provenance, and
candidate-only duplicate relationships. Read
[`candidate-identity-dedupe-r1.md`](runner-contracts/candidate-identity-dedupe-r1.md)
before upgrading or deduplicating candidates. R1 remains readable as
`legacy_r1`; upgrade is explicit and non-overwriting. Exact fingerprint matches
and advisory dedup plans never replace independent verification, disposition,
Docker evidence, confirmed-bundle validation, or finalization.

The result binds to the exact `zhulong-target.yaml` digest, `tested_ref`, and
workspace-root `attack-surface.md` digest. Its structured observations use
stable IDs and repository/workspace-relative source and evidence references.
`complete` means only that all Recon coverage categories are structurally
covered or evidence-backed `not_applicable`; it does not mean no vulnerability,
audit completion, candidate readiness, or confirmed deliverable. `partial` and
`blocked` must carry explicit gaps/blockers and executable recovery actions.

Validate it without changing the repository or workspace:

```bash
python3 scripts/validate_recon_result.py \
  --repo-root <repo-root> \
  --workspace-dir <audit-workspace> \
  --recon-result <audit-workspace>/recon-result.json \
  --json
```

The validator is offline and read-only. Recon output may expose stable
`focus_refs` for later review planning, but it cannot create candidates,
verdicts, dispositions, bundles, or finalization state. A separate, later
stage-finalization entrypoint is solely responsible for registering Recon-stage
termination.

## Tool Effects and Execution Boundaries

The strict R2 Tool Registry is shared by the dynamic planner, the offline
validator, and Zhulong's narrow controlled wrappers. Read
[`tool-effects-execution-boundaries-r1.md`](runner-contracts/tool-effects-execution-boundaries-r1.md)
before changing tool metadata or interpreting a plan.

The registry is local to Zhulong: it cannot intercept a human's or another
Agent's native tools. A successful registry check is metadata-only and never
creates a candidate, verdict, disposition, or confirmation. First-pass scanner
output is candidate material only; the initial-probe wrapper records its start
in the canonical `recon` stage. Raw Docker and uncontrolled DAST/live-target
tools have no direct planner command hint. Only the fixed Docker verification
wrapper can emit Docker oracle material, and that material still must pass the
existing verifier-verdict, disposition, and confirmed-bundle gates.
The registry schema's lifecycle-stage enum must match
`audit_transition_policy.STAGES` exactly; isolated deletion, rename, reorder,
addition, or malformed shape fails closed in the production registry validator.

In an R2 workspace, the verification wrapper validates the canonical
journal/state pair and requires `verification/running` or
`severity_escalation/running`, or an explicit retry from a blocked state in
either stage, before any Docker CLI call. It captures the validated stage and
revision once, then binds registry validation, retry/start/result/blocked
events, and CAS checks to that stage. It never advances triage or rewrites
workflow state to make a result event fit. Docker daemon/image checks are
non-PoC prerequisites; the actual PoC container command starts only after a
revision-bound same-stage start event commits. Result-event failure is a
nonzero wrapper result even when Docker evidence exists. R1 remains
legacy-compatible, and a workspace with no state files is not silently
upgraded to R2.

## Advisory Context Planning

`assets/context-catalog.json` declares stable local references that may be recommended for a phase. Run `plan_audit_context.py --target-dir <target-repo> --phase recon --output <audit-workspace>/context-plan.json` to create a deterministic plan; optional bug classes are closed explicit inputs. The planner reuses the toolchain planner's stack and attack-surface detection only. It does not parse notes, candidates, handoff text, or references.

For detected Web/API surfaces, `verification` and `severity_escalation` plans
recommend [`attacker-container-pattern.md`](../assets/references/attacker-container-pattern.md).
Non-Web targets defer it; a Dockerfile or language stack alone does not select it.
The reference describes controlled-wrapper limits and manual service prerequisites,
not native Docker authorization. Fresh independent verification with `--allow-execute`
remains limited to Candidate R2, `runtime.type=docker`, network `none`, and `log_pattern`; it does
not support HTTP or Compose execution. Unsupported entrypoints remain blocked,
without host PoC fallback or treating wrapper oracle material as a verifier verdict.

`audit_transition_policy.STAGES` is the single Python source for the ten formal
context phases: `intake`, `recon`, `candidate_generation`, `triage`,
`verification`, `severity_escalation`, `variant_discovery`, `packaging`,
`finalization`, and `recording`.
Triage and recording can be planned directly and select their own stable phase
references. Production meta-conformance compares that tuple with the event and
state schemas, both context schemas, catalog mappings, planner choices, and the
Skill command/phase declaration; any drift fails closed.

`mandatory` means a phase-baseline reading recommendation, not a security gate. `optional` records exact matching selector facts, and `deferred` records a phase-relevant module without a selector match. The plan is advisory only: it does not prove an Agent read, understood, or used a module; execute tools or references; create evidence; confirm findings; or replace existing validators, gates, or root Skill constraints. See [`context-planning-r1.md`](runner-contracts/context-planning-r1.md).

## Handoff Status Consistency

`handoff-summary.md` is an operational continuation packet. It must describe the
mechanical workspace state, not the most optimistic interpretation of notes or
partial evidence.

The renderer and completion checks use `scripts/workspace_state.py` as the
shared inspection layer:

- `confirmed_bundle_dirs_total` counts non-hidden directories under
  `confirmed/`.
- `validated_confirmed_bundle_count` counts only directories that pass the
  existing confirmed-bundle validator through
  `validate_all_report_bundles.py`.
- `invalid_or_partial_confirmed_bundle_count` counts bundle-like directories
  classified as partial or validation-failed by that validator.
- `docker_evidence_only_count` counts Docker or verification evidence under
  workspace evidence paths that is not a validated confirmed bundle.
- `formal_variant_analysis_status` is `completed` only when at least one
  validated confirmed bundle exists and both
  `evidence/variant-analysis/seeds.jsonl` and
  `variant-candidates.jsonl` pass their validators.

When no validated confirmed bundle exists, the handoff must say
`Confirmed bundles: 0`. If Docker evidence exists without a validated bundle,
the conservative state is `docker_evidence_collected_but_no_bundle`. In that
state, Docker evidence may be useful verification material, but it is not a
confirmed deliverable, does not make the workspace bundle-ready, and cannot make
formal seeded variant discovery completed or ready.

Manual same-pattern notes, draft seed notes, candidate rows, code-level evidence,
partial bundles, and validation-failed directories remain manual or unverified
workspace material until a real `confirmed/<bundle>/` passes final validation.
`validate_workspace_state.py`, `assert_finalized_workspace.py`, and the
finalization gate reject stale handoff/status text that claims otherwise.

### Structured Handoff And Checkpoints

`handoff-state.json` is the machine-readable continuation index. It is derived
by `scripts/workspace_state.py` from the committed journal/state view and the
existing candidate, verifier, disposition, bundle, Docker, runtime, recording,
and finalization validators. It records revision/digest, tested-ref
verifiability, stable IDs and counts, formal seeded-variant status, blocker/
resume context, and relative artifact digests. It never writes back to those
authoritative artifacts and it never turns Docker evidence, recording manifests,
or notes into a confirmed finding.

For Recon and triage, this aggregation uses each production validator's
declared input contract. In particular, triage receives only its
workspace-relative `--triage-batch` input; its digest-bound `recon_binding` is
validated internally by the triage contract rather than supplied as an invented
second CLI flag.

`render_handoff_state.py` publishes only that one file with a same-directory
temporary file, fsync, and atomic replacement. `validate_handoff_state.py` is
read-only and reports stale revision, tested-ref, digest, and count/ID drift.
The human renderer refreshes or validates this state before writing
`handoff-summary.md`; `agent-notes.md`, when present, is explicitly advisory.

`checkpoints/<revision>.json` is an immutable, lightweight snapshot index, not a
copy of logs, prompts, chat, credentials, or evidence. Creation requires a
current handoff state, uses a stable numeric filename, and is idempotent for
identical bytes; conflicting same-revision bytes fail closed. Checkpoint resume
metadata uses fixed safe entrypoints and workspace-relative parameters only. A
validator may classify a structurally sound older checkpoint as
`valid_historical`; changed inputs or an unsafe/tampered index are
`historical_unverifiable` or `tampered`, not silently current.

### Derived Next Actions

`next-actions.json` is a deterministic, advisory-only index derived from a
current `handoff-state.json` and its existing structured authority inputs.
`render_next_actions.py` writes only this derived file atomically;
`validate_next_actions.py` is read-only and rederives every field. Suggestions
use a fixed entrypoint allowlist and structured relative parameters, and are
never shell commands or automatic execution. The index is not evidence and has
no candidate, verdict, disposition, bundle, recording, finalization, or audit
completion authority. Missing or conflicting authority fails closed rather than
being inferred from notes, summaries, chat, or directory names.

### Static Audit Timeline

`render_audit_timeline.py --workspace-dir <audit-workspace> --repo-root <repo-root>`
creates `audit-timeline.json` and `audit-timeline.html` as one deterministic,
offline review projection. The JSON is derived from the canonical journal/state
reader and the existing target, candidate, verdict, disposition, Docker, bundle,
handoff, next-action, and finalization validators; the HTML is rendered only
from that validated JSON. Run `validate_audit_timeline.py --timeline
<audit-workspace>/audit-timeline.json --html
<audit-workspace>/audit-timeline.html --workspace-dir <audit-workspace> --repo-root
<repo-root>` before opening the HTML locally.

The timeline does not run an audit, Docker, a PoC, replay, a scanner, a network
request, a model, or an Agent. It contains no hidden reasoning or chat content,
and it has no confirmation, disposition, bundle, execution, or finalization
authority. A confirmed flow still requires the existing Docker evidence,
independent verdict, disposition, and validated bundle. Zhulong intentionally
uses a static file instead of a server-side dashboard so review adds no service,
database, daemon, telemetry, network, or new authority surface.

Common credential and private-key shapes make timeline generation fail closed
without echoing the matched value. The same classifier also rejects local host
paths and is shared with the new-R2 write boundary; historical unsafe journal
text remains a read-only fail-closed condition. A confirmed bundle is displayed only when
the existing authority files prove one unique candidate-to-bundle relationship;
ambiguous multi-confirmed workspaces are rejected rather than paired by names or
ordering. Escaped URLs may appear as visible review text, while clickable
resources remain limited to canonical workspace-relative links.

Release selftests construct both supported AWS access-key-ID prefix cases only at
runtime and scan the source commit candidate plus installed package bytes for
complete provider-shaped test literals. This fixture-hygiene gate must not weaken
the production classifier, remove either positive case, or rewrite historical
evidence.

## Runtime Residue And Cleanup

Startup accepts `--host claude-code|codex|dsh|generic`. The option takes precedence
over the explicit `ZHULONG_HOST` environment setting; the default and unknown
values resolve to `generic`. No host is inferred from paths, model names, or
Claude-only environment variables. Only `claude-code` runs the read-only OMC
review and writes `omc_runtime_checked` observations. Codex, DeepSeek Harness,
and generic startup use their respective continuation advice, with
`runtime.mode=not_applicable` and no OMC observation or status write. Existing
OMC status artifacts are preserved when refreshing an older workspace; they are
not a new host check. The JSON summary retains its top-level fields and adds
`runtime.host` and `runtime.resume_step`.
For non-Claude hosts, `runtime.teams_enabled=false` and empty PID/socket lists
are not-applicable placeholders, not observations. Claude Code users who need
OMC review must explicitly pass `--host claude-code` or set
`ZHULONG_HOST=claude-code`; the default `generic` startup does not run it.
Derived handoff and final summaries give no Claude-specific command when no OMC
review is recorded. Existing reviews retain their details and identify their
current-host applicability and freshness as unchecked.

Host selection and `not_applicable` are advisory only: they do not change Docker
gates, audit transitions, execution permissions, or confirmation requirements.
DeepSeek Harness still has only the limited shared-skill validation described in
[`DSH_SKILL_ADAPTATION.md`](DSH_SKILL_ADAPTATION.md); its full positive
end-to-end workflow remains incomplete.

Zhulong separates Docker residue from OMC/PID runtime residue. Both are surfaced
in workspace artifacts and handoff summaries, but they use different safety
policies:

| Type | Where To Review | Default Behavior | What The User Or Agent May Do |
| --- | --- | --- | --- |
| Docker containers, images, networks, volumes, BuildKit cache | `docker/docker-cleanup-plan.json`, `docker/docker-cleanliness-status.json`, `handoff-summary.md` | Generate a cleanup plan first; dry-run by default; only remove resources proven to belong to the current audit. | After human review, the user may authorize the agent to clean exact resources with `--apply`. |
| OMC stale sockets | `runtime/runtime-hygiene-status.json`, `handoff-summary.md` | Remove only stale `claude-swarm-*` sockets when no live swarm socket exists. | Run `--cleanup-stale`, then re-check. |
| Suspect `claude --teammate-mode tmux` PIDs | `runtime/runtime-hygiene-status.json`, `handoff-summary.md` | Review-only; Zhulong does not send termination signals or force-kill commands. | Inspect `pid/ppid/pgid/sess/tty/stat/command`; if a PID is confirmed stale, handle it manually outside Zhulong. |

The recommended Docker cleanup flow is to inspect the plan first:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --cleanup-created
```

After confirming the listed resources belong to the current audit, authorize
precise cleanup:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --cleanup-created \
  --apply
```

If the plan lists unlabeled resources that are proven to belong to this audit,
use exact adoption flags such as `--adopt-compose-project`, `--adopt-image-ref`,
`--adopt-network-name`, `--adopt-volume-name`, or `--adopt-build-cache-id`.
Do not use wildcard, prefix, regex, or "clean every project" semantics.

After cleanup, verify strict cleanliness:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --verify-clean \
  --strict
```

If `clean=false`, the workspace should remain blocked and the summary should
record the residue plus safe resume steps. Zhulong must not hide residue by
recapturing the Docker baseline, and it must not trust a stale
`docker-cleanliness-status.json` as a completion signal.

A shared Docker daemon remains usable, but strict verification is not guaranteed
to finish if another actor keeps creating resources after the baseline. Workspace
and Compose names support attribution; they do not isolate the daemon. For
reliable strict completion, use a new dedicated Docker daemon or VM and capture a
fresh baseline before verification. Old evidence may remain as historical
reference, but the new environment must rerun the relevant Docker cleanliness and
runtime checks; an old cleanliness or runtime result is not a new pass. This
hygiene gate remains separate from other workflow status and evidence.

If bootstrap records `docker_available=false`, or an existing baseline is
malformed, missing required resource collections, or has a non-boolean
`docker_available`, the baseline is non-authoritative and remains protected.
Ordinary capture, force capture, verification, showing created resources, and
cleanup all fail closed; empty arrays are not evidence of an observed empty
Docker environment. Preserve that workspace and its baseline, then recover in a
new controlled daemon or VM with a new workspace and a newly captured baseline.
First capture is still allowed when no baseline file exists, including recording
an unavailable snapshot as a blocked, non-authoritative result.

OMC/PID review is only a safety gate for multi-agent usage:

```bash
bash <audit-workspace>/bin/check_omc_runtime.sh --json
```

If only stale sockets exist and no live swarm socket exists, clean sockets and
re-check:

```bash
bash <audit-workspace>/bin/check_omc_runtime.sh --cleanup-stale --json
bash <audit-workspace>/bin/check_omc_runtime.sh --json
```

If suspect teammate PIDs are reported, Zhulong only shows review metadata. Even
when PID review or cleanup flags are supplied, current Zhulong does not signal
teammate PIDs. If the user confirms that a PID is stale, terminate it manually
outside Zhulong or explicitly authorize an agent to use normal system process
tools with full awareness of the risk. Do not merge PID cleanup into Docker
cleanup, and do not use broad process cleanup.

For details, see
[`../assets/references/docker-resource-hygiene.md`](../assets/references/docker-resource-hygiene.md)
and
[`../assets/references/omc-runtime-stability.md`](../assets/references/omc-runtime-stability.md).

## Confirmed Bundle Short Path

Zhulong standardizes confirmed bundle generation as a short, repeatable path:

```text
bundle contract preflight
-> staging build wrapper
-> staging final validation
-> promote
-> validate all
-> seeded variant discovery
-> finalization
```

The bundle contract preflight checks that one selected finding has the minimum
portable, Docker-confirmed, reviewer-facing inputs needed for generation. It is
a generation gate only; it does not prove a vulnerability and does not replace
Docker evidence.

Source-bound confirmation is stricter than structural completeness. Preflight
receives the real target `--repo-root`, verifies the checked-out Git ref, reads
the target contract and verifier verdict, and hashes exact repository-relative
source ranges for the attacker entrypoint and sink or missing guard. Exact and
composed entrypoints are accepted only when their normalized replay value is
mechanically derived from those source tokens; unresolved dynamic routes remain
blocked or conditional.

Fixture-created roles, sessions, secrets, sensitive objects, ownership, or
deployment boundaries cannot support stronger real-world impact claims. An
ordinary synthetic marker may serve only as a deterministic oracle and must
state which impact claims it cannot support. Conditional findings retain every
source-bound deployment prerequisite, use an evidence-bounded severity, and
repeat the conditions in `validity-review.json`, bundle-local `findings.json`,
`verification-evidence.json`, the reviewer index, and the DOCX.

Contract fields must map to renderer output, a final validator or batch gate,
and a bundle evidence artifact. Fields that cannot be mapped should not be
added to the contract.

`finding.severity` in the contract uses the stable enum `Critical`, `High`,
`Medium`, `Low`, or `Informational`; final reviewer materials may localize that
label. `finding.bug_class` and `impact_tier.bug_class` stay free text with
recommended values in the checklist because project-specific vulnerability
classes are open-ended.

The staging build wrapper renders into `confirmed/.staging/<slug>` and runs the
same final bundle validator there before promotion. A failed staging directory
is debugging material only, not a confirmed deliverable. After promotion,
`validate_all_report_bundles.py` checks the full `confirmed/` directory before
seeded variant discovery and finalization.

Default final validation remains fail-fast. `validate_report_bundle.py
--all-errors` is a diagnostic mode for staging or final validation failures; it
collects actionable errors but does not repair bundles, relax the validator, or
confirm vulnerabilities.

Replay logs must be real command/output/oracle transcripts. Marker-only replay
logs and logs with manually appended direct-impact markers are invalid. Copied
successful transcripts need portable provenance, such as
`bundle-build-manifest.json` or reviewer-facing evidence.
`attachments/evidence/replay-output.log` is the historical proof transcript
role. Generated replay helpers and the recording automation write fresh runtime
stdout/stderr to `attachments/evidence/replay-runtime-output.log` instead; that
runtime log is useful reviewer material, but it must not overwrite or replace
the registered first-run proof transcript.

Generated helpers accept a success marker only from the actual stdout/stderr of
a command that succeeds in the current run. Descriptive text, printed commands,
old runtime logs and historical transcripts cannot satisfy that check. The
direct-impact screen label remains display-only; it is not appended as evidence.
The generator rejects proof commands explicitly referring to `replay-output.log`, and direct Compose
`run` commands explicitly use `--build` to avoid reusing an old attacker image.
These checks do not establish that a response proves the claimed impact; the
source-bound verifier and validity review still own that decision.

Generated direct Compose commands share a fresh `COMPOSE_PROJECT_NAME` for each
helper invocation. The renderer removes fixed `-p`/`--project-name` overrides so
separate invocations do not reuse the same project. This scopes Compose-managed
resources, not explicit `container_name` values, external resources or handwritten
shell wrappers. It adds no automatic cleanup action.

Required `SOURCE_DIR`/`ZHULONG_SOURCE_DIR` guards are rejected by the generator
and ordinary script validation. Deliver the required source in the bundle and
refer to its bundle-local path instead.

`bundle-build-manifest.json` is build provenance. New manifests keep build-only
inputs in `build_inputs[]` and staging/final locations in `promotion`, marked as
workspace-relative metadata with `delivered=false`. `status.static_validation`
and `status.promotion` describe only static bundle validation and promotion;
target build, target startup, health checks, local replay, and clean-room replay
are recorded as `not_executed` by the builder. This manifest does not verify
runtime execution and rejects `passed` for these phases, even when an attached
file has a matching digest. File integrity alone does not prove execution.

Before promotion, the builder checks the declared root replay script and all
`files` paths against actual staging files. Declarations do not copy missing
inputs automatically. Direct Compose commands require delivered configuration
and any referenced local build contexts and Dockerfiles; with multiple `-f` inputs, paths resolve
from the first file's directory. YAML checks require PyYAML in the validator's
Python environment.

Final validation also rechecks every `bundle_root_artifacts` declaration against
its delivered `output_name` (or the source basename when omitted). Missing files,
symlinks, hardlinks, and non-regular files are rejected. Original build-source
paths need not exist beside a moved bundle; the delivered files must exist.

Generated detached Compose startup waits for enabled service healthchecks using
`up --wait --wait-timeout`. `ZHULONG_READY_TIMEOUT_SECONDS` controls the timeout
(1–600 seconds, default 30), independently of visual pauses or quick mode.
Startup or wait failure stops replay before subsequent proof commands. A Compose
version without the required wait options fails rather than skipping the wait.
When a Compose file also defines one-shot services, list only the long-running
healthchecked services in `up --wait` and run one-shot tasks in separate steps.
Validation rejects selected services without an enabled healthcheck; actual
startup and exit behavior still need runtime verification.

Static validation does not execute builds or replay, resolve every Dockerfile
dependency, or interpret arbitrary shell wrappers. Handwritten scripts still
need review: for example, an unquoted `run_logged_command docker compose ...`
call is not recognized by the Compose input checker. Generated helpers quote
the whole command. See the [bundle format reference](../assets/references/confirmed-vuln-docx-format.md)
for the supported delivery and replay contract.

The replay transcript corpus in `assets/fixtures/replay-transcript-corpus/`
anchors this trust boundary with positive and negative static samples. The
validator does not require a single rigid log format: different real transcript
shapes are acceptable when they contain command, raw output, oracle, exit/pass,
and direct-impact evidence, while marker-only, placeholder-only, thin
explanatory logs, oracle-missing logs, and copied transcripts without provenance
remain rejected.

Seeded variant discovery stays candidate-only. `seeds.jsonl` and
`variant-candidates.jsonl` are required closure artifacts for confirmed-bundle
audits, but candidate ranking and seed similarity must not be cited as
confirmation evidence.

## Report Quality Gates

New DOCX reports use SimSun for Chinese and Times New Roman for Latin text and
numbers, including code. Code need not be monospaced. Compact code around 8-9 pt
with tight spacing is recommended; avoid oversized blue quote/display blocks.
Font, size and quote styling do not block bundle validation. Font declarations
do not install or embed fonts or guarantee their availability on the rendering
machine. Content, source binding and evidence gates remain unchanged.

Confirmed reports must state:

- attacker condition
- server condition
- concrete security impact
- real-world exploitability: practical scenario, attacker-controlled input,
  trigger/call chain, direct business or security consequence, and the
  verified-vs-not-claimed impact boundary

The validator also checks for common contradiction patterns, including:

- title or wording claiming no-auth reachability while CVSS or reproduction
  evidence requires privileges
- unconditional success banners in PoC scripts without concrete success oracles
- fail-open success-oracle lines such as `grep ... || echo ...`,
  `grep ... || true`, `jq ... || true`, `curl ... || true`, or
  `docker logs ... | grep ... || echo ...` before final confirmation banners
- stale or malformed recording step labels
- bundle-root recording helper shell syntax and executable bit
- attachment Docker Compose consistency, including missing relative `env_file`
  entries, missing relative bind-mount sources, and forbidden absolute host paths
- long natural-language output in the wrong report language
- optional target/command consistency fields when structured evidence is present
- root/attachment scripts that escape the downloaded bundle through deep
  `../../..` traversal or parent-repository mounts
- PoC label drift between report materials and the root recording helper
- stale recording videos that are older than the current report, supplement,
  evidence JSON, or root reproduction script
- package manager install commands that may trigger lifecycle-script or network
  noise in the shortest reviewer path
- replay helpers that display PoC/Docker commands but never execute them
- replay helpers that do not show `Tested Software` and
  `Tested Version / Branch` as separate opening-screen fields, or that skip the
  opening/final reviewer pauses needed for screen recording
- replay helpers that lack overrideable `REVIEWER_PAUSE_SHORT` /
  `REVIEWER_PAUSE_LONG`, replace quick-mode pauses with fixed short sleeps, or
  skip pauses after code context, code-level analysis, impact-boundary, proof
  command/output, or final summary screens
- replay helpers that reuse reviewer pause variables for service readiness,
  health polling, startup retries, or backoff; reviewer pauses are visual only,
  and functional waits must use independent readiness/backoff variables
- reproduction supplements or evidence indexes that reference missing
  bundle-local helper scripts
- missing direct-impact replay evidence, such as `DIRECT_IMPACT_CONFIRMED`,
  `DIRECT_AVAILABILITY_IMPACT_CONFIRMED`, or an equivalent programmatic oracle
- raw Python/JSON-like dict/list/object text leaking into DOCX reviewer prose
- mutable-only runtime identity such as `latest`, floating image tags, `main`,
  `master`, or vague "current version" wording without a stable version, commit,
  digest, or tested date
- direct-impact marker drift between DOCX, supplement, replay helper,
  `verification-evidence.json`, reviewer evidence index, and registered replay
  `.log` files
- registered replay `.log` files that are empty, placeholders, marker-only, or
  lack command/output/oracle transcript signals; direct-impact markers must not
  be manually appended to make a thin log pass validation
- copied or historical successful replay transcripts without portable
  provenance in `bundle-build-manifest.json` or reviewer-facing evidence
- `bundle-build-manifest.json` claims that target build, target startup, health
  checks, local replay, or clean-room replay passed; this build provenance
  manifest cannot verify runtime execution
- SSRF impact-tier drift, such as proving only callback/reachability while
  claiming response content, configuration leakage, credentials, or sensitive
  data exposure without an artifact-backed oracle
- readiness or health checks in root replay helpers that target an unrelated
  host/path instead of the runtime path exercised by proof commands
- optional `reviewer-evidence-and-impact.md` files that are placeholder-only or
  missing attacker boundary, impact, success-oracle, and replay-command wording
- optional `attachments/reviewer-evidence-index.json` files with invalid JSON,
  missing artifacts, package-external paths, non-bundle-local replay commands,
  or success-oracle tokens that do not appear in reviewer sources
- fixture-based or vendored-source replay without source-grounded provenance,
  and library/package reports that omit the consuming-application boundary
- severity and claim contradictions, such as High CVSS with Medium report
  wording, webshell/HTTP command-execution claims without matching oracles, or
  container-escape/host-RCE/public-unauthenticated claims without an explicit
  non-claim boundary

These checks are intentionally conservative. They are meant to reduce false
positives without changing the confirmed bundle contract.

Reviewer-readiness gates such as SSRF impact overclaim detection, code context
minimum quality, and replay helper pause checks are classified in
[`../assets/references/reviewer-readiness-validator-gates.md`](../assets/references/reviewer-readiness-validator-gates.md).
That reference records their purpose, false-positive boundary, accepted and
rejected examples, stable issue-code expectations where applicable, and the rule
that these gates only reject weak reviewer material rather than prove
vulnerabilities or replace Docker evidence.

Evidence-level terms such as `code_level_reproduced`,
`entrypoint_reproduced`, `blocked_entrypoint_verification`, and
`confirmed_in_docker` are defined in
[`runner-contracts/finding-contract-r1.md`](runner-contracts/finding-contract-r1.md).
Code-level or function-level reproduction is supporting evidence only; bundle
readiness requires attacker-entrypoint reproduction with an input shape,
entrypoint-to-sink path, and deterministic impact oracle.

## Confirmed-Seed Variant Discovery

- A confirmed seed is a confirmed finding that already has a valid confirmed
  bundle, reproducible Docker evidence, and a completed severity-escalation pass.
- A variant candidate is a separate candidate derived from a confirmed seed as a
  similarity/ranking target and must be tracked as candidate material.
- A confirmed variant is a candidate that passes its own Docker reproduction and
  has a valid `verification_status=confirmed_in_docker` bundle; similarity alone
  is not enough.
- Route variant candidates as one of:
  `candidate`, `blocked`, `false_positive`, `unverified`, `confirmed_in_docker`.
- A variant candidate must not be reported as confirmed in a confirmed package,
  supplement, note, or reviewer-facing summary before Docker reproduction and
  independent bundle validation are complete.
- `scripts/extract_variant_seed.py` is an offline helper that reads one existing
  confirmed bundle and extracts a Variant Seed Card. It does not execute PoCs,
  run Docker, search the repository, rank candidates, or confirm variants.
- Final Variant Seed Cards are accepted only when `confirmed_bundle_path`
  resolves to a real `confirmed/<bundle>/` directory in the current audit
  workspace and that bundle passes `validate_report_bundle.py`. Candidate ids,
  markdown rows, ad hoc notes, Docker evidence directories, partial bundles, and
  validation-failed bundles fail closed; manual same-pattern notes must stay
  outside formal `evidence/variant-analysis/seeds.jsonl`.
- `scripts/find_variant_candidates.py` reads one final Variant Seed Card and
  ranks same-repository candidates offline. It uses local Python filesystem
  traversal only; it does not call scanners, `rg`, `grep`, `git`, network APIs,
  LLMs, Docker, PoCs, DOCX rendering, or confirmed bundle generation.
- `--output` is required. If you see
  `output must be inside workspace evidence/variant-analysis/`, check that the
  output file is under `evidence/variant-analysis/` in the audit workspace.
  Relative paths resolve from the current working directory,
  not from `--workspace-dir`. For finalization, use
  `<audit-workspace>/evidence/variant-analysis/variant-candidates.jsonl`.
  Each record stays `status=candidate`, uses repo-relative file paths, includes
  deterministic score/rank evidence, and must require independent Docker or Docker Compose
  verification before any confirmation decision.
- `validate_report_bundle.py --variant-candidates` validates candidate-only
  JSONL or JSON arrays. This is separate from confirmed bundle validation:
  candidate output can guide follow-up verification, but it cannot prove a
  vulnerability.
- Confirmed bundles must not include `variant-candidates.jsonl` as primary
  evidence or cite candidate ranking, seed similarity, or candidate-only records
  as confirmation evidence.
- A Variant Seed Card is auxiliary evidence for variant discovery, not a
  replacement for `verification-evidence.json`, findings JSON, DOCX reports,
  reproduction supplements, attachment indexes, replay logs, Docker evidence, or
  confirmed bundle validation.
- Seed-card artifacts live under
  `<audit-workspace>/evidence/variant-analysis/`:
  `seeds.jsonl`, `variant-candidates.jsonl`,
  `variant-expansion-summary.json`, and optional `seed-<slug>.md` notes. Existing
  workspaces and old confirmed bundles are not required to contain these files.
- For new audits finalized as `completed_with_confirmed_bundles`, the completion
  gate requires `evidence/variant-analysis/seeds.jsonl` and
  `evidence/variant-analysis/variant-candidates.jsonl` to exist and pass their
  variant validators. This makes the same-repository variant pass part of the
  normal confirmed-bundle workflow instead of an after-chat reminder.
- Seed cards use `schema_version=1` and include: `seed_id`,
  `confirmed_bundle_path`, `bug_class`, `root_cause`, `source_pattern`,
  `propagation_pattern`, `sink_pattern`, `missing_constraint_pattern`,
  `trigger_condition`, `docker_success_oracle`, `search_scope`, and
  `negative_filters`.
- Final seed cards must be rooted in a bundle-relative or workspace-relative
  confirmed bundle path and a Docker success oracle. `root_cause`,
  `source_pattern`, `sink_pattern`, and `docker_success_oracle` must be non-empty
  and must not be `unknown` in a final card.
- Extractor final output must pass
  `validate_report_bundle.py --variant-seed-card`. Incomplete extraction becomes
  a draft note or optional draft seed card, not a final seed.
- `source_pattern` describes attacker control, `sink_pattern` describes a sink
  family/API or dangerous behavior, `search_scope` stays bounded to the same
  target repository, and `negative_filters` records directories, patterns,
  mitigations, or contexts to exclude or downgrade.
- Candidate finding must fail closed when the seed scope is not the structured
  same target repository scope, when the workspace is outside the scanned repo,
  or when the seed's confirmed bundle path does not resolve under the current
  workspace `confirmed/` directory.
- A seed card can generate variant candidates only. Every variant still requires
  independent Docker or Docker Compose reproduction and confirmed-bundle
  validation before it can be called confirmed.
- A later confirmed variant must look like a normal confirmed bundle, with its
  own Docker reproduction, replay/direct-impact evidence,
  `verification-evidence.json`, and confirmed-bundle validation.

Reviewer-facing recording helpers should derive their own bundle directory,
refer to `attachments/` relative to that directory, and either bootstrap the
Docker environment from bundle-local attachments or fail early with the exact
bundle-local command the reviewer must run first. They should check required
containers before `docker exec`, run readiness checks when practical, and print
captured command errors instead of hiding critical failures with naked
`2>/dev/null`. Harmless `../` paths are acceptable inside nested attachment
directories only when they still resolve inside the per-vulnerability bundle;
scripts must not depend on the submitter's full local repository layout.

## Example Finding Shape

```text
State: confirmed
Title: SSRF through file import URL fetch
Severity: High
Evidence: Docker reproduction observed attacker-controlled callback
Attacker condition: authenticated low-privilege user with import permission
Server condition: default import endpoint enabled, outbound network reachable
Security impact: confidentiality risk through internal service probing or metadata access
Real-world exploitability: the authenticated attacker controls the import URL;
the default server-side deny list allows private ranges; the effect is visible
as stored response content or callback traffic; Docker evidence verifies SSRF
reachability but does not claim code execution.
Bundle: confirmed/<vulnerability-slug>/
```

This is the shape of a confirmed record, not a promise that every audit will
produce one.

## Validation

Run the plugin selftest:

```bash
python3 scripts/selftest_plugin.py
```

Sync and test the installed Claude skill layout:

```bash
bash scripts/sync_to_claude_skill.sh
python3 ~/.claude/skills/zhulong/scripts/selftest_plugin.py
```

Codex user-level skill support is also available. It uses the same layout
contract, installed selftest, platform-neutral launcher, and repository-root
`AGENTS.md` guidance documented in
[`CODEX_SKILL_ADAPTATION.md`](CODEX_SKILL_ADAPTATION.md). The Codex installed
skill at `~/.agents/skills/zhulong/` is supported after syncing:

```bash
bash scripts/sync_to_codex_skill.sh
python3 ~/.agents/skills/zhulong/scripts/selftest_plugin.py
```

Validate one confirmed bundle:

```bash
python3 scripts/validate_report_bundle.py --bundle-dir <bundle-dir>
```

Default final bundle validation is fail-fast. When staging or final validation
fails and you need a diagnosis pass, explicitly opt in to the focused
all-errors collector:

```bash
python3 scripts/validate_report_bundle.py \
  --bundle-dir <bundle-dir> \
  --all-errors \
  --json \
  --output-errors <bundle-dir>/bundle-validation-errors.json
```

For confirmed bundle validation (`--bundle-dir`):

- `--json for confirmed bundle validation requires --all-errors`: add
  `--all-errors`. Omit `--output-errors` to print JSON to standard output.
- `--output-errors requires --all-errors`: add `--all-errors` to write the
  JSON report to the specified file. The parent directory must exist.
  Relative paths start at the current working directory. No `--json` is needed.

All-errors reports are diagnostics only. They do not repair bundles or confirm
vulnerabilities; fix the upstream contract, evidence, or reviewer materials,
then rerun validation.

Before creating final `confirmed/<slug>/` artifacts, fill
`<audit-workspace>/confirmed/.contracts/<slug>.bundle-contract.json` from
`assets/references/bundle-contract-template.json`, point its `render` section at
the selected source finding, and run:

```bash
python3 scripts/validate_bundle_contract.py \
  --repo-root <target-repository> \
  --workspace-dir <audit-workspace> \
  --contract <contract> \
  --all-errors
```

If preflight fails, fix the contract or upstream Docker evidence. Do not create
marker-only replay logs or patch direct-impact markers reactively. This
preflight is only a generation guard; final bundle validation remains
mandatory.

When CVSS is declared, preflight and final validation use `cvss==3.6` to
recompute the CVSS 3.1 or 4.0 base score. The declared score must match exactly
and agree with the reviewed severity. Only base metrics are supported;
temporal, threat, environmental, and supplemental metrics are rejected, as are
malformed vectors, unsupported versions, and a missing scoring dependency.
Install the package in the Python environment running the helpers. Omitting
CVSS does not require it. Validation never rewrites the vector, score, or human
verdict. Generated workspaces include the same shared check. In source-bound
bundles, the labeled DOCX vector and base score must match the validated review.

Then build through staging:

```bash
python3 scripts/build_confirmed_bundle.py \
  --repo-root <target-repository> \
  --workspace-dir <audit-workspace> \
  --contract <contract> \
  --language <zh-CN|en-US>
```

Do not hand-create final confirmed bundle directories. The wrapper renders a
single selected finding under `confirmed/.staging/<slug>`, runs final bundle
validation, promotes only after validation passes, and then runs batch
validation. Failed builds stay under `confirmed/.staging/` and must not be
called confirmed deliverables. Final audit finalization and the seeded variant
discovery gates remain mandatory.
The wrapper does not execute replay by default. It records replay-log provenance
for bundled evidence when available, and final validation decides whether the
registered replay log is a trusted transcript.

Validate all bundles in a workspace:

```bash
python3 scripts/validate_all_report_bundles.py --confirmed-dir <repo>/<audit-workspace>/confirmed
```

Before publishing a release, run:

```bash
cat docs/RELEASE_CHECKLIST.md
```

## Limitations

- Zhulong does not guarantee vulnerability discovery.
- Zhulong does not replace expert review or responsible disclosure judgment.
- Zhulong does not automatically log in to registries or silently substitute
  non-equivalent Docker images.
- Zhulong does not clean uncertain Docker resources or OMC teammate PIDs.
- Zhulong does not run a hosted backend, dashboard, database, vector store, or
  RAG service.

## Optional Final Recording Workflow

### Original Input Artifacts

When original PoC input screenshots are required, add `original_input` to the
renderer source finding, with `text_path`, `screenshot_path`, `title`,
`description`, and `caption`. Both paths must refer to that finding's declared
`attachments`: nonempty UTF-8 text up to 32 KiB without terminal control
characters, and an already captured PNG. Chinese reports require Chinese titles,
descriptions, and captions. The renderer neither infers complete requests from
PoC scripts nor draws or edits screenshots. Missing real material remains an
unmet delivery requirement; synthetic test images are not substitutes.

In the historical Pillow text renderer, drawing Chinese body text with Menlo
produced missing-glyph boxes. Using a font with the required Chinese glyphs
corrected those lines. The current core does not ship that renderer. A window
capture records the text as displayed; it does not run Pillow's font selection.
Inspect the original PNG before embedding it. If the window itself shows boxes,
change its display font and capture again. Prefer ASCII `<REDACTED>` in HTTP
headers; Chinese placeholders are also supported.

The renderer preserves attachment bytes, writes
`attachments/original-input-evidence.json`, and embeds the original image in the
DOCX between its title, description, original-text path, and caption. Validation
checks attachment hashes, actual embedded image bytes, and adjacent paragraph
positions, and compares every declaration field with bundle-local `findings.json`.
The binding file is not a second source of facts; removing it while the finding
still declares original input is rejected. The root helper displays the text before the existing
`code_or_trigger_context` checkpoint; recording validation also requires that
text in the current runtime transcript. The final ZIP retains existing
byte-for-byte checks for every bundled file.

Legacy bundles may omit the declaration, but declarations must be complete when
present. Use `--require-original-input` on the report validator, recorder, or
recording validator when this delivery is required. Deleting the declaration
does not make a legacy bundle satisfy the requirement. Hashes, DOCX relationships,
and transcripts establish artifact consistency, not authentic capture, actual
input transmission, or complete readable text in the video. Inspect the actual
video separately; no recording stage or confirmation authority is added.

### Standalone Static Qualification

When portable standalone or replay-ready delivery is requested, pass
`--require-standalone-replay` to the existing `build_confirmed_bundle.py` command;
it forwards the same core qualification before promotion. Ordinary static-only
packaging may omit it, without claiming standalone readiness. Static promotion
never replaces authorized fresh provisioning/replay from a clean final-bundle
copy and exact owned cleanup. Without that execution, runtime acceptance is
NOT_RUN; the build manifest cannot attest runtime success.

`validate_report_bundle.py --require-standalone-replay --bundle-dir <bundle>`
adds static provisioning checks to ordinary bundle validation. It merges ordered
`-f` files and checks every service,
including dependencies. Each needs a bundled build context and Dockerfile or an
immutable `@sha256:<64 lowercase hex digits>` image reference. Ordinary bundle
validation continues to accept otherwise valid historical tag-only attachments.

Build-backed `up`/`run` qualification requires explicit `--build` or
`pull_policy: build`, even if an earlier command says `build`. Literal Dockerfile
COPY/ADD inputs are checked for presence and safe file/directory types in both
modes. Strong qualification supports literal shell/JSON source lists and copies
from declared earlier stages; source expansion, globs, remote ADD, external-stage
COPY, continuations, parser directives and active ignore files are unsupported.
Strict checks also reject direct RUN download/acquisition commands (including
curl, wget and Git fetch/clone), remote URL forms and RUN instruction options.
Adding a checksum command elsewhere does not qualify a download. The existing
complete dependency-resolution template remains supported after its input and
integrity checks; other download forms must deliver local COPY/ADD inputs.
These bounded checks do not infer arbitrary RUN dependencies, imports, module
completeness or successful builds. Immutable image alternatives do not require
an archive or lock.

Within each helper, `exec` requires earlier detached or `--wait` startup of the
same service, ordered Compose files and project name. Relative aliases and
implicit/explicit references to the same default file match. Delivered
dependencies count unless `--no-deps` is used; `down` clears the matching startup
state for that project across file selections. Foreground `up`, `up --no-start`,
`build`, and one-off `run` do not satisfy
a later `exec`; unsupported selection flags such as `--scale` fail closed.
Build-only qualification still checks build inputs without claiming startup.
One-off `run` remains valid on its own, and read-only `ps`/`logs` do not establish
startup. Generated helpers use the renderer-owned project name, including its
removal of declared `-p` values. These are static ordering checks, not observations
of running containers or readiness.

New generated detached direct `docker run` fails with
`REPLAY_STARTUP_UNSUPPORTED` instead of implying readiness. The supported direct
foreground option grammar accepts explicit known options and a literal image;
unknown or ambiguous options fail, while image-command arguments are not parsed.
Compose startup accepts exact `-d`, `--detach` and `--wait` flags; boolean or
clustered variants fail generation and strong qualification, not historical ordinary reading.
Generated Compose startup retains its independent bounded health wait; failure
collects a finite log tail and stops before later proof commands. Helpers require
host Python 3 for public-output normalization and fail before provisioning with
`REPLAY_TOOL_UNAVAILABLE` when it is absent. New runtime logs are explicitly
normalized reviewer displays: bundle paths use `<bundle-root>` and recognized
host paths use `<host-path>`. Original historical logs and quoted source bytes
are not rewritten. Path normalization is presentation, not new runtime proof.

Every bundle-root `.sh` file must match one of two supported forms:

- A minimal handwritten script: blank lines, comments, optional first-line
  `#!/bin/sh`, exact `set -eu`, and direct literal `docker compose` /
  `docker-compose` commands only. Function definitions, assignments, wrappers,
  display commands, continuations, heredocs, and all other execution forms fail
  with `REPLAY_PROVISIONING_UNSUPPORTED`, regardless of filename or keywords.
- A declared generated helper: its entire UTF-8 content must equal the current
  production renderer's output reconstructed from bundle-local `findings.json`
  and that artifact's generation options, in either supported language. Every
  reproduction command must independently satisfy the literal command grammar.
  Modified functions, appended commands, and code-preview heredoc terminators
  fail; a generator name or self-reported hash alone grants no exception.

The literal grammar allows ASCII letters/digits and `_./:@=,+%-`, spaces/tabs
between words, and single/double quotes around literal words (including spaces).
It allows Compose `up`, `run`, `build`, `pull`, `down`, `ps`, `logs`, `config`,
`version`, and `exec`; shell expansion and operators are not supported. At least
one `up`, `run`, or `build` is required in the action position; argument words in
`ps up` or `logs up` do not count. The generated helper's own display,
logging, checkpoint, and bounded readiness code is accepted only by full-content
matching, not by function names or display-command prefixes. Older or customized
helpers may need regeneration; ordinary validation is unchanged.

Qualification supports a limited Compose field set and project-owned default
networks/volumes. Declared external resources, direct `docker exec` dependencies,
and unsupported build inputs fail. This is finite static qualification, not a
shell interpreter or an execution sandbox. In particular, accepting Compose
`exec` does not prove its service was started earlier. The check does not resolve
the actual host PATH, Docker/Compose environment or implicit configuration,
verify the actual execution order, or prove image availability, offline operation,
successful builds, health checks, or replay. The builder's five runtime stages
remain `not_executed`.

### Build-Only Dependency Compatibility

A generation contract may opt into `dependency_resolution.kind =
"npm-static-build-v1"` for a static frontend built with npm. Historical bundles
without this declaration remain readable; they gain no dependency-resolution or
runtime-success claim. Other package managers, workspace packages, install
scripts, custom Dockerfiles and server-side npm deployments are outside this form.

The declaration records `purpose: "build_only"`, the same `tested_ref` as the
source binding, digest-pinned `build_image` and `runtime_image`, an explicit
credential-free HTTPS `registry`, `service`, and `output_dir` (`dist` or `build`).
Its `source_archive`, `original_manifest`, `original_lock`,
`compatibility_manifest`, `compatibility_lock`, `dockerfile`, and `compose_file`
each contain `path` and `sha256`. The two original npm paths refer to
`package.json` and `package-lock.json` inside the archive; the other paths refer
to delivered files. Deliver them with the existing `bundle_root_artifacts` or
`environment_files` declarations. Do not edit the original source or lock.

Preflight binds `source_archive` to the exact uncompressed
`git archive --format=tar <tested_ref>` bytes. The separate compatibility manifest
may change only `overrides`, using exact package versions. The separate v3 npm
compatibility lock must preserve the root dependencies, lock every package to a
version, registry URL and integrity digest, and contain those overrides at the
declared versions. Supply a reviewed lock; the builder does not generate one or
guess compatible versions. Registry URLs cannot carry credentials, queries or
fragments. Project `.npmrc`, shrinkwrap files and installed dependencies are not
supported. No private registry credentials belong in these files.

The full byte comparison with `git archive --format=tar <tested_ref>` requires
the original repository at generation-contract preflight. Once the bundle is
detached from that repository, bundle-side validation checks archive structure,
declared inputs and existing digest bindings; it cannot independently establish
that every member came from that commit. Self-reported hashes and hash chains
are not source authentication. Independent provenance confirmation still needs
the original repository or a trusted external provenance anchor.

`scripts/dependency_resolution.py:expected_dockerfile(spec)` returns the complete
supported Dockerfile. It unpacks the original archive in a build stage, copies
the separate compatibility manifest and lock, runs `npm ci --include=dev
--ignore-scripts` with explicit registry and null user/global config, then
`npm run build`. Only the static output is copied into `/usr/share/nginx/html/`
in the final image. The validator requires exact template bytes, input hashes,
and a root Compose file whose service builds this Dockerfile from `.` without
args, target, alternative image or ignore files. Replay must explicitly build
that service using only this Compose file: `build [--no-cache] <service>` or
`up --build [-d] <service>`. Declared but unused constraints fail validation.

For this declared form, newly generated replay helpers compare all five delivered
input digests before their first Docker call: the source archive, compatibility
manifest and lock, Dockerfile and Compose file. Missing, changed, linked or
non-regular inputs stop with `REPLAY_INPUT_HASH_MISMATCH`; the check writes
nothing. It uses the existing `dependency_resolution` declaration, not arbitrary
historical source manifests. It does not authenticate the source or prevent a
trusted workspace owner from changing inputs after the check.

The builder records these delivered resolution inputs separately from its
non-delivered `build_inputs`. Static checks and hashes do not prove npm executed,
that an image is available, or that the package builds or starts. Keep build,
startup, health check, local replay and clean-room replay results separate; all
five builder runtime statuses stay `not_executed`. Until a fresh build, startup
and health check succeed using only the delivery, do not describe it as
independently replayable. A no-cache build is not proof of offline supply.

### Recording And Validation

The ordinary confirmed-bundle path ends at Docker/report validation. Final
screen recording is a separate opt-in path and does not turn an ordinary
confirmed finding into a recording-ready or submission-ready artifact.

When reviewer feedback asks for a complete reproduction video, consult
`Recording-completeness rejection` in the external `zhulong-bundle-review`
skill and `Reviewer-Facing Screen Set` in the external `zhulong-record-bundle`
skill. Their checklist covers software name/version, exploitation, original
PoC input, and script execution in the video itself; updating only the DOCX
does not satisfy that feedback. This platform-neutral review checklist adds no
hard-failure condition and does not require recording for ordinary delivery.

For desktop recording, explicitly invoke the separate `zhulong-record-bundle`
skill with `--zhulong-root` pointing to the core source or installed skill.
The recorder uses capture-helper to capture its own window.

The core does not control OBS or Terminal, install the recording skill, or
delegate automatically. Ordinary delivery does not require it. The old core
`scripts/auto_record_bundle.py` only reports this move and exits nonzero except
for help; it does not read bundles or create staging.

The separate recorder resolves canonical identity from bundle-local `findings.json`,
`validity-review.json`, `verification-evidence.json`, and source-bound contract
material. It requires the generated root helper's
`identity`, `code_or_trigger_context`, and `final_impact` checkpoint protocol.
The helper writes events only into a recorder-owned temporary directory; the
recorder verifies the source and window, captures live checkpoint images outside
the bundle, and acknowledges each event. A helper without this protocol fails
closed in recording mode. When recording variables are absent, ordinary replay
does not wait for an acknowledgement. Acknowledgements are parsed as JSON
semantics, not compact-text fragments: the helper requires an ordinary,
recorder-owned ack file whose object has the exact protocol version, `ack`
status, stage, integer sequence, and expected marker. Pretty or compact JSON,
whitespace, and key order do not change that protocol.

The recording validator extracts frames from the final encoded video, checks
non-black content, timestamps/holds, and conservative similarity to the live
source images. Each stage's `recording_time_observations` is a recorder-supplied
consistency claim that can fail closed or improve an error diagnosis, but is not
independent visual proof of encoded content. It creates exactly:

```text
attachments/evidence/screenshots/01-target-identity.png
attachments/evidence/screenshots/02-code-or-trigger-context.png
attachments/evidence/screenshots/03-final-impact.png
```

It recomputes screenshot hashes/dimensions and requires registration in
`verification-evidence.json`, `attachments/reviewer-evidence-index.json`, and
the attachment inventory. The final `recording-evidence.json` is strict and
records identity, media, replay, capture source and window, checkpoints,
registration, and archive readiness. The core still reads historical OBS metadata:
schema v1 retains the `obs` field for source and window identity.

`--finalize` requires `--checkpoint-dir` and performs full recording-time
validation: it recomputes the live-checkpoint/final-frame relationship before
recording promotion authority. A later invocation without the checkpoint
directory is deliberately `artifact_only` revalidation; it can recheck hashes,
inventory, screenshots, and archive consistency, but cannot establish a new
recording-time content proof.

Promotion is transactional. Recording output and staging remain outside the final
bundle; the staged bundle is checked by `validate_report_bundle.py` and
`validate_recording_evidence.py` before bundle/video promotion. Archive creation
is opt-in: recording-only delivery needs no ZIP and must not be marked
submission-ready. Any existing ZIP is left untouched and may describe a previous
recording. When a submission archive is explicitly requested, its
temporary UTF-8 ZIP must also pass `testzip()`, required-entry, manifest-hash and
size checks before the bundle directory and ZIP are atomically promoted.
Replay, frame, requested archive, or promotion failure leaves the original
bundle/video/screenshots/ZIP byte-identical and retains a labelled unpromoted
recorder session. The maintained recording implementation lives in the separate
`zhulong-record-bundle` source, not in the core or a generated core installation.

When a recording ZIP is supplied, the core validator rejects known Office temporary files and macOS metadata in either the bundle directory or the ZIP without deleting any files.

`--keep-unpromoted-archive DIR` is optional and never writes a final-named ZIP.
Only if a later promotion failure occurs after the staged ZIP has fully passed
validation does it copy that unpromoted diagnostic archive to the explicit
bundle-external directory; it never overwrites an existing diagnostic copy.
The legacy `--zip-on-fail` flag emits a deprecation warning and creates no
failure archive.

## Root Skill kernel and phase references

The root `SKILL.md` is intentionally limited to product boundaries, core safety
invariants, lifecycle authority, phase-reference loading, the confirmed bundle
path, canonical finalization, and opt-in recording. Detailed phase operations
live in the baseline `audit-phase-*.md` references and
`audit-continuation-state.md`.

`assets/root-skill-rule-inventory.json` records why each former root rule is
retained or moved and binds it to production schema, validators, gates, fixed
wrappers, the kernel, references, and selftests. Validate the relationship with:

```bash
python3 scripts/validate_root_skill_rule_inventory.py \
  --skill-root . \
  --inventory assets/root-skill-rule-inventory.json \
  --json
```

A moved hard constraint requires a real production carrier; documentation,
references, inventory, and selftests are not production authority. Phase
references are catalog baseline modules, but `mandatory` remains planned reading
priority only. It does not prove an Agent read, understood, applied, or completed
a reference and grants no execution, confirmation, promotion, recording, or
finalization authority. See
`docs/runner-contracts/root-skill-kernel-r1.md`.

## Authority-bound completion and verification-wrapper boundary

Completion is a substantive evidence-chain decision, not a count of state fields,
validated bundle directories, or self-authored Markdown. For a confirmed result,
the read-only completion helper requires a one-to-one chain:

```text
candidate.json -> verifier-verdict.json -> candidate disposition -> confirmed bundle
```

The candidate and verifier are revalidated by their production validators. Their
candidate IDs, target references, verdict/status, Docker-confirmed status, and
evidence fields must agree; Candidate R2 records also bind the candidate file
SHA-256 and fingerprint. A bundle's
`validity-review.json.source_binding.materials.verifier_verdict` must be a safe,
workspace-relative regular file and must point to exactly one passed disposition.
The standalone bundle validator remains necessary but is not sufficient.

Before delivery, check the whole workspace without writing to the ledger or
finalizing the audit:

```bash
python3 scripts/audit_disposition.py --workspace-dir <audit-workspace> --check-pairing
```

If a confirmed disposition has no matching validated bundle, the error
identifies the verdict by its workspace-relative path. If packaging is still
in progress, rerun the check after promotion. If two bundles reference the
same verdict, correct the duplicate binding even if the counts match.
Passing this check alone does not complete the audit.

For `completed_no_confirmed_findings`, every discovered candidate must have one
production-valid terminal verifier disposition and only `false_positive` may
permit nonconfirmation. Candidate, unverified, blocked, missing, duplicate, or
orphaned records remain blocking. When there are no candidate files, R2 requires
an existing production-valid Recon coverage result (with no gaps or blockers)
that proves the reviewed surface; an arbitrary boolean or hand-written “no
findings” note is not a substitute. The same read-only predicate is consumed by
the finalizer, handoff derivation, workspace validator, and finalization assertion.

Legacy R1 workspaces remain readable and their historical completion fields are
not silently migrated. New R2-only transition intent is rejected by automatic
R1 writing; a real R1 producer must pass `--protocol-mode legacy-r1`, and the
write result reports compatibility/ignored-field diagnostics. This compatibility
does not describe the workspace as R2 verification-complete.

The independent verifier's default, `--dry-run`, and `--no-execute` paths do not
run a PoC. Without `--out`, they write a diagnostic to
`verifier/<candidate_id>/diagnostics/<run_id>/verifier-diagnostic.json`; this is
separate from the candidate-scoped `verifier-verdict.json`, and a repeated
diagnostic `--run-id` is refused. Non-execution `--out` cannot use the filename
`verifier-verdict.json`. Only the explicit `--allow-execute` opt-in, with
`--execution-input`, a new explicit `--run-id`, and synchronized
`verification/running` state, publishes the canonical candidate verdict. It
currently supports only a fresh Candidate R2 run with an ordinary Docker
target and `log_pattern`; it does not resume or overwrite prior output.

The fresh run snapshots the tested source commit and invokes the production
wrapper with networking disabled. Snapshot files are read-only; executable Git
files retain their execute bit. The `poc/<run_id>/source/` subtree remains
project data after failed or interrupted runs, and shared named-file discovery
excludes it without requiring a successful run binding. On handled failure,
cleanup removes only empty placeholders confirmed to belong to this invocation
whose current identity and contents still match the recorded expectation; if
rollback replaced the inode, the replacement identity is verified first. If
ownership or contents cannot be verified, or the process is forcibly stopped, a
placeholder may remain. A leftover canonical reservation can block later fresh
runs even with a different `--run-id`; retain the failure evidence and inspect
it rather than deleting or overwriting the path blindly. Review text, source
tokens, and oracle descriptions are supplied metadata: they cannot verify
reviewer identity, prove an attacker can reach the relevant entrypoint, or
automatically validate the claimed impact. For a workspace
nested in its target repository, pass that repository explicitly with
`--repo-root`; the portable target keeps
`target.repo_root: .`, which is required in this mode and is not resolved
relative to the target file. Without the flag, existing target-file-relative
resolution is unchanged. Prefer a normalized absolute path; relative paths use
the invocation CWD, and `..` or symlink components reject. Journal events and
failed-run evidence are retained. See the
[Independent Verifier R1 contract](runner-contracts/independent-verifier-r1.md)
for the full contract and recovery limits.

To inspect verdict source material, run
`python3 scripts/validate_verifier_verdict.py --candidate <candidate> --workspace-dir <workspace> --json <verdict>`.
The derived-only `origin` separates the declared `evidence_level`, verdict and
verification status from `run_material` and `reviewer_identity`. Disposition
validation exposes the same diagnostics in `verifier_origins`; it does not
persist them in the ledger or change confirmation, promotion or terminal rules.

`run_material.status=consistent` means the referenced local run binding has
matching candidate, target, preserved input, PoC, source-manifest file and output
digests, command/case/receipt associations, and validated journal sequence and
prefix references. Reads are bounded and reject unsafe paths and file types.
This checks local artifact consistency only; it does not authenticate the writer
process, actual Docker execution, or reviewer identity. It does not rerun the
oracle or independently judge entrypoint reachability and impact.
The `checks` list names this scope; snapshot modes, extra unlisted snapshot files
and the producer's full execution safety policy are not revalidated here. Checks
stop at the first inconsistency; the list is not a per-check execution or pass receipt.
Source diagnostics are produced only after the existing verdict validation passes.
For those documents, a declared missing, unsafe or mismatched binding yields
`inconsistent` and diagnostic codes;
historical documents with no binding yield `unknown` and remain readable under
the existing validation rules. Self-written source labels do not establish a run.

`review_basis.input_review_metadata` references the preserved execution input by
path and SHA-256. Optional `--review-record <workspace-relative-path>` separately
adds an `operator_supplied_reference` to an existing record, also by path and
SHA-256 only. This reference does not establish that the record reviewed this
verdict. Neither reference authenticates a human or independent reviewer;
`reviewer_identity` remains `unknown`. No record content is printed. Without
`--workspace-dir`, run provenance remains `unknown`.

The verification wrapper validates the case identifier and evidence directory
before it creates evidence, reads authority, invokes Docker, or runs a PoC. Case
IDs must start with an ASCII letter or digit and contain only ASCII letters,
digits, `.`, `_`, and `-`; dot components, separators, whitespace, control
characters, and leading-dot IDs are rejected. The evidence path must normalize
exactly to `<workspace>/evidence/<case-id>` and cannot traverse symlink or
non-directory ancestors. A workspace with neither journal nor state view is
blocked with `AUTHORITATIVE_STATE_MISSING` before execution. Docker cleanliness
checks have no production success bypass; the former test-only skip variable is
unsupported.

### Closure security boundary rules

The verification wrapper owns control evidence. `verification-result.json`,
`command.json`, sandbox status, `stdout.log`, `stderr.log`, and authority
references are created or replaced with host-owned, identity-checked file
descriptors and same-directory atomic publication. `/workspace/evidence` is
read-only when it is mounted into a Docker-run case. `/workspace/output` is a
fixed 64 MiB container tmpfs used only as non-authoritative scratch, not a
writable host bind. New executions never import container files or create
`container-output`; historical bundles containing it remain read-only
compatible. The host runs one explicit foreground command and derives
completion from the Docker CLI exit/deadline/signal result. The oracle reads
bounded bytes held by the host capture descriptors, never reopens a
container-replaceable pathname.
Symlink, hardlink, FIFO, directory, ancestor drift, and running pathname
replacement therefore fail closed and cannot write `stage-status.json` or
turn a case into `confirmed_in_docker`. Compose cases receive the same host
capture treatment; writable binds overlapping workspace control paths are
rejected.

Sandbox preflight is a proof obligation before any evidence or Docker side
effect. A relative Compose path is resolved from the canonical audit workspace,
not caller CWD, then copied into a one-use host-owned snapshot set. The ordered
snapshot manifest binds logical source, SHA-256, size, and file identity.
Preflight and every Compose config, pull, and run consume those same bytes with
the workspace as explicit project directory; source mutation cannot change the
run, while snapshot identity drift fails before the service command.

The Compose policy is a closed subset. Top-level input contains only `version`
and `services`; every service declares literal `privileged: false`. Anchors,
aliases, merges, interpolation, unknown fields, build/host-file/include,
`pid`/`ipc`/`uts`/`cgroup`/`userns_mode`, capability/device/security-option,
and named/anonymous/external volume forms are rejected. If a service declares
`network_mode`, it must be the exact static string `none`; omission is allowed
because the host-owned lifecycle override supplies `none`. The selected service
must exist, any `depends_on` field is rejected, and `restart` is absent or
exactly `"no"`. Target-defined labels cannot use the reserved
`org.zhulong.*` or `com.docker.compose.*` namespaces. Host binds are limited to the target repository at
`/workspace/target` read-only and workspace `poc/` at `/workspace/poc` read-only.
The current case's output is provided only by the fixed `/workspace/output`
tmpfs as non-authoritative scratch. New executions do not read container files
or create `container-output`; historical bundles remain readable. The selected
service and docker-run invocation use the exact `logging.driver=none` policy,
and the host starts one foreground command with an explicit argv. No other
host path is permitted, even read-only.
Extra Docker arguments cannot override resources or isolation. Dedicated
`--memory`, `--cpus`, and `--pids-limit` values are positive and bounded by
`docker-case-policy-v2` (16 MiB through 2 GiB, 0.1 through 4 CPUs, and 1 through
1024 PIDs; defaults remain 512 MiB, 1 CPU, and 256 PIDs). Docker-run records
the requested static `none`, `bridge`, or non-host custom network in its schema-2
receipt and rejects control characters and unsafe names. Compose derives
`network_mode: none` independently of the Docker-run network option. A passed preflight proves only this execution
boundary; it does not prove a PoC, oracle, verdict, bundle, or finalization
result.

Each invocation receives a random case token, an exact container name, and a
unique Compose project name in a host-owned receipt. Compose execution adds a
last host-owned override that sets the selected service's `network_mode` to
`none`, binds that value into the receipt policy, and validates the production
merged configuration for missing or drifted network policy before the service
starts. It uses `-p`, `--name`, and `--no-deps`, and image
inspection or an explicitly requested pull applies only to the selected service.
New receipts use schema 2 and `docker-case-policy-v2`. Exact schema-1
`docker-case-policy-v1` receipts are historical cleanup-only inputs: cleanup
may inspect and remove their exact owned resources, but config validation,
authority, result publication, and new preparation reject them.
Normal exit, failure, timeout, `SIGINT`, `SIGTERM`, and evidence errors share
the same idempotent cleanup. Bounded stdout/stderr
capture terminates the whole Docker process group at the 16 MiB per-stream
limit, before any result is eligible for publication. Cleanup enumerates
resources for inspection but removes
only identities carrying the exact receipt token or exact unique project label;
it never uses a prefix, wildcard, label selector, or prune. Container, network,
and volume residue must be zero for three consecutive observations before
`verification_case_completed` can be committed. Pinned Compose cleanup runs
before result publication and the verification event; cleanup uncertainty
returns `DOCKER_CASE_CLEANUP_FAILED`, clears the oracle result, and keeps the
case blocked.

Bind-source identity is checked before filesystem resolution. Relative sources
are interpreted lexically from the canonical audit workspace, parent
components and path aliases are rejected, and every existing component of an
allowed target-repository or `poc/` path is verified with `lstat` as a real
directory. `/workspace/output` accepts no host bind; it is provided by the
fixed-size container tmpfs, while the host-owned staging directory is created
only by a safe directory helper and checked again before Docker access.
Bootstrap performs the same fail-closed checks before any workspace write, so a
pre-existing symlink, regular file, FIFO, socket, device, or other
non-directory entry cannot be followed.

The wrapper repeats the host-bind directory check before each Compose
`config`, `pull`, and `run`, and compares the low-sensitivity directory identity
captured by the previous check. The versioned identity keeps stable device,
inode, type, mode, uid, and gid for every existing path component separate from
the leaf directory's mtime and link-count observations. Stable identity changes
always fail closed. Target and `poc/` observations also remain strict. This is
revalidation, not an atomic host-path pin: the supported platform boundary
trusts the workspace owner not to replace a directory concurrently during the
short host-side check-to-Docker interval. The implementation does not claim to
close that OS-level TOCTOU window.

Initial probes remain advisory and candidate-only. Maven and Gradle project
evaluation and target-configurable golangci-lint plugin loading are not run on
the host without a separately audited fixed Docker wrapper. They are recorded
as `skipped_requires_isolation`, which is not a pass and does not authorize a
manual equivalent command. npm is invoked with lifecycle scripts disabled and
Go package loading is forced read-only for module files. Bootstrap workspace
names remain one safe ASCII directory component and the destination must be a
direct child of a real target directory.

`blocked_verification.py` first consumes structured verification results,
verdicts, dispositions and normalized events. An unresolved identity-specific
`blocked_*`, timeout, unsafe-sandbox, missing-image/runtime, or authority-event
failure blocks completion. A complete producer-shaped pre-execution
`blocked_state_precondition` record is the narrow exception: it can be marked
recovered only by a later authoritative R2 transition bound to the same case
or evidence reference, entering `verification/running` or
`severity_escalation/running`. The recovery timestamp must be strictly later;
second-level timestamp equality is not treated as proof of ordering. This
exception does not resolve Docker/runtime, authority-event, or safety blockers.
For other unresolved Docker/runtime blockers, only a later structured result
for the same case or candidate identity can resolve the blocker.
R2 verification-stage `blocked`/`block` events and explicit
`docker_gate_blocked` events remain material; only the finalizer's derived
`finalization_failed` failure record is excluded. Text scanning is a conservative
fallback for historical R1 workspaces and skips examples/resolved sentences.
The producer's `verification_case_blocked` event is still recognized as a
blocker by name in `verification`, `severity_escalation`, and the legacy
`candidate_verifying` form.

Publishable R1 text, `tested_ref`, handoff and checkpoint fields share the
portable classifier. Local absolute paths, credentials, private keys, tokens
and control characters are rejected before append/publication; the raw value
is never returned. Normal SHA-1/SHA-256 refs, tags, branches, URLs without
embedded credentials and workspace-relative evidence paths remain valid. New
R1 state uses logical workspace/repository labels rather than parsed host
paths.

The Tool Registry treats `prohibited` as an exclusive boundary: effects,
wrappers, authority, active network and planner capabilities must all be
empty/prohibited. Finalization requires a safe current
`docker/docker-cleanliness-status.json` with `clean=true` and `strict=true`.
The `finalization_succeeded` event must bind its relative path, SHA-256,
workspace and `checked_at`; missing, stale, symlinked, mismatched or manually
paired status evidence fails the assertion.

`audit-disposition.json` is published through the host-owned safe I/O path.
The writer rejects unsafe ancestors and non-owned, linked, or non-regular
targets; writes a same-directory temporary file; fsyncs the file; performs an
identity compare-and-swap; atomically replaces the target; and fsyncs the
directory. It then safely reopens the published object and validates its disk
bytes, schema, candidate/verdict bindings, and applicable one-to-one
confirmation chain. A write, fsync, replace, CAS, or post-write validation
failure restores the prior ledger bytes or reports a distinct rollback error.

On a successful finalization path, handoff artifacts are built and
validated against the exact projected terminal journal/state snapshot before
`finalization_succeeded` is appended. The terminal event is the last authority
commit; later checks are read-only. If the journal append succeeds but the
state view update fails, the journal remains authoritative and the diagnostic
requires an explicit state rebuild. Rerunning the finalizer on a consistent
completed workspace is byte-preserving and does not rerun Docker checks or add
another terminal event; authority or derived-artifact drift fails closed and
requires an explicit recover or reopen action.

#### Editing `SUMMARY.md`

During initial finalization, the finalizer creates a placeholder if
`SUMMARY.md` is missing. If the file contains
`<!-- zhulong_completion_summary_placeholder: 1 -->` anywhere, the finalizer
regenerates the entire file. It preserves an existing file without that marker.

Remove the marker when you replace the placeholder with your own summary.
Edits do not change the validated facts, the terminal state or what qualifies
as evidence.

On a `completed` workspace, the check is read-only and fails if the file is
missing. A marked summary must match the text generated from validated
inputs byte for byte, or the check fails with `COMPLETED_WORKSPACE_DRIFT`.
An unmarked summary skips only this comparison.
