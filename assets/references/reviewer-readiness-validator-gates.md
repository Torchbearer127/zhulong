# Reviewer-Readiness Validator Gates

## Purpose And Boundary

Reviewer-readiness gates improve the quality of final confirmed-bundle review
materials. They are final-bundle quality gates: they do not discover
vulnerabilities, do not prove vulnerabilities, do not replace Docker evidence,
and do not turn candidate, scanner-only, static-only, blocked, or unverified
material into confirmed findings.

These gates must only add stricter rejection for reviewer-facing overclaims,
thin context, or unreadable replay helpers. They must never weaken existing
confirmed-bundle acceptance rules. Docker reproduction and successful final
confirmed-bundle validation remain required for confirmed status.

## Optional Provisioning And Original Input Gates

`--require-standalone-replay` is a static input qualification gate, separate from
ordinary bundle acceptance. `REPLAY_PROVISIONING_UNPINNED` rejects a Compose
service without bundled build inputs or an immutable digest, including dependency
services after ordered file merging. `REPLAY_PROVISIONING_UNSUPPORTED` rejects
external resources and forms outside the finite script subset: minimal literal
Compose-only shell, or a whole helper reconstructed by the current production
renderer from bundle-local finding/artifact options with each reproduction
command separately qualified. A generator label, function name, display prefix,
or self-reported hash does not authorize unknown execution. Unsupported custom
shell fails explicitly rather than depending on keyword matches. Strict checks
reject direct Dockerfile RUN downloads outside the checked dependency template.
`REPLAY_STARTUP_MISSING` rejects Compose `exec` without a matching earlier
service startup in the same helper. See the
workflow details for the precise grammar. A legacy
tag-only attachment remains valid in ordinary mode; missing build inputs remain
invalid in both modes. Neither result attests build, startup, health, replay,
offline availability, or clean-room execution; host PATH/Compose environment,
implicit configuration, and actual runtime ordering are not resolved by this check.

`ORIGINAL_INPUT_INVALID` rejects incomplete declared original-input material,
changed text/image bytes, or a DOCX without the actual supplied image and adjacent
reviewer text. The declaration is optional for legacy bundles, but
`--require-original-input` makes absence an error for requested delivery. A
synthetic screenshot can test the mechanics; it cannot attest authentic request
capture. Existing recording replay checks reject a transcript missing the
declared original text, while actual video readability still needs review.

Regression carrier: `scripts/selftest_original_input_and_provisioning.py`, run in
source and temporary installed layouts. It uses isolated generated bundles and
Docker substitutes, not real Docker, PoCs, OBS, or network execution. See the
workflow details for the supported subset and artifact declaration fields.

## CVSS Base-Score Consistency

Preflight and final bundle validation share `scripts/cvss_validation.py` and
use `cvss==3.6` to recompute declared CVSS 3.1/4.0 base scores. A valid vector
with the exact computed score remains accepted; a wrong score is rejected even
when it stays in the same severity tier. Non-base metrics are unsupported.

Stable issue codes: `CVSS_SCORE_MISMATCH` for a conflicting declared score,
`CVSS_INVALID` for malformed or unsupported declarations, and
`CVSS_DEPENDENCY_MISSING` when the scoring package is unavailable. All three
are collectable in `--all-errors` mode. CVSS omission needs no dependency;
historical findings may infer the version from the vector prefix. Contracts
continue to require an explicit version. No score, vector, or human verdict is
rewritten. Source-bound DOCX vector and base-score fields must match the review.
A correct score does not establish vulnerability validity.

Regression carrier: `scripts/selftest_issue58_cvss.py`, including source and
generated workspace layouts, builder preflight, and direct findings changes.
Tests use anonymous temporary fixtures and Docker denial stubs.

## SSRF Impact Overclaim

Purpose: keep SSRF impact wording aligned with the artifact-backed oracle.
Callback-only evidence supports a bounded outbound-request reachability claim,
not response content exposure, configuration leakage, credential disclosure, or
sensitive-data exposure.

What it prevents: a report, supplement, replay log, or reviewer index claiming
stronger SSRF impact than the bundle artifacts prove.

False-positive boundary: concise callback-only reports are accepted when they
state the verified boundary and explicitly avoid stronger exposure claims.
Stronger impact claims are accepted when the bundle contains concrete
artifact-backed oracle lines for response/configuration/credential/sensitive-data
exposure.

Accepted example: "Docker replay observed an attacker-controlled listener
callback. This bundle only claims outbound request reachability and does not
claim response content, configuration, credential, or sensitive-data exposure."

Rejected example: a replay log only shows "callback received" while the report
claims response content exposure, credential leakage, or sensitive-data exposure
without an artifact-backed oracle token.

Stable issue code: `SSRF_IMPACT_OVERCLAIM`.

Why it does not weaken confirmed-bundle gates: it narrows claims to the proven
impact tier or rejects the bundle. It does not accept any bundle without Docker
evidence or final validation.

## Code Context Minimum Quality

Purpose: make confirmed DOCX reports and reviewer material show enough source
context for a reviewer to understand the vulnerable chain.

What it prevents: sink-only one-liners, placeholder headings, or prose-only
context that hides the attacker-controlled input, propagation or branch,
dangerous sink, and missing or insufficient guard.

False-positive boundary: compact reports are accepted when they include a
project-relative path, line number or line range, multi-line code-like snippet,
input-to-sink explanation, missing guard, and verified impact boundary. If exact
line information is unavailable, the allowed case must explicitly justify that
unavailability while still supplying real source context.

Accepted example:

```text
src/import/fetcher.py:41-48
url = request.json["url"]
if not deny_private_host(url):
    body = requests.get(url, timeout=3).text
    return {"preview": body[:200]}

The attacker controls url. It reaches requests.get through the import path. The
private-network guard is incomplete, and Docker evidence only proves the stated
SSRF impact boundary.
```

Rejected example: `Key Code Context 1`, `待补充`, or a single sink-only line such
as `requests.get(url)` with no source path, line metadata, propagation, guard,
or impact-boundary explanation.

Stable issue code: `CODE_CONTEXT_MINIMUM_QUALITY`.

Why it does not weaken confirmed-bundle gates: it rejects thin reviewer context
for otherwise generated bundles. It does not relax Docker evidence, bundle
shape, or confirmed-only routing.

## Replay Helper Pause Contract

Purpose: keep the bundle-root replay helper readable for human reviewers and
screen recordings, not just machine automation, while keeping visual pauses
separate from functional readiness timing.

What it prevents: helpers that rush through identity, code context, analysis,
impact boundary, proof output, or evidence summary screens without readable
checkpoints; helpers that reuse reviewer pause variables for service readiness,
health polling, process startup, retry, or backoff waits; helpers that print a
machine-local evidence log path when a bundle-relative path is available.

False-positive boundary: quick mode may shorten pauses, and reviewers may set
`REVIEWER_PAUSE_SHORT=0 REVIEWER_PAUSE_LONG=0`, but the helper must still expose
overrideable pause variables and keep pause calls around reviewer-relevant
checkpoints. Functional waits may be shortened only through independent
readiness/backoff variables. Generated detached Compose startup uses
`READY_TIMEOUT_SECONDS`, configured through `ZHULONG_READY_TIMEOUT_SECONDS`
(1–600 seconds, default 30); quick mode does not disable this wait.

Accepted example: the root helper defines `REVIEWER_PAUSE_SHORT` and
`REVIEWER_PAUSE_LONG`, derives `PAUSE_SHORT` and `PAUSE_LONG` from those
overrides, and calls `pause_step "$PAUSE_SHORT"` or `pause_step "$PAUSE_LONG"`
after the identity screen, code context, vulnerability analysis, impact-boundary
screen, proof command/output transitions, and final evidence summary. The same
helper defines an independent timeout,
`READY_TIMEOUT_SECONDS="${ZHULONG_READY_TIMEOUT_SECONDS:-30}"`, and prints
`attachments/evidence/replay-runtime-output.log` instead of an absolute `$REPLAY_LOG`
path in reviewer-facing messages.

Rejected example: fixed `sleep 0`, hardcoded `pause_step 1`, quick mode that
overwrites reviewer pause settings, no pause around proof output, or no pause
after critical screens; a readiness loop that runs `sleep "$PAUSE_SHORT"` or
`sleep "$REVIEWER_PAUSE_SHORT"`; a failure message that prints `$REPLAY_LOG`
when that variable expands to a machine-local absolute path.

Stable issue codes: `REPLAY_HELPER_PAUSE_CONTRACT` for pause-specific failures
and `ROOT_SCRIPT_CONTEXT_MISSING` for missing context-screen failures.
`REPLAY_HELPER_READINESS_PAUSE_SEPARATION` covers readiness/backoff reuse of
reviewer pause variables. `REPLAY_HELPER_ABSOLUTE_EVIDENCE_PATH` covers
reviewer-facing evidence path messages that should be bundle-relative.

Why it does not weaken confirmed-bundle gates: it only rejects unreadable
reviewer replay helpers. It does not execute replay, manufacture evidence, or
relax proof-oracle requirements.

## Replay Inputs And Health Wait

The staging builder checks declared delivery paths and the root replay script
before promotion. The bundle validator checks recognized direct Compose calls
for delivered configuration, local build contexts, and Dockerfiles. These
checks require actual files, not just contract declarations.

Generated detached Compose startup uses native `up --wait --wait-timeout`;
started services must have enabled healthchecks. Missing healthchecks are
rejected, and a failed startup or wait stops subsequent proof commands. Legal
delivered inputs and enabled healthchecks remain accepted by static validation;
that acceptance is not a runtime health observation.

Stable issue codes include `REPLAY_DECLARED_FILE_MISSING`,
`REPLAY_DECLARED_FILE_UNSAFE`, `REPLAY_INPUT_MISSING`, `REPLAY_INPUT_UNSAFE`,
`REPLAY_INPUT_INVALID`, `REPLAY_HEALTHCHECK_MISSING`, and
`REPLAY_STARTUP_INVALID` for invalid generated startup settings.

The parser is not a general shell interpreter. In particular, an unquoted
`run_logged_command docker compose ...` is not recognized; generated helpers
pass the whole command as one quoted argument. Handwritten scripts need
separate review. Neither static acceptance nor a matching file digest proves
successful target execution or authorizes runtime `passed` claims.

## Replay Transcript Trust Boundary

The replay transcript corpus under
`assets/fixtures/replay-transcript-corpus/` records positive and negative local
examples for replay-log trust. Replay logs must be real command/output/oracle
transcripts, but the gate does not require a single rigid log format.
Marker-only, placeholder-only, thin explanatory logs, and copied transcripts
without portable provenance are rejected.

## Maintenance Rule

Any new reviewer-readiness validator gate must add or update this
classification, add deterministic local-only positive and negative selftest
coverage, and add a release checklist entry in the same change. Tests for these
gates must not run Docker, replay scripts, PoCs, scanners, package managers,
network calls, or real target code.

## Final Recording Identity And Screenshot Gate

Final screen recordings are an explicit opt-in after the ordinary confirmed
bundle gate. Desktop recording belongs to the separate `zhulong-record-bundle`
skill, invoked explicitly with `--zhulong-root`. The core retains
`scripts/validate_recording_evidence.py`, `scripts/recording_identity.py`, and
`assets/schemas/recording-evidence.schema.json`; its former
`scripts/auto_record_bundle.py` is only a migration notice. The separate producer
must not write directly into a confirmed bundle.

The recording validator binds project/software name, stable tested
version/branch/commit/source ref, finding slug, oracle/direct-impact marker,
code context, and trigger context from the source-bound JSON materials. Missing
or conflicting values fail with `RECORDING_IDENTITY_MISSING`,
`RECORDING_IDENTITY_MISMATCH`, or `RECORDING_TESTED_REF_MISMATCH`.

The generated root helper emits recorder-owned `identity`,
`code_or_trigger_context`, and `final_impact` events. The adapter verifies the
OBS source/window identity, captures temporary source images outside the
bundle, records sequence/timestamps, and writes acknowledgements. A helper
without the protocol fails closed in recording mode; normal replay without
recording variables does not wait. Ack acceptance parses one ordinary file in
the recorder-owned ack directory as JSON and requires exact protocol version,
status, stage, integer sequence, and marker semantics; it does not depend on
compact JSON whitespace or key order.

The final encoded video is the only source for these three registered screenshots:

```text
attachments/evidence/screenshots/01-target-identity.png
attachments/evidence/screenshots/02-code-or-trigger-context.png
attachments/evidence/screenshots/03-final-impact.png
```

The gate recomputes media/frame hashes, dimensions, non-black content, hold
timestamps, conservative perceptual similarity, and registrations in
`verification-evidence.json`, `attachments/reviewer-evidence-index.json`, and
the attachment inventory. Missing, duplicate, tampered, unregistered, or
source-mismatched screenshots are rejected with stable
`RECORDING_SCREENSHOT_*` codes.

`recording_time_observations` are recorder-supplied non-authoritative
consistency claims, never independent visual content proof. `--finalize`
requires recorder-owned live checkpoints for full recording-time validation;
later validation without them is artifact-only hash/inventory consistency and
cannot become first-promotion authority.

Recording output and staging stay outside the confirmed bundle. Recording-only
delivery requires a valid staged report and recording manifest, not a ZIP.
It does not establish submission-archive readiness. When a submission archive
is requested, the temporary UTF-8 ZIP must also pass the archive validator
and `testzip()` before promotion. Failed replay, archive, or promotion
leaves the original bundle/video/screenshots/ZIP byte-identical and retains a
labelled unpromoted recorder session for diagnosis.

`--keep-unpromoted-archive DIR` can retain a fully verified but unpromoted
diagnostic ZIP only after a later promotion failure and only outside the final
bundle. It never overwrites or uses the final ZIP path. `--zip-on-fail` is a
deprecated no-output compatibility flag.
