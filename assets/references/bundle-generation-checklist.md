# Bundle Generation Checklist

Before creating a final `confirmed/<slug>/` bundle:

- Follow the bundle contract -> staging build -> validate all -> finalization short path.
- Fill or derive `confirmed/.contracts/<slug>.bundle-contract.json` first.
- Pass the real target repository with `--repo-root`; the audit workspace must be inside it and may not equal it.
- Bind `source_binding.tested_ref` to current Git HEAD and the same tested ref in the target contract and verifier verdict.
- Use repo-relative source references with valid line ranges, exact tokens, and file/snippet SHA-256 for the attacker entrypoint and sink or missing guard. For `composed`, bind every ordered component and require the resolved value to equal replay.
- Set `render.source_findings_json` and `render.finding_slug` so exactly one source finding is selected.
- Before adding or changing contract fields, consult `assets/references/bundle-rule-mapping.md`; contract preflight remains ready-to-render only.
- Set `entrypoint_evidence.evidence_level` to `entrypoint_reproduced` or `confirmed_in_docker` only after Docker/Compose evidence reaches a real attacker-controlled API/CLI/UI/RPC/library entrypoint. Keep `code_level_reproduced` and `blocked_entrypoint_verification` out of bundle-ready contracts.
- Fill `entrypoint_evidence.attacker_controlled_entrypoint`, `input_shape`, `entrypoint_to_sink_path`, `deterministic_impact_oracle`, and `replay_material`. Function-level or container-local reproduction is supporting evidence and cannot replace these fields.
- Set `finding.severity` to one stable contract enum value: `Critical`, `High`, `Medium`, `Low`, or `Informational`. Keep it aligned with the strongest verified oracle; renderers may localize the displayed report label.
- Keep `finding.bug_class` and `impact_tier.bug_class` as free text because vulnerability classes are open-ended. The recommended bug classes include `SSRF`, `Path Traversal`, `Prototype Pollution`, `Command Injection`, `Deserialization`, `Authentication Bypass`, `Authorization Bypass`, `Information Disclosure`, and `Denial of Service`; project-specific or compound labels are acceptable when they are clearer.
- For `fixture_provenance.required=false` with `replay_type=full_app`, omit empty optional provenance detail fields. For callback-only SSRF, omit empty `impact_tier.ssrf.artifact_backed_oracle`; add that object only for stronger artifact-backed exposure tiers.
- Always record `synthetic_security_properties_present` and `security_properties`. Fixture-created identity, privilege, session, secret, sensitivity, ownership, or deployment properties cannot support real-world impact; a synthetic marker may be `oracle_only` with explicit non-support.
- Add generic `impact_claims`, source-bound `deployment_prerequisites`, and a conservative `validity_review`. Final class/severity/CVSS may not exceed supported claim ceilings.
- Do not promote `not_valid` or `withdrawn`. A `conditionally_confirmed` finding must list source-bound conditions and repeat them in all final reviewer material.
- Run `python3 scripts/validate_bundle_contract.py --repo-root <target-repository> --workspace-dir <audit-workspace> --contract <contract> --all-errors`.
- Treat contract preflight as a workflow gate only. It does not prove a vulnerability.
- Fix the contract or the upstream Docker evidence when preflight fails; do not patch final bundle artifacts reactively.
- Do not hand-create final `confirmed/<slug>/` directories.
- Run `python3 scripts/build_confirmed_bundle.py --repo-root <target-repository> --workspace-dir <audit-workspace> --contract <contract> --language <zh-CN|en-US>`.
- For requested portable standalone/replay-ready delivery, add `--require-standalone-replay` to that same builder command. It forwards existing core static qualification, not runtime execution. Unsupported provisioning blocks that delivery request; ordinary static promotion alone does not satisfy it. Claim delivery-ready only after authorized fresh provisioning/replay from a clean final-bundle copy and exact owned cleanup.
- Confirm the staged/final bundle contains synchronized `validity-review.json`, bundle-local `findings.json`, `verification-evidence.json`, reviewer index fields, a DOCX validity section, and manifest contract/tested-ref/source-binding hashes.
- Let the wrapper render into `confirmed/.staging/<slug>`, validate the staging bundle, promote only after validation passes, and run batch validation.
- Match `replay.root_script.path` and every `files` declaration to actual staging files. Supply them through the renderer's inputs; declarations alone do not copy files. Missing, linked, or non-regular declared files block promotion.
- Deliver the Compose files, local build contexts, and Dockerfiles used by direct root-script commands. Default Compose discovery starts at the bundle root; multiple `-f` inputs use the first file's directory for relative paths. Static YAML validation requires PyYAML.
- For generated detached Compose startup, provide enabled service healthchecks and a Compose version supporting `up --wait --wait-timeout`. Set `ZHULONG_READY_TIMEOUT_SECONDS` independently of visual pauses (1–600 seconds, default 30); wait failure must stop later proof commands.
- Build-backed standalone `up`/`run` must use `--build` (or the existing `pull_policy: build`) to avoid reusing a pre-existing target image. Literal Dockerfile COPY/ADD sources must be delivered; unsupported source syntax cannot qualify. Immutable image-digest alternatives remain supported without a mandatory source archive or lock.
- Generated detached direct `docker run` is unsupported because no bounded readiness can be inferred. Use the supported Compose healthcheck route; historical ordinary reading remains separate. Generated helpers require host Python 3 for normalized public command/output display and fail before provisioning when it is missing. Historical raw logs and quoted source are never normalized in place.
- Review handwritten shell wrappers separately; static Compose input checks do not interpret arbitrary shell syntax. Packaging success does not prove a build, healthy startup, or replay succeeded, and the builder's runtime stages remain `not_executed`.
- Failed builds stay under `confirmed/.staging/` and must not be called confirmed deliverables.
- Do not create marker-only replay logs. Registered proof replay logs must come
  from real reviewer/helper transcript evidence and be registered in evidence.
- Generated helpers and recording automation must write new runtime stdout/stderr
  to `attachments/evidence/replay-runtime-output.log`; they must not overwrite
  the first-run proof transcript at `attachments/evidence/replay-output.log`.
- Registered replay logs must be real transcripts with command/output/oracle
  evidence. Do not manually append direct-impact markers to placeholder or thin
  logs.
- Use `assets/fixtures/replay-transcript-corpus/` as the replay transcript corpus
  for positive and negative trust-boundary examples. Real transcripts do
  not need one single rigid log format, but marker-only, placeholder-only, thin
  explanatory logs, and copied transcripts without provenance are rejected.
- Copied successful replay transcripts require provenance in
  `bundle-build-manifest.json` or reviewer-facing evidence. The wrapper does not
  run replay by default; it validates bundled evidence and final replay-log
  trust checks.
- Do not patch the direct-impact marker in one file to silence drift; keep the marker aligned across helper, log, evidence JSON, and reviewer material.
- Run final confirmed bundle validation after generation. Contract preflight does not replace `validate_report_bundle.py` or `validate_all_report_bundles.py`.
- If staging or final validation fails, use `validate_report_bundle.py --bundle-dir <bundle> --all-errors --json --output-errors <bundle>/bundle-validation-errors.json` only to diagnose multiple actionable issues. Default validation remains fail-fast; all-errors reports do not repair bundles or confirm vulnerabilities.
- After promote, run seeded variant discovery only from a `confirmed/<bundle>/` directory that passes `validate_report_bundle.py`, then run finalization. Candidate output from seeded variant discovery remains candidate-only until independently Docker-confirmed and bundle-validated.

## Optional final recording gate

- [ ] Treat recording as a separate opt-in; a normal confirmed bundle is not recording-ready.
- [ ] Invoke the separate `zhulong-record-bundle` skill explicitly with `--zhulong-root`. The core retains recording identity, schema and validators; its former `scripts/auto_record_bundle.py` is only a migration notice.
- [ ] Confirm the generated helper contains the three-stage checkpoint protocol and source-bound identity.
- [ ] Validate `recording-evidence.json` with `scripts/validate_recording_evidence.py`.
- [ ] Extract identity/context/impact screenshots from the final encoded video and register all three paths in every evidence index/inventory.
- [ ] For recording-only delivery, validate the staged report and recording evidence; no ZIP is needed and the archive is not submission-ready. For an explicitly requested submission archive, also validate the temporary UTF-8 ZIP before promotion.
- [ ] If a diagnostic copy is needed after a later promotion failure, use `--keep-unpromoted-archive DIR` outside the final bundle; it never writes or overwrites the final ZIP path. `--zip-on-fail` is deprecated and creates no archive.
- [ ] Keep failed recording output and owned staging outside the final bundle. A failed promotion must preserve the previous bundle and any existing archive.
