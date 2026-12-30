# Docker Resource Hygiene

Zhulong audits should not leave unbounded Docker images, volumes, networks, or
stopped containers behind. Cleanup must be precise: remove only resources that
were created during this audit, and never remove Docker resources that existed
before the workspace was created.

## Local-First Image Policy

- Prefer suitable local images or cached base images before pulling from the
  network.
- If Docker Hub anonymous rate limits (`toomanyrequests` or unauthenticated pull
  rate limit), `pull access denied`, `authentication required`, DNS/network
  timeouts, missing images, or no cached images block runtime startup, record
  blocked verification. The safe resume step is operator action such as
  `docker login`, pre-pulling the required images, or configuring an approved
  equivalent mirror, then rerunning Docker verification.
- Use `run-verification-case.sh --pull-if-missing` only when no suitable local
  image exists and a network pull is acceptable.
- Avoid launching duplicate `docker pull`, `docker build`, or `docker compose
  pull` commands for the same target. Reuse the current build or cached image
  when it is good enough for Docker-only verification.

## Resource Baseline

New workspaces attempt to capture a Docker resource baseline at:

```text
<audit-workspace>/docker/docker-resource-baseline.json
```

The baseline records images, volumes, networks, and containers present before
the audit's Docker activity. It is not sufficient by itself for deletion in
parallel dogfood runs. Automatic cleanup also requires Zhulong ownership labels
for the current workspace:

```text
org.zhulong.managed=true
org.zhulong.workspace=<audit-workspace-name>
```

Resources that were created after the baseline but do not carry those labels are
listed for manual review as unattributed resources and are not deleted by
`--apply`.

This protects parallel work: another Zhulong audit, another development stack,
or an unrelated application may create Docker resources after the baseline. Those
resources must not be deleted unless they carry this workspace's ownership label.
The same Docker daemon can be shared, but strict completion is not guaranteed
when another actor continues creating resources after the baseline. Workspace and
Compose names help attribute resources; they do not isolate a daemon. For reliable
strict completion, use a new dedicated Docker daemon or VM, capture a new baseline
there before verification. Old evidence may remain as historical reference, but
the new environment must rerun the relevant Docker cleanliness and runtime checks;
its old cleanliness or runtime result must not be treated as a new pass.

If Docker is unavailable during bootstrap, the helper records a non-authoritative
unavailable baseline. Keep that workspace blocked; do not recapture or rewrite
the existing baseline:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --capture-baseline
```

The command above is useful only when the baseline file does not yet exist. Do
not treat its empty resource arrays as evidence that Docker was observed clean.
If an existing baseline is unavailable, malformed, missing required resource
fields, or has a non-boolean `docker_available`, both ordinary capture and
`--force-overwrite-baseline` refuse to replace it. `--verify-clean`,
`--show-created`, and `--cleanup-created` also fail closed instead of treating
missing fields as an empty baseline. Preserve the old workspace and baseline;
recover in a new controlled Docker daemon or VM with a new workspace, capture a
valid baseline before verification, and rerun the relevant checks.

For a valid available baseline, do not recapture after starting target
containers, pulling service images, or building PoC images. The cleanup helper
refuses an ordinary overwrite, and a late force overwrite can proceed only
through the existing residue check.

When `--capture-baseline --force-overwrite-baseline` is used against an existing
valid available baseline, the helper first compares the current Docker state
with that baseline. It refuses to overwrite if any post-baseline owned
resource, unattributed resource, or BuildKit cache residue remains, refreshes
`docker/docker-cleanup-plan.json`, and reports that overwriting now would hide
Docker residue from strict cleanliness checks.

Historical valid baselines may omit the optional `build_cache` collection. The
required image, volume, network, and container collections must still be lists
of identified resource objects; malformed current snapshots are rejected and
cannot be written as a new baseline.

## End-of-Audit Cleanup

### Verification-case lifecycle

`run-verification-case.sh` owns a narrower lifecycle inside the workspace-level
baseline contract. Each docker-run or Compose invocation creates a host-owned
receipt with a random case token, exact container name, unique project name,
and `docker-case-policy-v2` with receipt schema 2. The policy defaults to 512 MiB, 1 CPU, and 256
PIDs and enforces bounded ranges of 16 MiB through 2 GiB, 0.1 through 4 CPUs,
and 1 through 1024 PIDs. Docker-run records the requested static `none`,
`bridge`, or non-host custom network in the receipt policy. Compose always
records and injects `network_mode: none`; source input may omit it, but any
explicit value must be the exact static string `none`, and the merged
configuration must retain it. Exact historical schema 1 / `docker-case-policy-v1`
receipts are accepted only by identity-safe cleanup; they are not valid for
prepare, config validation, authority, or result publication.
Target Compose input and extra Docker arguments cannot override this policy.

Case cleanup inspects Docker state and removes only the exact receipt-owned
container plus resources with the exact unique Compose project label. It does
not use prefixes, wildcards, label selectors, or prune. The selected service's
`/workspace/output` is a fixed-size 64 MiB container tmpfs, never a writable
host bind, and is non-authoritative scratch only. New executions run one explicit
foreground command and use bounded host-owned stdout/stderr; they do not read
container files or create `container-output`. Historical bundles containing
that directory remain readable. The merged Compose configuration and docker-run
invocation require the exact `logging.driver=none` policy. Cleanup and
three consecutive zero-residue observations run
before a completion event is eligible to commit. A normal result, failure,
timeout, signal, or evidence error all use this same
cleanup path. `DOCKER_CASE_CLEANUP_FAILED` and output-limit failures are
blocking results and can never be treated as confirmation-ready. Workspace-level
cleanup below remains a separate final hygiene gate and is not weakened by a
successful case cleanup.

If you started the target with Docker Compose, prefer a unique project name for
this audit so cleanup has an exact handle:

```bash
ZHULONG_COMPOSE_PROJECT="zhulong-<audit-workspace-name>-<target-name>"
docker compose -p "$ZHULONG_COMPOSE_PROJECT" -f <compose.yml> up -d
```

At the end of the audit, stop that exact stack before running the generic
resource cleanup:

```bash
docker compose -p "$ZHULONG_COMPOSE_PROJECT" -f <compose.yml> down -v --rmi local --remove-orphans
```

Only use the compose files and project name that this audit actually started.
Do not run `docker compose down` against unrelated projects.

At the end of a dogfood or audit run, first inspect the cleanup plan:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --cleanup-created
```

This is a dry run. It writes:

```text
<audit-workspace>/docker/docker-cleanup-plan.json
```

After reviewing the plan, apply cleanup only if the listed resources belong to
this audit:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --cleanup-created \
  --apply
```

Generated reviewer helpers write `[compose-project] <name>` in the header of
`attachments/evidence/replay-runtime-output.log` and to stderr before the first
replay command, so an interrupted run can still be identified. Preserve stderr
per invocation or use separate bundle copies: the runtime log is replaced on
the next run. The header records the requested project, not proof of startup,
ownership or success. Compare the actual command and exact
`com.docker.compose.project` label against the baseline and current inventory.
Do not infer ownership from later command output, name prefixes or timing.
For anonymous volumes check container mounts; for derived images check build
output and image IDs. A project name cannot identify BuildKit records. Keep
shared, in-use or unproven resources pending owner review and a fresh strict
check; never reset the baseline to clear a blocker.

Strict standalone replay compares generated bundle-root helpers byte-for-byte
with the current renderer output. This check runs with
`--require-standalone-replay` and also during default validation when
`bundle-build-manifest.json` declares `dependency_resolution`. Older helpers
without the project header can fail this check. Preserve the original bundle.
For current strict validation, rebuild a separate copy with the current
renderer and validate it again.

For a target Compose project that this audit explicitly started, pass the exact
project name to adopt its post-baseline resources. If the Compose file pulled
service images that do not carry Compose labels, adopt only the exact image refs
that were absent from the baseline and are known to belong to this audit. If a
target Compose stack or manual verification step leaves an unlabeled network or
anonymous volume, adopt only the exact network or volume name from
`docker/docker-cleanup-plan.json` after proving it belongs to this audit. If
Docker BuildKit cache remains, it is review-only by default and cannot be auto-deleted safely.
BuildKit records often lack enough ownership metadata to distinguish this audit
from another build. Adopt build-cache cleanup only after reviewing that exact
cache records belong to this isolated audit run:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --cleanup-created \
  --adopt-compose-project "$ZHULONG_COMPOSE_PROJECT" \
  --adopt-image-ref mysql:5.7 \
  --adopt-network-name <network-name> \
  --adopt-volume-name <volume-name> \
  --adopt-build-cache \
  --adopt-build-cache-id <cache-id>
```

Review the plan before adding `--apply`. Adoption never bypasses the baseline:
resources that existed before the audit are still protected.

Then verify that no current-workspace owned Docker resources remain:

```bash
python3 <audit-workspace>/bin/manage-docker-resources.py \
  --workspace-dir <audit-workspace> \
  --verify-clean \
  --strict
```

This writes:

```text
<audit-workspace>/docker/docker-cleanliness-status.json
```

`clean=true` with `--strict` means the Docker state has no current-workspace
owned resources and no post-baseline unattributed resources. If `clean=false`,
the workspace must remain blocked, the final summary should report the cleanup
blocker and safe resume command, and the agent must not manually mark the audit
completed. Unattributed resources are never auto-deleted because they may belong
to a parallel Zhulong audit or another application.

Finalization recomputes strict Docker cleanliness by invoking
`manage-docker-resources.py --verify-clean --strict`. A stale
`docker-cleanliness-status.json` from an earlier check must not be trusted as a
completion signal. `assert-finalized-workspace.py` is an after-the-fact
consistency checker, not a substitute for rerunning finalization.

## Safety Rules

- Do not use broad Docker-wide cleanup commands as a Zhulong cleanup path.
- Do not delete resources that existed in the baseline.
- Do not delete resources merely because they are absent from the baseline; in
  parallel Zhulong runs, they may belong to another audit. Automatic cleanup is
  limited to resources with this workspace's Zhulong ownership labels, or to an
  exact Compose project, image ref, network name, or volume name that this audit
  explicitly adopts for the current cleanup run.
- Adoption is exact and literal. Do not use wildcard, prefix, regex,
  label-selector, or "all project" cleanup semantics.
- BuildKit cache is also baseline-aware. It is review-only by default and can be
  cleaned only after `--adopt-build-cache --adopt-build-cache-id <cache-id>`;
  the helper uses an exact cache-id filter rather than broad cache cleanup.
- If strict verification is blocked by unattributed BuildKit cache, keep the
  workspace blocked. Ask the resource owner or Docker administrator to resolve
  the exact records; use exact cache-ID adoption only for a record proven to
  belong to this audit. Do not accept or rewrite a baseline in this workspace to
  clear the blocker. A migration requires a new isolated Docker daemon or VM and
  a new baseline. Old evidence may remain as historical reference, but rerun the
  relevant Docker cleanliness and runtime checks; do not treat old cleanliness or
  runtime results as a new pass.
- Running containers are skipped by default. Stop them deliberately only after
  confirming they belong to this audit.
- Target project Docker Compose resources often do not carry Zhulong labels. The
  cleanup helper may list them for review, but it must not delete them
  automatically. Use a unique Compose project name plus exact
  `docker compose ... down -v --rmi local --remove-orphans` for stacks this
  audit started.
- When using the bundled attacker Compose file, set
  `ZHULONG_WORKSPACE_LABEL=<audit-workspace-name>` if you want its generated
  container/image labels to be eligible for precise cleanup.
- If cleanup fails because a resource is still in use, record the blocker and
  leave the resource in place rather than forcing global cleanup.
- If strict verification fails only because post-baseline unattributed resources
  remain, inspect them. Delete only resources proven to belong to this audit;
  otherwise report the ambiguity instead of guessing.
- Cleanup is an environment hygiene step. It does not change vulnerability
  confirmation status and must not alter confirmed bundle evidence.

## Registry Fallback Guidance

Registry fallback is a recovery path, not a way to bypass blocked verification
semantics. Keep fallback configuration external and reviewable; see
`docker-registry-fallbacks.example.json` for a minimal schema. Only equivalent
registry mirrors or explicit image mappings are allowed. Every fallback attempt
should record original image ref, attempted image ref, registry source,
success/failure reason, and final digest when pull succeeds. If digest or
provenance cannot be established, mark source/runtime identity uncertain and do
not overclaim affected versions in reports.
