# Attacker Container Pattern

Use this reference for Web/API verification and severity review when a PoC
needs to send traffic to a target service. Keep exploit delivery inside an
isolated container, not the host shell. This is reading guidance, not execution
authority or a claim that every Web deployment is supported.

## Authorized Entry Point And Current Scope

The Tool Registry marks the raw Docker CLI `prohibited`: it has no active
effects, controlled wrapper, or confirmation authority. Only the registered
`scripts/run_verification_case.sh` (workspace adapter
`bin/run-verification-case.sh`) may produce Docker oracle material under this
verification contract. Do not replace it with native Docker commands, an
interactive container shell, or a host-side PoC when it rejects a case.

| Entry point | Supported scope | Boundary |
| --- | --- | --- |
| Controlled wrapper, `docker-run` | One bounded container command; network defaults to `none`, with `bridge` or a static non-host custom network available when reviewed service traffic is necessary. | It does not start the target application or provision its network. |
| Controlled wrapper, `docker-compose` | One selected service from pinned workspace-local inputs, under the closed sandbox subset. | Network is forced to `none`; no `depends_on`, build, external resources, or arbitrary mounts. This is not a multi-service Web stack launcher. |
| Fresh independent verifier, `verify_candidate.py --allow-execute` | Candidate R2, ordinary `runtime.type=docker`, network `none`, local sha256-pinned image, and `log_pattern`. | HTTP or Compose execution is unsupported; a wrapper run on a service network does not extend this scope. |

For the full contracts, see
[`tool-effects-execution-boundaries-r1.md`](../../docs/runner-contracts/tool-effects-execution-boundaries-r1.md),
[`independent-verifier-r1.md`](../../docs/runner-contracts/independent-verifier-r1.md),
and the sandbox policy in
[`WORKFLOW_DETAILS.md`](../../docs/WORKFLOW_DETAILS.md).

## Manual Prerequisites And Blockers

Before planning service traffic, a human must arrange and review the target
service, readiness conditions, suitable local/cached attacker image, and exact
non-host Docker network through separately authorized infrastructure handling.
The wrapper does not automate these prerequisites, and this reference grants
no native Docker authority for preparing them. Record the tested source,
deployment/configuration, non-secret authentication prerequisites and privilege
level, resource ownership, and remaining blockers. Never record credential or
token values. Never assume that an existing service or network is safe to use
merely because its name is known.

The files under `assets/attacker-container/` are legacy scaffolding, not an
approved controlled-wrapper recipe. In particular, their build, interactive
shell, writable evidence mount, interpolation, and external-network settings
do not satisfy the current Compose subset. Do not copy and execute them as a
verification path or relax preflight to make them pass.

If service setup, image availability, isolation, or the independent verifier's
entrypoint support is missing, preserve the candidate and record
`blocked_entrypoint_verification` with the missing prerequisite and a bounded
resume step. Manual preparation alone does not clear a verifier limitation.
Do not issue a synthetic verdict, treat dry-run output as reproduction, or
promote the case into `confirmed/`.

## Controlled Wrapper Case

Only after the prerequisites and workflow gates are satisfied, a reviewed
single-container case can use the workspace adapter:

```bash
bash <audit-workspace>/bin/run-verification-case.sh \
  --workspace-dir <audit-workspace> \
  --case-id <case-id> \
  --mode docker-run \
  --image <local-or-cached-attacker-image> \
  --timeout-seconds 300 \
  --expected-oracle <token-or-regex> \
  --network <reviewed-target-docker-network> \
  -- <bounded-container-command...>
```

Omit the service network option for cases that need no traffic; the default is
`none`. This networked wrapper example is not an independent-verifier command.
Image policy is local-first; `--pull-if-missing` requires separately acceptable
network access and is not a workaround for an unsuitable image.

Both wrapper modes enforce a host-owned bounded memory/CPU/PID policy and exact
case cleanup. Docker-run defaults to a read-only root filesystem; it drops
capabilities and sets no-new-privileges. Default PoC and evidence mounts are
read-only; writable container output is a bounded, non-authoritative
`/workspace/output` tmpfs.
Compose uses pinned input bytes and a host-owned override, enforces network
`none`, and permits only the documented target/PoC read-only host binds and
fixed output tmpfs. Service-level settings cannot override the host policy.
Privileged mode, host namespaces, Docker sockets, host-root mounts, and unsafe
flags remain rejected. Do not mount writable evidence or authority files.

## State And Evidence

For R2, before any Docker CLI call the wrapper requires a synchronized canonical
`verification/running` or `severity_escalation/running` state, or an explicit
blocked retry in that same stage. It captures the stage and revision once and
binds registry checks and retry/start/result events to them. The same-stage
start event must commit before the PoC command runs. Wrong, missing, stale,
corrupt, symlinked, or protocol-mismatched state fails closed without silently
advancing triage or creating synthetic state. R1 remains legacy-compatible.

Host-owned evidence under `evidence/<case-id>/` includes `stdout.log`,
`stderr.log`, `command.json`, `verification-result.json`, and lifecycle evidence.
The host observes exit, timeout, and signal outcomes and verifies exact
case-owned cleanup. Container output cannot overwrite those facts. An event
commit or cleanup failure is a nonzero wrapper failure even if an oracle matched.

Stable wrapper outcomes include `blocked_state_precondition`,
`blocked_authority_event_commit`, `blocked_docker_unavailable`,
`blocked_missing_image`, `failed_timeout`, `failed_resource_limit`,
`rejected_unsafe_sandbox`, `rejected_not_reproducible`, and
`confirmed_in_docker`. Rejected, blocked, timed-out, resource-limited, or dirty
cases stay out of `confirmed/`. Before retrying a timeout, review readiness
waits, network blocking, loops, and interactive prompts.

Even `confirmed_in_docker` from this wrapper is only Docker oracle material.
It does not write an independent verdict, disposition, confirmed bundle, or
completion fact. Confirmation and any severity upgrade still require supported
attacker-entrypoint evidence, source-bound validity and impact review, an
independent verifier verdict, disposition, and bundle validation. Never infer
stronger impact from network reachability or a success marker alone.
