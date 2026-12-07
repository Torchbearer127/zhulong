#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  bash scripts/asr_start.sh --source <local-path|repo-url|owner/repo> [options]
  bash scripts/asr_start.sh --repo-root <repo-root> [options]

Purpose:
  One-shot entrypoint for the Zhulong workflow.
  It prepares or refreshes the workspace, performs safe runtime checks,
  runs tooling detection, and plans the repo-specific toolchain.

Options:
  --source VALUE              Local path, GitHub/GitLab/Gitee URL, or owner/repo
  --repo-root DIR             Existing repository root with or without prior audit workspaces
  --workspace-root DIR        Clone destination root when --source is remote
  --workspace-name NAME       Optional explicit audit workspace name
  --output-language LANG      zh-CN or en-US
  --summary-language LANG     zh-CN or en-US
  --host HOST                 claude-code, codex, dsh, or generic (default: ZHULONG_HOST or generic).
                              Unknown values use generic; only claude-code checks OMC.
  --ref REF                   Branch or tag for remote clone
  --force                     Recreate conflicting clone/workspace files when safe
  --skip-plan                 Skip toolchain planning
  --verbose                   Include tooling detection and toolchain plan details
  --prompt-runtime-pid-review
                              Print an end-of-startup operator review block for suspect OMC teammate PIDs.
                              Default is quiet: write runtime details to workspace docs/status only.
  --json                      Emit machine-readable summary at the end
  -h, --help                  Show help
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE=""
REPO_ROOT=""
WORKSPACE_ROOT="${PWD}"
WORKSPACE_NAME=""
OUTPUT_LANGUAGE=""
SUMMARY_LANGUAGE=""
REF=""
FORCE="0"
SKIP_PLAN="0"
JSON_OUTPUT="0"
VERBOSE="0"
PROMPT_RUNTIME_PID_REVIEW="0"
HOST="${ZHULONG_HOST:-generic}"
docker_gate_status="unknown"
docker_gate_audit_log=""
docker_gate_message=""

run_with_optional_quiet() {
  local output result
  if ! output="$(mktemp "${TMPDIR:-/tmp}/zhulong-startup.XXXXXX" 2>/dev/null)" &&
     ! output="$(mktemp /tmp/zhulong-startup.XXXXXX 2>/dev/null)"; then
    # Preserve execution and diagnostics if output capture is unavailable.
    if "$@" >&2; then
      return 0
    else
      return "$?"
    fi
  fi
  if "$@" >"$output"; then
    rm -f "$output"
  else
    result=$?
    # Some helpers report failures as JSON on stdout, not stderr.
    cat "$output" >&2
    rm -f "$output"
    return "$result"
  fi
}

read_latest_workspace_name() {
  local repo_root="$1"
  local marker="$repo_root/.asr-latest-workspace"
  if [[ -f "$marker" ]]; then
    tr -d '\n' < "$marker"
  fi
}

generate_workspace_name() {
  local repo_root="$1"
  local stamp base candidate suffix
  stamp="$(date '+%Y%m%d-%H%M%S')"
  base="security-research-$stamp"
  candidate="$base"
  suffix=1
  while [[ -e "$repo_root/$candidate" ]]; do
    candidate="${base}-${suffix}"
    suffix=$((suffix + 1))
  done
  printf '%s\n' "$candidate"
}

parse_runtime_json() {
  local json_input="$1"
  local parsed=""

  parsed="$(python3 - <<'PY' "$json_input"
import json
import sys

data = json.loads(sys.argv[1])
print(data.get("recommended_mode", ""))
print(data.get("reason", ""))
print("1" if data.get("teams_enabled") else "0")
print(",".join(data.get("orphan_teammate_pids", [])))
print(",".join(data.get("suspect_teammate_pids", [])))
print(",".join(data.get("ignored_current_session_teammate_pids", [])))
print(",".join(data.get("stale_swarm_sockets", [])))
print(",".join(data.get("live_swarm_sockets", [])))
print(data.get("resume_step", ""))
PY
)"

  runtime_mode="$(printf '%s\n' "$parsed" | sed -n '1p')"
  runtime_reason="$(printf '%s\n' "$parsed" | sed -n '2p')"
  teams_enabled="$(printf '%s\n' "$parsed" | sed -n '3p')"
  orphan_pids="$(printf '%s\n' "$parsed" | sed -n '4p')"
  suspect_pids="$(printf '%s\n' "$parsed" | sed -n '5p')"
  ignored_current_session_pids="$(printf '%s\n' "$parsed" | sed -n '6p')"
  stale_sockets="$(printf '%s\n' "$parsed" | sed -n '7p')"
  live_sockets="$(printf '%s\n' "$parsed" | sed -n '8p')"
  runtime_resume_step="$(printf '%s\n' "$parsed" | sed -n '9p')"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source)
      SOURCE="${2:-}"
      shift 2
      ;;
    --repo-root)
      REPO_ROOT="${2:-}"
      shift 2
      ;;
    --workspace-root)
      WORKSPACE_ROOT="${2:-}"
      shift 2
      ;;
    --workspace-name)
      WORKSPACE_NAME="${2:-}"
      shift 2
      ;;
    --output-language)
      OUTPUT_LANGUAGE="${2:-}"
      shift 2
      ;;
    --summary-language)
      SUMMARY_LANGUAGE="${2:-}"
      shift 2
      ;;
    --host)
      if [[ $# -lt 2 || "$2" == -* ]]; then
        echo "Missing value for --host." >&2
        exit 1
      fi
      HOST="$2"
      shift 2
      ;;
    --ref)
      REF="${2:-}"
      shift 2
      ;;
    --force)
      FORCE="1"
      shift
      ;;
    --skip-plan)
      SKIP_PLAN="1"
      shift
      ;;
    --prompt-runtime-pid-review)
      PROMPT_RUNTIME_PID_REVIEW="1"
      shift
      ;;
    --json)
      JSON_OUTPUT="1"
      shift
      ;;
    --verbose)
      VERBOSE="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Host selection affects startup advice only, never audit or Docker authority.
case "$HOST" in
  claude-code|codex|dsh|generic) ;;
  *) HOST="generic" ;;
esac

if [[ -z "$SOURCE" && -z "$REPO_ROOT" ]]; then
  echo "Either --source or --repo-root is required." >&2
  usage >&2
  exit 1
fi

if [[ -n "$SOURCE" && -n "$REPO_ROOT" ]]; then
  echo "Use either --source or --repo-root, not both." >&2
  exit 1
fi

resolve_repo_root_from_source() {
  local src="$1"
  local clone_root="$2"
  local basename=""

  if [[ -d "$src" ]]; then
    cd "$src" && pwd
    return
  fi

  if [[ "$src" =~ ^https://github\.com/([^/]+/[^/]+)/?$ ]]; then
    basename="$(basename "${BASH_REMATCH[1]}")"
  elif [[ "$src" =~ ^[^/[:space:]]+/[^/[:space:]]+$ ]]; then
    basename="$(basename "$src")"
  else
    basename="$(basename "$src")"
    basename="${basename%.git}"
  fi

  printf '%s/%s\n' "$clone_root" "$basename"
}

if [[ -n "$SOURCE" ]]; then
  PREPARE_ARGS=(--source "$SOURCE" --workspace-root "$WORKSPACE_ROOT")
  if [[ -n "$WORKSPACE_NAME" ]]; then
    PREPARE_ARGS+=(--workspace-name "$WORKSPACE_NAME")
  fi
  if [[ -n "$OUTPUT_LANGUAGE" ]]; then
    PREPARE_ARGS+=(--output-language "$OUTPUT_LANGUAGE")
  fi
  if [[ -n "$SUMMARY_LANGUAGE" ]]; then
    PREPARE_ARGS+=(--summary-language "$SUMMARY_LANGUAGE")
  fi
  if [[ -n "$REF" ]]; then
    PREPARE_ARGS+=(--ref "$REF")
  fi
  if [[ "$FORCE" == "1" ]]; then
    PREPARE_ARGS+=(--force)
  fi
  run_with_optional_quiet bash "$SCRIPT_DIR/prepare_target_repo.sh" "${PREPARE_ARGS[@]}"
  REPO_ROOT="$(resolve_repo_root_from_source "$SOURCE" "$WORKSPACE_ROOT")"
  if [[ -z "$WORKSPACE_NAME" ]]; then
    WORKSPACE_NAME="$(read_latest_workspace_name "$REPO_ROOT")"
  fi
else
  REPO_ROOT="${REPO_ROOT/#\~/$HOME}"
  REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
  if [[ -z "$WORKSPACE_NAME" ]]; then
    WORKSPACE_NAME="$(read_latest_workspace_name "$REPO_ROOT")"
  fi
  if [[ -z "$WORKSPACE_NAME" ]]; then
    WORKSPACE_NAME="$(generate_workspace_name "$REPO_ROOT")"
  fi
  if [[ ! -d "$REPO_ROOT/$WORKSPACE_NAME" ]]; then
    BOOTSTRAP_ARGS=(--target-dir "$REPO_ROOT" --workspace-name "$WORKSPACE_NAME")
    if [[ -n "$OUTPUT_LANGUAGE" ]]; then
      BOOTSTRAP_ARGS+=(--output-language "$OUTPUT_LANGUAGE")
    fi
    if [[ -n "$SUMMARY_LANGUAGE" ]]; then
      BOOTSTRAP_ARGS+=(--summary-language "$SUMMARY_LANGUAGE")
    fi
    if [[ "$FORCE" == "1" ]]; then
      BOOTSTRAP_ARGS+=(--force)
    fi
    run_with_optional_quiet bash "$SCRIPT_DIR/bootstrap_verification_workspace.sh" "${BOOTSTRAP_ARGS[@]}"
  fi
fi

WORKSPACE_DIR="$REPO_ROOT/$WORKSPACE_NAME"
run_with_optional_quiet env SKILL_DIR="$SCRIPT_DIR/.." bash "$SCRIPT_DIR/refresh_workspace_helpers.sh" --workspace "$WORKSPACE_DIR"

docker_gate_output="$(bash "$WORKSPACE_DIR/bin/check-docker-gate.sh" --repo-root "$REPO_ROOT" --advisory --note "startup pre-verification advisory" 2>&1 || true)"
docker_gate_status="$(printf '%s\n' "$docker_gate_output" | awk -F= '/^docker_gate=/{print $2; exit}')"
docker_gate_audit_log="$(printf '%s\n' "$docker_gate_output" | awk -F= '/^audit_log=/{print $2; exit}')"
docker_gate_message="$(printf '%s\n' "$docker_gate_output" | sed -n 's/^message=//p' | head -n 1)"
if [[ -z "$docker_gate_status" ]]; then
  docker_gate_status="unknown"
fi

runtime_mode="not_applicable"
runtime_reason="Host-specific runtime review is not applicable"
teams_enabled="0"
orphan_pids=""
suspect_pids=""
ignored_current_session_pids=""
stale_sockets=""
live_sockets=""
case "$HOST" in
  claude-code)
    runtime_json="$(bash "$WORKSPACE_DIR/bin/check_omc_runtime.sh" --workspace-dir "$WORKSPACE_DIR" --json)"
    parse_runtime_json "$runtime_json"
    runtime_resume_step="Claude Code: $runtime_resume_step"
    ;;
  codex)
    runtime_resume_step="Codex: continue with the Zhulong skill and the workspace handoff. Use native delegation only when authorized."
    ;;
  dsh)
    runtime_resume_step="DeepSeek Harness: continue with the shared Zhulong skill and the workspace handoff; full end-to-end validation remains incomplete."
    ;;
  generic)
    runtime_resume_step="Continue with the current agent, the shared Zhulong skill, and the workspace handoff."
    ;;
esac

cleanup_performed="0"

tooling_output="$(bash "$WORKSPACE_DIR/bin/check_security_tooling.sh")"

plan_output=""
if [[ "$SKIP_PLAN" != "1" ]]; then
  plan_output="$(python3 "$WORKSPACE_DIR/bin/plan-security-toolchain.py" --target-dir "$REPO_ROOT" --workspace-dir "$WORKSPACE_DIR")"
fi

if [[ "$JSON_OUTPUT" == "1" ]]; then
  python3 - <<'PY' \
    "$REPO_ROOT" \
    "$WORKSPACE_DIR" \
    "$runtime_mode" \
    "$runtime_reason" \
    "$teams_enabled" \
    "$cleanup_performed" \
    "$orphan_pids" \
    "$suspect_pids" \
    "$ignored_current_session_pids" \
    "$stale_sockets" \
    "$live_sockets" \
    "$docker_gate_status" \
    "$docker_gate_audit_log" \
    "$docker_gate_message" \
    "$tooling_output" \
    "$plan_output" \
    "$HOST" \
    "$runtime_resume_step"
import json
import sys

repo_root, workspace_dir, runtime_mode, runtime_reason, teams_enabled, cleanup_performed, orphan_pids, suspect_pids, ignored_current_session_pids, stale_sockets, live_sockets, docker_gate_status, docker_gate_audit_log, docker_gate_message, tooling_output, plan_output, host, runtime_resume_step = sys.argv[1:19]

print(json.dumps({
    "repo_root": repo_root,
    "workspace_dir": workspace_dir,
    "docker_gate": {
        "status": docker_gate_status,
        "audit_log": docker_gate_audit_log,
        "message": docker_gate_message,
    },
    "runtime": {
        "host": host,
        "mode": runtime_mode,
        "reason": runtime_reason,
        "resume_step": runtime_resume_step,
        "teams_enabled": teams_enabled == "1",
        "cleanup_performed": cleanup_performed == "1",
        "orphan_teammate_pids": [x for x in orphan_pids.split(",") if x],
        "suspect_teammate_pids": [x for x in suspect_pids.split(",") if x],
        "ignored_current_session_teammate_pids": [x for x in ignored_current_session_pids.split(",") if x],
        "stale_swarm_sockets": [x for x in stale_sockets.split(",") if x],
        "live_swarm_sockets": [x for x in live_sockets.split(",") if x],
    },
    "tooling_output": tooling_output,
    "plan_output": plan_output,
}, ensure_ascii=False, indent=2))
PY
  exit 0
fi

cat <<EOF
Zhulong workspace prepared.

Repository root:
  $REPO_ROOT
Workspace:
  $WORKSPACE_DIR

Runtime status:
  host=$HOST
  mode=$runtime_mode
  reason=$runtime_reason
  resume_step=$runtime_resume_step
  cleanup_performed=$cleanup_performed
EOF

if [[ "$HOST" == "claude-code" ]]; then
  printf '  teams_enabled=%s\n' "$teams_enabled"
fi
cat <<EOF
Docker gate:
  status=$docker_gate_status
EOF

if [[ -n "$ignored_current_session_pids" && ( "$VERBOSE" == "1" || "$PROMPT_RUNTIME_PID_REVIEW" == "1" ) ]]; then
  cat <<EOF
Current-session teammate PIDs ignored automatically:
  $ignored_current_session_pids
These belong to the current Claude session and must not be terminated as stale residue.
EOF
fi

if [[ "$runtime_mode" == "cleanup_needed" && "$PROMPT_RUNTIME_PID_REVIEW" == "1" ]]; then
  cat <<EOF

============================================================
OMC Runtime Attention Needed
============================================================
The audit startup did not auto-clean teammate-mode sessions.
Reason:
  $runtime_reason
EOF
  if [[ -n "$suspect_pids" ]]; then
    cat <<EOF
Suspect teammate-mode PIDs:
  $suspect_pids
EOF
  fi
  if [[ -n "$stale_sockets" ]]; then
    cat <<EOF
Stale swarm sockets:
  $stale_sockets
EOF
  fi
  cat <<EOF
Automatic cleanup is disabled to avoid killing unrelated Claude Code sessions.
If you are sure stale sockets are stale, inspect them first and then run manually:
  bash $WORKSPACE_DIR/bin/check_omc_runtime.sh --cleanup-stale
If teammate-mode processes still need termination after inspection, ask the operator
to explicitly name the PIDs to terminate. Do not use Zhulong helper scripts to
signal teammate PIDs; run any process termination as a separate operator-approved
terminal action after re-checking ps output.
============================================================
EOF
fi

if [[ -n "$docker_gate_audit_log" ]]; then
  cat <<EOF
  audit_log=$docker_gate_audit_log
EOF
fi

if [[ -n "$docker_gate_message" ]]; then
  cat <<EOF
  message=$docker_gate_message
EOF
fi

if [[ "$VERBOSE" == "1" ]]; then
  cat <<EOF

Tooling summary:
$tooling_output
EOF

  if [[ -n "$plan_output" ]]; then
    cat <<EOF

Toolchain plan:
$plan_output
EOF
  fi
fi

# Derive advice with the existing contract; display values strictly as data.
next_actions_json=""
if run_with_optional_quiet python3 "$WORKSPACE_DIR/bin/render-handoff-summary.py" \
  --workspace-dir "$WORKSPACE_DIR" --repo-root "$REPO_ROOT"; then
  if next_actions_json="$(python3 "$WORKSPACE_DIR/bin/render-next-actions.py" \
    --workspace-dir "$WORKSPACE_DIR" --repo-root "$REPO_ROOT" --json)"; then
    :
  else
    printf '%s\n' "$next_actions_json" >&2
    next_actions_json=""
  fi
fi
python3 - "$WORKSPACE_DIR" "$docker_gate_status" "$next_actions_json" <<'PY'
import json
import sys
from pathlib import Path

workspace = Path(sys.argv[1])
if not sys.argv[3]:
    print("\nNext: guidance unavailable; inspect the diagnostics above.")
    print(f"  Workspace: {workspace}")
    print(f"  Review authority inputs and regenerate: {workspace / 'handoff-summary.md'}")
    print("  PoC and exploit verification remain Docker-only; no confirmation authority is granted.")
    sys.exit(0)
document = json.loads(sys.argv[3])["state"]
handoff = json.loads((workspace / "handoff-state.json").read_text(encoding="utf-8"))
print(f"\nNext: {handoff['stage']}/{handoff['status']} ({document['classification']})")
if sys.argv[2] in {"blocked", "unavailable"}:
    print("  Docker verification is paused; restore Docker, never verify on the host.")
if document["actions"]:
    action = document["actions"][0]
    entrypoint = action["suggested_entrypoint"]
    print(f"  {action['blocking_code']}: {entrypoint['name']}")
    for parameter in entrypoint["parameters"]:
        value = workspace / parameter["value"] if parameter["name"] == "artifact" else parameter["value"]
        print(f"  {parameter['name']}: {value}")
print(f"  Review: {workspace / 'next-actions.json'}")
print(f"  Handoff: {workspace / 'handoff-summary.md'}")
print("  PoC and exploit verification remain Docker-only; advice grants no confirmation authority.")
print("  Tooling and plan details: rerun startup with --verbose (or --json).")
PY
