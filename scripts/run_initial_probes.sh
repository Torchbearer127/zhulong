#!/usr/bin/env bash
# zhulong-tool-contract: initial-probes-v1

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  bash scripts/run_initial_probes.sh --repo-root <repo-root> [--workspace-dir <dir>] [--output-dir <dir>]

Purpose:
  Run first-pass local scanners with stable paths, non-fatal handling, and a
  structured initial-probes-summary.json classification file. Any --output-dir
  must remain under <audit-workspace>/evidence/.
EOF
}

REPO_ROOT=""
WORKSPACE_DIR=""
OUTPUT_DIR=""
PROBES_RUN=0
PROBES_SKIPPED=0
PROBE_STATUS_LABELS="ran_ok skipped_tool_missing skipped_no_package_sources skipped_requires_isolation failed_nonfatal failed_fatal"

validate_declared_initial_probe_use() {
  local script_dir contract_root registry schema validator
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "$script_dir/tool-registry.json" ]]; then
    contract_root="$(cd "$script_dir/.." && pwd)"
    registry="$script_dir/tool-registry.json"
    schema="$script_dir/tool-registry.schema.json"
    validator="$script_dir/validate_tool_registry.py"
  else
    contract_root="$(cd "$script_dir/.." && pwd)"
    registry="$contract_root/assets/tool-registry.json"
    schema="$contract_root/assets/schemas/tool-registry.schema.json"
    validator="$contract_root/scripts/validate_tool_registry.py"
  fi
  if [[ ! -f "$validator" || ! -f "$registry" || ! -f "$schema" ]]; then
    echo "Tool Registry R2 contract files are missing; refusing to start initial probes." >&2
    exit 1
  fi
  if ! python3 "$validator" \
    --skill-root "$contract_root" \
    --registry "$registry" \
    --schema "$schema" \
    --tool initial-probes-wrapper \
    --stage recon \
    --boundary workspace_write \
    --effect workspace_evidence_write \
    --json >/dev/null; then
    echo "Tool Registry R2 declared-use validation failed; refusing to start initial probes." >&2
    exit 1
  fi
}

find_state_writer() {
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "$script_dir/write_audit_event.py" ]]; then
    printf '%s\n' "$script_dir/write_audit_event.py"
    return
  fi
  if [[ -f "$script_dir/write-audit-event.py" ]]; then
    printf '%s\n' "$script_dir/write-audit-event.py"
    return
  fi
  if [[ -f "$script_dir/../bin/write-audit-event.py" ]]; then
    printf '%s\n' "$script_dir/../bin/write-audit-event.py"
    return
  fi
}

write_state_event() {
  local writer
  [[ -n "${WORKSPACE_DIR:-}" ]] || return 0
  writer="$(find_state_writer)"
  [[ -n "$writer" ]] || return 0
  python3 "$writer" "$@" --workspace-dir "$WORKSPACE_DIR" --target-repo "$REPO_ROOT" --accept-current-revision >/dev/null
}

is_valid_workspace_dir() {
  local candidate="${1:-}"
  [[ -n "$candidate" ]] || return 1
  [[ -f "$candidate/asr-config.json" ]] || return 1
  python3 - <<'PY' "$candidate" >/dev/null
import json
import sys
from pathlib import Path

workspace = Path(sys.argv[1]).expanduser().resolve()
config_path = workspace / "asr-config.json"
try:
    data = json.loads(config_path.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)

if not isinstance(data, dict):
    raise SystemExit(1)

workspace_root = str(data.get("workspace_root", "")).strip()
workspace_created_at = str(data.get("workspace_created_at", "")).strip()
confirmed_output_dir = str(data.get("confirmed_output_dir", "")).strip()

if workspace_root != workspace.name:
    raise SystemExit(1)
if not workspace_created_at:
    raise SystemExit(1)
if confirmed_output_dir != f"{workspace.name}/confirmed":
    raise SystemExit(1)
PY
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-root)
      REPO_ROOT="${2:-}"
      shift 2
      ;;
    --workspace-dir)
      WORKSPACE_DIR="${2:-}"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument." >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$REPO_ROOT" ]]; then
  echo "--repo-root is required." >&2
  usage >&2
  exit 1
fi

REPO_ROOT="${REPO_ROOT/#\~/$HOME}"
REPO_ROOT="$(cd "$REPO_ROOT" 2>/dev/null && pwd)" || { echo "Invalid repository root." >&2; exit 1; }

infer_workspace_dir() {
  local repo_root="$1"
  local script_dir inferred latest_name latest_dir

  if [[ -n "${WORKSPACE_DIR:-}" ]]; then
    local explicit="${WORKSPACE_DIR/#\~/$HOME}"
    if is_valid_workspace_dir "$explicit"; then
      printf '%s\n' "$explicit"
      return
    fi
    echo "Explicit workspace is not a valid per-audit workspace." >&2
    exit 1
  fi

  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  inferred="$(cd "$script_dir/.." && pwd)"
  if is_valid_workspace_dir "$inferred"; then
    printf '%s\n' "$inferred"
    return
  fi

  if [[ -f "$repo_root/.asr-latest-workspace" ]]; then
    latest_name="$(tr -d '\n' < "$repo_root/.asr-latest-workspace")"
    if [[ -n "$latest_name" ]] && is_valid_workspace_dir "$repo_root/$latest_name"; then
      printf '%s\n' "$repo_root/$latest_name"
      return
    fi
  fi

  latest_dir="$(find "$repo_root" -maxdepth 1 -type d -name 'security-research-*' -exec test -f '{}/asr-config.json' ';' -print 2>/dev/null | sort | tail -n 1 || true)"
  if [[ -n "$latest_dir" ]]; then
    if is_valid_workspace_dir "$latest_dir"; then
      printf '%s\n' "$latest_dir"
      return
    fi
  fi

  echo "No valid per-audit workspace was found under <repo-root>." >&2
  echo "Run: bash <skill-root>/scripts/asr_start.sh --repo-root <repo-root>" >&2
  exit 1
}

if [[ -z "${WORKSPACE_DIR:-}" ]]; then
  WORKSPACE_DIR="$(infer_workspace_dir "$REPO_ROOT")"
else
  WORKSPACE_DIR="${WORKSPACE_DIR/#\~/$HOME}"
  WORKSPACE_DIR="$(cd "$WORKSPACE_DIR" 2>/dev/null && pwd)" || { echo "Invalid workspace." >&2; exit 1; }
  if ! is_valid_workspace_dir "$WORKSPACE_DIR"; then
    echo "Explicit workspace is not a valid per-audit workspace." >&2
    exit 1
  fi
fi
if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR="$WORKSPACE_DIR/evidence/initial-probes"
else
  OUTPUT_DIR="${OUTPUT_DIR/#\~/$HOME}"
fi
case "$OUTPUT_DIR" in
  "$WORKSPACE_DIR"/evidence|"$WORKSPACE_DIR"/evidence/*) ;;
  *)
    echo "--output-dir must stay under <audit-workspace>/evidence/." >&2
    exit 1
    ;;
esac
validate_declared_initial_probe_use
HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 -I -B - "$HELPER_DIR" "$WORKSPACE_DIR" "$OUTPUT_DIR" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from evidence_io import SafeEvidenceError, assert_publish_target_safe, ensure_host_directory

workspace, output = map(Path, sys.argv[2:])
relative = output.relative_to(workspace).as_posix()
if "\\" in relative or not relative.isprintable() or not relative.startswith("evidence/"):
    raise SystemExit("Unsafe initial probe output path.")
try:
    ensure_host_directory(workspace, output)
    for name in ("summary.txt", "probes.jsonl", "initial-probes-summary.json"):
        assert_publish_target_safe(workspace, output / name)
except SafeEvidenceError as exc:
    raise SystemExit(f"{exc.code}: unsafe initial probe output") from None
PY
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
case "$OUTPUT_DIR" in
  "$WORKSPACE_DIR"/evidence/*) ;;
  *)
    echo "--output-dir must stay under <audit-workspace>/evidence/." >&2
    exit 1
    ;;
esac

SUMMARY_FILE="$OUTPUT_DIR/summary.txt"
RECORDS_FILE="$OUTPUT_DIR/probes.jsonl"
SUMMARY_JSON="$OUTPUT_DIR/initial-probes-summary.json"
: > "$SUMMARY_FILE"
: > "$RECORDS_FILE"

relative_path() {
  local value="${1:-}"
  [[ -n "$value" ]] || return 0
  python3 - <<'PY' "$value" "${WORKSPACE_DIR:-}" "$REPO_ROOT"
import sys
from pathlib import Path

path = Path(sys.argv[1]).expanduser().resolve()
workspace = Path(sys.argv[2]).expanduser().resolve() if sys.argv[2] else None
repo = Path(sys.argv[3]).expanduser().resolve()

for base, prefix in ((workspace, ""), (repo, "")):
    if base is None:
        continue
    try:
        rel = path.relative_to(base).as_posix()
    except ValueError:
        continue
    print(rel or ".")
    raise SystemExit(0)
print(path.name)
PY
}

summary_path_value() {
  local value="${1:-}"
  [[ -n "$value" ]] || return 0
  python3 - <<'PY' "$value" "${WORKSPACE_DIR:-}" "$REPO_ROOT"
import sys
from pathlib import Path

path = Path(sys.argv[1]).expanduser().resolve()
workspace = Path(sys.argv[2]).expanduser().resolve() if sys.argv[2] else None
repo = Path(sys.argv[3]).expanduser().resolve()

if path == repo:
    print(".")
    raise SystemExit(0)
if workspace is not None and path == workspace:
    print(workspace.name)
    raise SystemExit(0)
for base in (workspace, repo):
    if base is None:
        continue
    try:
        print(path.relative_to(base).as_posix())
        raise SystemExit(0)
    except ValueError:
        pass
print(path.name)
PY
}

append_probe_record() {
  local name="$1"
  local status="$2"
  local command_display="$3"
  local exit_code="$4"
  local log_path="$5"
  local reason="$6"
  local next_action="$7"
  local metadata_path="${8:-}"
  local log_value=""
  command_display="${command_display//"$OUTPUT_DIR"/<initial-probes-output>}"
  command_display="${command_display//"$WORKSPACE_DIR"/<audit-workspace>}"
  command_display="${command_display//"$REPO_ROOT"/<repo-root>}"
  [[ -n "$log_path" ]] && log_value="$(relative_path "$log_path")"
  python3 - <<'PY' "$RECORDS_FILE" "$name" "$status" "$command_display" "$exit_code" "$log_value" "$reason" "$next_action" "$metadata_path" "${9:-}"
import json
import sys
from pathlib import Path

records_path = Path(sys.argv[1])
exit_code = None if sys.argv[5] == "" else int(sys.argv[5])
record = {
    "name": sys.argv[2],
    "status": sys.argv[3],
    "command": sys.argv[4],
    "exit_code": exit_code,
    "log_path": sys.argv[6],
    "candidate_only": True,
    "reason": sys.argv[7],
    "next_action": sys.argv[8],
}
if sys.argv[10]:
    record["diagnostic"] = sys.argv[10]
metadata_path = Path(sys.argv[9]) if sys.argv[9] else None
if metadata_path and metadata_path.exists():
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if isinstance(metadata, dict):
        record["summary"] = metadata
with records_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
PY
}

write_summary_json() {
  local repo_value workspace_value output_value
  repo_value="$(summary_path_value "$REPO_ROOT")"
  workspace_value="$(summary_path_value "${WORKSPACE_DIR:-}")"
  output_value="$(summary_path_value "$OUTPUT_DIR")"
  python3 -I -B - "$RECORDS_FILE" "$SUMMARY_JSON" "$repo_value" "$workspace_value" "$output_value" "$HELPER_DIR" "$WORKSPACE_DIR" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, sys.argv[6])
from evidence_io import atomic_write_json

records_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
probes = []
if records_path.exists():
    for line in records_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            probes.append(json.loads(line))

data = {
    "schema_version": 1,
    "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "repo_root": sys.argv[3],
    "workspace_dir": sys.argv[4],
    "output_dir": sys.argv[5],
    "local_only": ["*.log", "gitleaks.json", "dependency-check/"],
    "stable_status_labels": [
        "ran_ok",
        "skipped_tool_missing",
        "skipped_no_package_sources",
        "skipped_requires_isolation",
        "failed_nonfatal",
        "failed_fatal",
    ],
    "probes": probes,
}
atomic_write_json(Path(sys.argv[7]), summary_path, data)
PY
}

start_initial_probe_state_event() {
  local current_stage current_status
  [[ -n "${WORKSPACE_DIR:-}" ]] || return 0

  read -r current_stage current_status < <(python3 - <<'PY' "$WORKSPACE_DIR/stage-status.json"
import json
import sys
from pathlib import Path

try:
    state = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError):
    state = {}
print(str(state.get("stage") or ""), str(state.get("status") or ""))
PY
)

  if [[ "$current_stage" == "intake" && "$current_status" == "running" ]]; then
    # The first initial-probe pass begins recon.  Subsequent/manual passes are
    # observations of the currently locked workflow state, not repeated
    # recon advances.
    write_state_event \
      --event initial_probe_started \
      --stage recon \
      --status running \
      --transition-kind advance \
      --event-status ok \
      --message "Initial probes started."
    return
  fi

  write_state_event \
    --event initial_probe_started \
    --stage current \
    --status current \
    --transition-kind observe \
    --event-status ok \
    --message "Initial probes started as a non-promoting observation."
}

start_initial_probe_state_event

run_probe() {
  local name="$1"
  shift
  local logfile="$OUTPUT_DIR/${name}.log"
  local statusfile="$OUTPUT_DIR/${name}.status"
  local command_display="$*"
  local code
  local status
  local reason
  local next_action

  PROBES_RUN=$((PROBES_RUN + 1))
  printf '[%s] running\n' "$name" >>"$SUMMARY_FILE"
  code=0
  "$@" >"$logfile" 2>&1 || code=$?
  if [[ "$name" == semgrep && "$code" -ne 127 ]]; then
    record_tool_diagnostic "$name" "$command_display" "$code" "$logfile" "$statusfile"
    return
  fi
  if [[ "$code" == 0 ]]; then
    printf 'ran_ok\n' >"$statusfile"
    printf '[%s] ran_ok\n' "$name" >>"$SUMMARY_FILE"
    append_probe_record "$name" "ran_ok" "$command_display" "0" "$logfile" "Probe completed with exit code 0." "Review the log only if this probe is relevant to a candidate."
    return 0
  fi

  status="failed_nonfatal"
  reason="Probe exited non-zero; preserve the log for manual review. Scanner findings are candidates only, not confirmed vulnerabilities."
  next_action="Read the log, record useful leads in candidate-findings.md or unverified-leads.md, and continue Docker-only verification for any candidate."
  if [[ "$code" -eq 127 ]]; then
    status="failed_fatal"
    reason="Probe command could not be executed after the tool check passed; this indicates broken script state or an invalid runtime assumption."
    next_action="Fix the probe command or runtime assumption before relying on initial probe coverage."
  fi
  {
    printf '%s\n' "$status"
    printf 'exit_code=%s\n' "$code"
  } >"$statusfile"
  printf '[%s] %s exit=%s\n' "$name" "$status" "$code" >>"$SUMMARY_FILE"
  append_probe_record "$name" "$status" "$command_display" "$code" "$logfile" "$reason" "$next_action"
  return 0
}

run_osv_probe() {
  local name="osv-scanner"
  local logfile="$OUTPUT_DIR/${name}.log"
  local statusfile="$OUTPUT_DIR/${name}.status"
  local code
  local command_display="osv-scanner scan source -r <repo-root>"

  PROBES_RUN=$((PROBES_RUN + 1))
  printf '[%s] running\n' "$name" >>"$SUMMARY_FILE"
  code=0
  osv-scanner scan source -r "$REPO_ROOT" >"$logfile" 2>&1 || code=$?
  record_tool_diagnostic "$name" "$command_display" "$code" "$logfile" "$statusfile"
}

record_tool_diagnostic() {
  local name="$1" command_display="$2" code="$3" logfile="$4" statusfile="$5"
  local diagnostic reason status="failed_nonfatal"
  diagnostic="$(python3 - "$name" "$code" "$logfile" <<'PY'
import re
import sys

name, code, logfile = sys.argv[1:]
# Only recognize explicit summaries. Mixed signals and unknown formats stay ambiguous.
signals = set()
with open(logfile, errors="replace") as stream:
    for line in stream:
        text = line.strip().lower()
        if name == "osv-scanner" and re.fullmatch(r"(?:error:\s*)?No package sources found\.?", text, re.I):
            signals.add("no_input")
        elif re.match(r"^(fatal error|error|fatal|panic)(:|$)", text):
            signals.add("execution_error")
        if name == "osv-scanner":
            if text == "no vulnerabilities found":
                signals.add("no_results")
            if re.fullmatch(r"found [1-9]\d* vulnerabilit(?:y|ies)(?: in [1-9]\d* packages?)?\.?", text):
                signals.add("results_reported")
        elif re.match(r"^(failed to download configuration|failed to load rules|rules unavailable)(:|$)", text):
            signals.add("rules_unavailable")
outcome = "indeterminate"
if code == "0" and not signals:
    outcome = "completed"
elif len(signals) == 1:
    signal = signals.pop()
    if code == "0" and signal in {"no_results", "results_reported"}:
        outcome = signal
    elif code != "0" and signal in {"execution_error", "rules_unavailable", "no_input"}:
        outcome = signal
    elif code == "1" and signal == "results_reported":
        outcome = signal
print(outcome)
PY
)"
  if [[ "$code" == 0 ]]; then
    status="ran_ok"
    reason="$name completed with exit code 0. Diagnostic: $diagnostic."
  else
    case "$diagnostic" in
      results_reported) status="ran_ok"; reason="OSV reported candidate results; review the local log." ;;
      no_input) status="skipped_no_package_sources"; reason="osv-scanner found no supported package lockfile, manifest, or SBOM source." ;;
      rules_unavailable) reason="Semgrep reported unavailable configuration or rules; coverage is uncertain." ;;
      execution_error) reason="$name reported an execution error." ;;
      *)
        reason="$name exited non-zero; outcome indeterminate (results or execution error possible)."
        if [[ "$name" == osv-scanner ]]; then
          reason="osv-scanner exited non-zero for a reason other than no package sources being clearly identified. Outcome indeterminate; inspect the local log."
        fi
        ;;
    esac
  fi
  printf '%s\nexit_code=%s\ndiagnostic=%s\n' "$status" "$code" "$diagnostic" >"$statusfile"
  printf '[%s] %s exit=%s diagnostic=%s\n' "$name" "$status" "$code" "$diagnostic" >>"$SUMMARY_FILE"
  append_probe_record "$name" "$status" "$command_display" "$code" "$logfile" "$reason" "Review local logs only; results are candidates, not confirmation." "" "$diagnostic"
}

write_gitleaks_metadata() {
  local report_json="$1"
  local metadata_json="$2"
  local logfile="$3"
  local report_rel
  local log_rel
  report_rel="$(relative_path "$report_json")"
  log_rel="$(relative_path "$logfile")"
  python3 - <<'PY' "$report_json" "$metadata_json" "$log_rel" "$report_rel" "$REPO_ROOT"
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

report_path = Path(sys.argv[1])
metadata_path = Path(sys.argv[2])
log_rel = sys.argv[3]
report_rel = sys.argv[4]
repo_root = Path(sys.argv[5]).expanduser().resolve()

def as_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("findings", "Findings", "leaks", "Leaks", "results", "Results"):
            nested = value.get(key)
            if isinstance(nested, list):
                return nested
    return []

def short_text(value, limit=160):
    if value is None:
        return ""
    text = str(value).replace("\n", " ").replace("\r", " ").strip()
    if "/" in text or "\\" in text:
        return "<redacted>"
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text

def safe_path(value):
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if "\\" in text or ":" in text or not text.isprintable() or text.startswith("~"):
        return ""
    try:
        return (repo_root / text).resolve().relative_to(repo_root).as_posix()
    except (OSError, ValueError, RuntimeError):
        return ""

def first_present(item, keys):
    for key in keys:
        if key in item and item.get(key) not in (None, ""):
            return item.get(key)
    return None

def path_category(path_value):
    path = safe_path(path_value).lower()
    parts = [part for part in path.split("/") if part]
    joined = "/".join(parts)
    if any(part in {"tests", "test", "__tests__"} for part in parts):
        return "tests"
    if any(part in {"docs", "doc", "documentation"} for part in parts):
        return "docs"
    if any(part in {"examples", "example", "sample", "samples"} for part in parts):
        return "examples"
    if any(part in {"fixtures", "fixture", "mocks", "mock"} for part in parts):
        return "fixtures"
    if "openapi" in joined or "open-api" in joined or "swagger" in joined or "spec" in parts or "specs" in parts:
        return "openapi_specs"
    if parts and parts[0] in {"src", "lib", "app"}:
        return parts[0]
    if any(part in {"config", "configs"} for part in parts):
        return "config"
    return parts[0] if parts else "unknown"

try:
    report_data = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []
except Exception:
    report_data = []

findings = [item for item in as_list(report_data) if isinstance(item, dict)]
samples = []
seen_sample_keys = set()
sample_candidates = []
for item in findings:
    rule = short_text(first_present(item, ("RuleID", "RuleId", "rule_id", "ruleID", "rule")))
    category = path_category(first_present(item, ("File", "file", "Path", "path")))
    key = (rule, category)
    if key in seen_sample_keys:
        continue
    seen_sample_keys.add(key)
    sample_candidates.append(item)
    if len(sample_candidates) >= 5:
        break
if len(sample_candidates) < 5:
    sample_candidates.extend(findings[: 5 - len(sample_candidates)])

for item in sample_candidates[:5]:
    sample = {
        "rule_id": short_text(first_present(item, ("RuleID", "RuleId", "rule_id", "ruleID", "rule"))),
        "description": short_text(first_present(item, ("Description", "description"))),
        "file": safe_path(first_present(item, ("File", "file", "Path", "path"))),
        "path_category": path_category(first_present(item, ("File", "file", "Path", "path"))),
        "line": first_present(item, ("StartLine", "Line", "line", "LineNumber", "line_number")),
        "commit": short_text(first_present(item, ("Commit", "commit")), 40),
    }
    if type(sample["line"]) is not int:
        sample.pop("line")
    secret_material = first_present(item, ("Secret", "secret", "Match", "match"))
    if secret_material not in (None, ""):
        secret_text = str(secret_material)
        sample["secret_length"] = len(secret_text)
        sample["secret_redacted"] = f"<redacted length={len(secret_text)}>"
        sample["secret_sha256_12"] = hashlib.sha256(secret_text.encode("utf-8", errors="ignore")).hexdigest()[:12]
    samples.append({key: value for key, value in sample.items() if value not in (None, "")})

rule_counts = Counter()
category_counts = Counter()
rule_category_counts = Counter()
commit_counts = Counter()
for item in findings:
    rule = short_text(first_present(item, ("RuleID", "RuleId", "rule_id", "ruleID", "rule"))) or "unknown"
    file_value = first_present(item, ("File", "file", "Path", "path"))
    category = path_category(file_value)
    commit = short_text(first_present(item, ("Commit", "commit")), 40) or "unknown"
    rule_counts[rule] += 1
    category_counts[category] += 1
    rule_category_counts[f"{rule}@{category}"] += 1
    commit_counts[commit] += 1

def top(counter, limit=10):
    return [{"key": key, "count": count} for key, count in counter.most_common(limit)]

metadata = {
    "finding_count": len(findings),
    "sample_limit": 5,
    "sample_findings": samples,
    "top_rule_ids": top(rule_counts),
    "path_category_counts": top(category_counts),
    "top_rule_path_categories": top(rule_category_counts),
    "top_commits": top(commit_counts, 5),
    "raw_log_path": log_rel,
    "json_report_path": report_rel if report_path.exists() else "",
    "redaction": "Full Secret and Match values are omitted; summaries include only metadata and optional short hashes.",
    "candidate_only": True,
}
metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

run_gitleaks_probe() {
  local name="gitleaks"
  local logfile="$OUTPUT_DIR/${name}.log"
  local statusfile="$OUTPUT_DIR/${name}.status"
  local report_json="$OUTPUT_DIR/${name}.json"
  local metadata_json="$OUTPUT_DIR/${name}-summary.json"
  local command_display="gitleaks detect -s <repo-root> --report-format json --report-path <initial-probes-output>/gitleaks.json"
  local code
  local status
  local reason
  local next_action

  PROBES_RUN=$((PROBES_RUN + 1))
  printf '[%s] running\n' "$name" >>"$SUMMARY_FILE"
  if gitleaks detect -s "$REPO_ROOT" --report-format json --report-path "$report_json" >"$logfile" 2>&1; then
    code=0
    status="ran_ok"
    reason="gitleaks completed with exit code 0."
    next_action="Review the sanitized gitleaks summary first; scanner findings remain candidates only until Docker verification confirms impact."
  else
    code=$?
    if [[ "$code" -eq 127 ]]; then
      status="failed_fatal"
      reason="gitleaks command could not be executed after the tool check passed; this indicates broken script state or an invalid runtime assumption."
      next_action="Fix the probe command or runtime assumption before relying on initial probe coverage."
    else
      status="failed_nonfatal"
      reason="gitleaks exited non-zero, commonly because leaks were found. Findings are candidates only and full secret values are not copied into the structured summary."
      next_action="Read the sanitized gitleaks summary before opening raw logs; triage examples/tests/false positives and verify any security impact separately."
    fi
  fi

  write_gitleaks_metadata "$report_json" "$metadata_json" "$logfile"
  {
    printf '%s\n' "$status"
    printf 'exit_code=%s\n' "$code"
  } >"$statusfile"
  printf '[%s] %s exit=%s\n' "$name" "$status" "$code" >>"$SUMMARY_FILE"
  append_probe_record "$name" "$status" "$command_display" "$code" "$logfile" "$reason" "$next_action" "$metadata_json"
  return 0
}

note_skip() {
  local name="$1"
  local reason="$2"
  local status="${3:-skipped_tool_missing}"
  local next_action="${4:-Install or enable the optional tool only if this probe is important for the target stack; continue with source review and Docker verification.}"
  PROBES_SKIPPED=$((PROBES_SKIPPED + 1))
  printf '%s\nreason=%s\n' "$status" "$reason" >"$OUTPUT_DIR/${name}.status"
  printf '[%s] %s: %s\n' "$name" "$status" "$reason" >>"$SUMMARY_FILE"
  append_probe_record "$name" "$status" "(not executed)" "" "" "$reason" "$next_action"
}

note_isolation_skip() {
  local name="$1"
  local reason="$2"
  note_skip \
    "$name" \
    "$reason" \
    "skipped_requires_isolation" \
    "Wait for a separately audited fixed Docker probe wrapper; do not run an equivalent target build command on the host."
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

if has_cmd semgrep; then
  run_probe semgrep semgrep scan --config auto "$REPO_ROOT"
else
  note_skip semgrep "missing semgrep"
fi

if has_cmd gitleaks; then
  run_gitleaks_probe
else
  note_skip gitleaks "missing gitleaks"
fi

if has_cmd npm; then
  if [[ -f "$REPO_ROOT/package-lock.json" || -f "$REPO_ROOT/npm-shrinkwrap.json" ]]; then
    run_probe npm-audit bash -lc "cd \"$REPO_ROOT\" && npm audit --ignore-scripts"
  elif [[ -f "$REPO_ROOT/package.json" ]]; then
    note_skip npm-audit "node repo without package-lock.json or npm-shrinkwrap.json" "skipped_no_package_sources" "Use npm audit only after a lockfile exists; continue source review and Docker verification."
  else
    note_skip npm-audit "not a node repo" "skipped_no_package_sources" "No Node package source was detected for npm audit; continue with relevant probes."
  fi
else
  note_skip npm-audit "missing npm"
fi

JAVA_BUILD_SOURCE_FOUND="0"
if [[ -f "$REPO_ROOT/pom.xml" ]]; then
  JAVA_BUILD_SOURCE_FOUND="1"
  note_isolation_skip \
    maven-dependency-tree \
    "Maven project evaluation may load target-controlled POM extensions, plugins, and lifecycle logic; no fixed Docker probe wrapper is available."
fi
if [[ -f "$REPO_ROOT/build.gradle" || -f "$REPO_ROOT/build.gradle.kts" || -f "$REPO_ROOT/settings.gradle" || -f "$REPO_ROOT/settings.gradle.kts" ]]; then
  JAVA_BUILD_SOURCE_FOUND="1"
  note_isolation_skip \
    gradle-dependencies \
    "Gradle project evaluation may execute target-controlled wrappers, settings, build scripts, and plugins; no fixed Docker probe wrapper is available."
fi
if [[ "$JAVA_BUILD_SOURCE_FOUND" == "0" ]]; then
  note_skip java-dependency-tree "not a maven or gradle repo" "skipped_no_package_sources" "No Maven or Gradle source was detected; continue with probes relevant to the detected stack."
fi

if has_cmd dependency-check; then
  if [[ -f "$REPO_ROOT/pom.xml" || -f "$REPO_ROOT/build.gradle" || -f "$REPO_ROOT/build.gradle.kts" ]]; then
    run_probe dependency-check dependency-check --scan "$REPO_ROOT" --out "$OUTPUT_DIR/dependency-check"
  else
    note_skip dependency-check "not a java dependency-check target"
  fi
elif has_cmd dependency-check.sh; then
  if [[ -f "$REPO_ROOT/pom.xml" || -f "$REPO_ROOT/build.gradle" || -f "$REPO_ROOT/build.gradle.kts" ]]; then
    run_probe dependency-check dependency-check.sh --scan "$REPO_ROOT" --out "$OUTPUT_DIR/dependency-check"
  else
    note_skip dependency-check "not a java dependency-check target"
  fi
else
  note_skip dependency-check "missing dependency-check"
fi

if [[ -f "$REPO_ROOT/go.mod" ]]; then
  if has_cmd go; then
    run_probe go-list-modules bash -lc "cd \"$REPO_ROOT\" && GOFLAGS=-mod=readonly go list -m all"
  else
    note_skip go-list-modules "go repo but missing go"
  fi

  if has_cmd govulncheck; then
    run_probe govulncheck bash -lc "cd \"$REPO_ROOT\" && GOFLAGS=-mod=readonly govulncheck ./..."
  else
    note_skip govulncheck "missing govulncheck"
  fi

  if has_cmd gosec; then
    run_probe gosec bash -lc "cd \"$REPO_ROOT\" && GOFLAGS=-mod=readonly gosec ./..."
  else
    note_skip gosec "missing gosec"
  fi

  note_isolation_skip \
    golangci-lint \
    "golangci-lint project configuration may load target-selected custom plugins; no fixed Docker probe wrapper is available."
else
  note_skip go-list-modules "not a go module" "skipped_no_package_sources" "No go.mod source was detected; continue with probes relevant to the detected stack."
  note_skip govulncheck "not a go module" "skipped_no_package_sources" "No go.mod source was detected; continue with probes relevant to the detected stack."
  note_skip gosec "not a go module" "skipped_no_package_sources" "No go.mod source was detected; continue with probes relevant to the detected stack."
  note_skip golangci-lint "not a go module" "skipped_no_package_sources" "No go.mod source was detected; continue with probes relevant to the detected stack."
fi

if has_cmd osv-scanner; then
  run_osv_probe
else
  note_skip osv-scanner "missing osv-scanner"
fi

if has_cmd trivy; then
  run_probe trivy trivy fs "$REPO_ROOT"
else
  note_skip trivy "missing trivy"
fi

if has_cmd syft; then
  run_probe syft syft "dir:$REPO_ROOT"
else
  note_skip syft "missing syft"
fi

if has_cmd grype; then
  run_probe grype grype "dir:$REPO_ROOT"
else
  note_skip grype "missing grype"
fi

write_summary_json
SUMMARY_REF="${SUMMARY_JSON#"$WORKSPACE_DIR"/}"

if [[ "$PROBES_RUN" -gt 0 ]]; then
  write_state_event \
    --event initial_probe_completed \
    --stage current \
    --status current \
    --transition-kind observe \
    --event-status ok \
    --message "Initial probes completed." \
    --evidence-ref "$SUMMARY_REF" \
    --detail "probes_run=$PROBES_RUN" \
    --detail "probes_skipped=$PROBES_SKIPPED"
else
  write_state_event \
    --event initial_probe_skipped \
    --stage current \
    --status current \
    --transition-kind observe \
    --event-status skipped \
    --message "All initial probes were skipped." \
    --evidence-ref "$SUMMARY_REF" \
    --detail "probes_skipped=$PROBES_SKIPPED"
fi

cat <<EOF
Initial probes completed.
Evidence directory:
  ${SUMMARY_REF%/*}
Structured summary:
  $SUMMARY_REF
Local only (may contain paths or secrets): *.log, gitleaks.json, dependency-check/
Summary:
$(cat "$SUMMARY_FILE")
EOF
