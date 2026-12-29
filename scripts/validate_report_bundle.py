#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Iterable

from cvss_validation import CVSSValidationError, validate_cvss_base

try:
    from docx import Document
except ModuleNotFoundError as exc:
    raise SystemExit(
        "python-docx is required. Install it with `python3 -m pip install python-docx` and rerun."
    ) from exc


@lru_cache(maxsize=1)
def load_renderer_module():
    # Workspace CLIs use hyphenated names; source and skill layouts use underscores.
    renderer_path = Path(__file__).with_name("render_confirmed_vuln_docx.py")
    if not renderer_path.is_file():
        renderer_path = renderer_path.with_name("render-confirmed-vuln-docx.py")
    spec = importlib.util.spec_from_file_location("zhulong_bundle_renderer", renderer_path)
    if spec is None or spec.loader is None or not renderer_path.is_file():
        raise ImportError("bundle renderer is unavailable")
    renderer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renderer)
    return renderer


REQUIRED_DOCX_MEMBERS = {"[Content_Types].xml", "word/document.xml", "_rels/.rels"}
ZH_HEADINGS = {"漏洞描述", "影响版本", "漏洞危险性评估", "漏洞分析", "漏洞复现", "最终判定："}
EN_HEADINGS = {
    "Vulnerability Description",
    "Affected Versions",
    "Risk Assessment",
    "Vulnerability Analysis",
    "Reproduction",
    "Final Verdict:",
}
ABSOLUTE_PATH_PATTERNS = [
    re.compile(r"/Users/[^/\s]+"),
    re.compile(r"/home/[^/\s]+"),
    re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]"),
    re.compile(r"file://"),
]
NON_STANDALONE_PATH_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"/Users/[^\s`'\"<>]+",
        r"/home/[^\s`'\"<>]+",
        r"(?<![A-Za-z])[A-Za-z]:[\\/][^\s`'\"<>]*",
        r"file://[^\s`'\"<>]+",
        r"\b(?:submitter-workspace|parent-audit-workspace|external-source-checkout)\b",
        r"\bsecurity-research-(?:YYYYMMDD-HHMMSS|\d{8}-\d{6})\b",
        r"/pkg/security-research(?:-[A-Za-z0-9_.-]+)?",
        r"/pkg/index\.js\b",
        r"<(?:local-absolute-path|external-source-checkout|audit-workspace|repo-root)>",
        r"/path/to/(?:repo|workspace|bundle|checkout|source)",
    )
]
ROOT_SCRIPT_LOCATOR_PATTERN = re.compile(
    r"\b(?:SCRIPT_DIR|BUNDLE_ROOT|BUNDLE_DIR)\b|"
    r"\b[A-Za-z_][A-Za-z0-9_]*=.*(?:dirname\s+--?\s+\"\$0\"|dirname\s+\"\$0\"|\$\{BASH_SOURCE\[0\]\})"
)
ROOT_SCRIPT_TARGET_SOFTWARE_PATTERN = re.compile(
    r"(?:目标软件|软件名称|测试软件名称|Target\s+(?:Software|Product)|Tested\s+(?:Software|Package|Product)|Software\s+Name|Product\s+Name|Package\s+Name)",
    re.IGNORECASE,
)
ROOT_SCRIPT_TARGET_VERSION_PATTERN = re.compile(
    r"(?:版本号|目标版本|影响版本|Target\s+Version|Affected\s+Version|Tested\s+Version|Package\s+Version|Version)",
    re.IGNORECASE,
)
ROOT_SCRIPT_TESTED_SOFTWARE_FIELD_PATTERN = re.compile(
    r"(?:测试软件名称|Tested\s+(?:Software|Package|Product))",
    re.IGNORECASE,
)
ROOT_SCRIPT_TESTED_VERSION_FIELD_PATTERN = re.compile(
    r"(?:测试版本/分支|测试版本|测试分支|Tested\s+Version\s*/\s*Branch|Tested\s+(?:Version|Branch|Commit))",
    re.IGNORECASE,
)
ROOT_SCRIPT_SOFTWARE_VERSION_COMBINED_PATTERN = re.compile(
    r"(?:软件名称和版本号|Software\s+and\s+Version)",
    re.IGNORECASE,
)
ROOT_SCRIPT_TARGET_HIGHLIGHT_PATTERN = re.compile(
    r"(?:C_WHITE_ON_|C_BLACK_ON_|C_BOLD|focus_line|highlight_note|highlight_success|print_target_identity)"
)
ROOT_SCRIPT_TARGET_IDENTITY_CALL_PATTERN = re.compile(r"^\s*print_target_identity\s*(?:$|[;&])", re.MULTILINE)
ROOT_SCRIPT_CODE_CONTEXT_SCREEN_PATTERN = re.compile(
    r"show_code_hint|代码上下文屏|Code Context Screen|关键代码位置|Key code location",
    re.IGNORECASE,
)
ROOT_SCRIPT_ANALYSIS_SCREEN_PATTERN = re.compile(
    r"show_vulnerability_analysis|代码级漏洞分析屏|Code-Level Vulnerability Analysis Screen|"
    r"攻击者可控输入|Attacker-controlled input|Missing guard|缺失 guard|危险点/sink|Dangerous sink",
    re.IGNORECASE,
)
ROOT_SCRIPT_REAL_WORLD_SCREEN_PATTERN = re.compile(
    r"show_real_world_context|真实利用与影响边界屏|Real-World Exploitability and Impact Boundary Screen|"
    r"真实部署|real-world|Impact Boundary|影响边界",
    re.IGNORECASE,
)
ROOT_SCRIPT_FINAL_EVIDENCE_SCREEN_PATTERN = re.compile(
    r"show_evidence_summary|证据汇总|Evidence Summary|DIRECT_IMPACT|直接危害标记|success marker",
    re.IGNORECASE,
)
ROOT_SCRIPT_UNAVAILABLE_CONTEXT_PATTERN = re.compile(
    r"analysis_unavailable|real_world_unavailable|"
    r"结构化代码级分析不足|真实场景说明不足|"
    r"Structured code-level analysis is incomplete|Real-world exploitation context is incomplete",
    re.IGNORECASE,
)
RUNTIME_REPLAY_LOG_RELATIVE_PATH = "attachments/evidence/replay-runtime-output.log"
ROOT_SCRIPT_REPLAY_LOG_WRITE_PATTERN = re.compile(
    r"(?:>\s*\"?\$REPLAY_LOG\"?|>>\s*\"?\$REPLAY_LOG\"?|\btee\s+(?:-a\s+)?\"?\$REPLAY_LOG\"?)"
)
ROOT_SCRIPT_REPLAY_RAW_OUTPUT_PATTERN = re.compile(
    r"(?:2>&1[\s\S]{0,300}(?:>>\s*\"?\$REPLAY_LOG\"?|\btee\s+-a\s+\"?\$REPLAY_LOG\"?)|"
    r"\bcat\s+\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?\s*>>\s*\"?\$REPLAY_LOG\"?[\s\S]{0,300}2>&1|"
    r"\bcat\s+\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?\s*>>\s*\"?\$REPLAY_LOG\"?)",
    re.MULTILINE,
)
ROOT_SCRIPT_PROGRAMMATIC_SUCCESS_CHECK_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bgrep\s+-[A-Za-z]*q[A-Za-z]*\b",
        r"\bgrep\s+-[A-Za-z]*[FE][A-Za-z]*q[A-Za-z]*\b",
        r"\bjq\s+-e\b",
        r"\btest\s+",
        r"\[\[",
        r"\[\s+",
        r"^\s*case\s+",
    )
]
ROOT_SCRIPT_SUCCESS_HELPER_CALL_PATTERN = re.compile(
    r"\b(?:verify|assert|check)_[A-Za-z0-9_]*(?:success|marker|oracle)[A-Za-z0-9_]*\b",
    re.IGNORECASE,
)
ROOT_SCRIPT_REPLAY_LOG_PATH_PATTERNS = [
    re.compile(r"attachments/evidence/[A-Za-z0-9_.-]+\.log"),
    re.compile(r"\$ATTACH_DIR/evidence/([A-Za-z0-9_.-]+\.log)"),
    re.compile(r"\$\{ATTACH_DIR\}/evidence/([A-Za-z0-9_.-]+\.log)"),
    re.compile(r"\$EVIDENCE_DIR/([A-Za-z0-9_.-]+\.log)"),
    re.compile(r"\$\{EVIDENCE_DIR\}/([A-Za-z0-9_.-]+\.log)"),
]
REPLAY_LOG_VARIABLE_PATTERN = re.compile(
    r"^\s*REPLAY_LOG\s*=\s*['\"]?(?P<value>[^'\"\n]+\.log)['\"]?",
    re.MULTILINE,
)
SHELL_FUNCTION_DEFINITION_PATTERNS = [
    re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{"),
    re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\))?\s*\{"),
]
LOCAL_HELPER_CALL_NAME_PATTERN = re.compile(
    r"^(?:run|do|verify|assert|execute|replay|proof|show|print|require|wait|highlight|focus|announce|check|cleanup)_[A-Za-z0-9_]*$"
)
SHELL_COMMAND_ALLOWLIST = {
    "if", "then", "else", "elif", "fi", "for", "while", "until", "case", "esac", "do", "done",
    "return", "exit", "local", "readonly", "export", "source", ".", "eval", "exec", "set", "shift",
    "trap", "test", "[", "[[", "{", "}", "break", "continue", "true", "false", "command", "builtin",
    "type", "hash", "alias", "unalias", "printf", "echo", "cat", "grep", "egrep", "fgrep", "sed",
    "awk", "jq", "curl", "python", "python3", "node", "npm", "npx", "yarn", "pnpm", "php", "ruby",
    "bash", "sh", "zsh", "dash", "docker", "timeout", "sleep", "mkdir", "rm", "rmdir", "cp", "mv",
    "chmod", "chown", "find", "xargs", "tee", "sort", "head", "tail", "wc", "cut", "tr", "date",
    "id", "uname", "dirname", "basename", "cd", "pwd", "nl", "env", "printenv", "read", "kill",
    "tar", "gzip", "gunzip", "openssl", "mktemp", "touch",
}
SHELL_COMMAND_PREFIX_WORDS = {"if", "then", "elif", "while", "until", "do", "!", "time", "command", "builtin", "env"}
SHELL_ASSIGNMENT_PREFIX_PATTERN = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\\\S|\S)+\s+)+"
)
SHELL_SIMPLE_COMMAND_PATTERN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*|\[\[?|\.)\b")
SHELL_COMMAND_SUBSTITUTION_PATTERN = re.compile(r"\$\(\s*([A-Za-z_][A-Za-z0-9_]*)\b")
ROOT_SCRIPT_PROOF_STEP_PREFIXES = (
    "show_", "announce_", "require_", "verify_", "assert_", "execute_", "replay_", "proof_", "run_",
)
ROOT_SCRIPT_PROOF_STEP_COMMANDS = {"docker", "curl", "python", "python3", "node", "bash", "sh", "jq", "grep"}
QUICK_MODE_CASE_PATTERN = re.compile(r"^\s*(?:quick[^\s)]*|\*\|quick)\)\s*$")
FIXED_PAUSE_ASSIGNMENT_PATTERN = re.compile(
    r"^\s*(?:REVIEWER_)?PAUSE_(?:SHORT|LONG)\s*=\s*['\"]?[0-9]+(?:\.[0-9]+)?['\"]?\s*(?:#.*)?$"
)
FIXED_SLEEP_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])sleep\s+['\"]?[0-9]+(?:\.[0-9]+)?['\"]?(?:\s|;|$)")
FIXED_PAUSE_STEP_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])pause_step\s+['\"]?[0-9]+(?:\.[0-9]+)?['\"]?(?:\s|;|$)")
SCRIPT_SELF_CALL_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"\./\$\(\s*basename\s+['\"]?\$0['\"]?\s*\)",
        r"\./\$\(\s*basename\s+['\"]?\$\{0\}['\"]?\s*\)",
        r"\b(?:bash|sh|zsh)\s+['\"]?\$0['\"]?",
        r"\b(?:bash|sh|zsh)\s+['\"]?\$\{0\}['\"]?",
        r"\bexec\s+['\"]?\$0['\"]?",
        r"\bexec\s+['\"]?\$\{0\}['\"]?",
        r"\beval\s+['\"]?\$0['\"]?",
        r"\beval\s+['\"]?\$\{0\}['\"]?",
        r"['\"]?\$SCRIPT_DIR/\$\(\s*basename\s+['\"]?\$0['\"]?\s*\)['\"]?",
        r"['\"]?\$\{SCRIPT_DIR\}/\$\(\s*basename\s+['\"]?\$0['\"]?\s*\)['\"]?",
        r"\$\{0##\*/\}",
    )
]
TIME_PROOF_TRIGGER_PATTERN = re.compile(
    r"\b(?:DoS|denial of service|availability|performance|latency|timeout|CPU|resource exhaustion|"
    r"耗时|用时|秒|毫秒|拒绝服务|可用性|性能|延迟|超时|资源耗尽|CPU)\b",
    re.IGNORECASE,
)
EXACT_TIMING_PATTERN = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:ms|millisecond(?:s)?|s|sec(?:ond)?(?:s)?|毫秒|秒)\b",
    re.IGNORECASE,
)
TIMING_STABILITY_MARKERS = (
    ">=",
    "<=",
    "at least",
    "at most",
    "no more than",
    "not less than",
    "range",
    "threshold",
    "order-of-magnitude",
    "seconds-level",
    "latest log",
    "current log",
    "fresh log",
    "approximately",
    "about",
    "around",
    "between",
    "至少",
    "不低于",
    "不少于",
    "不超过",
    "阈值",
    "范围",
    "区间",
    "数量级",
    "秒级",
    "最新日志",
    "当前日志",
    "新日志",
    "约",
    "左右",
)
GENERIC_DOCX_FILENAMES = {"report.docx", "vulnerability-report.docx", "漏洞报告.docx"}
GENERIC_NOTE_FILENAMES = {"attachments.md", "attachment-index.md", "附件目录说明.md"}
GENERIC_SUPPLEMENT_FILENAMES = {"reproduction.md", "reproduction_note.md", "补充复现说明.md"}
PLACEHOLDER_REPORT_TEXT = {
    "zh-CN": [
        "最终判定待补充",
        "漏洞分析待补充",
        "评估依据待补充",
        "复现步骤待补充",
        "关键代码位置待补充",
        "影响信息待补充",
        "CVSS 信息待补充",
    ],
    "en-US": [
        "Final verdict pending",
        "Vulnerability analysis is not provided yet",
        "Assessment rationale is not provided yet",
        "Reproduction steps are not provided yet",
        "Key code path is not provided yet",
        "Impact details are not provided yet",
        "CVSS details are not provided yet",
    ],
}
HOST_FALLBACK_PATTERNS = [
    re.compile(r"\[record\|quick\]\s+\[docker\|host\]"),
    re.compile(r"\brecord host\b", re.IGNORECASE),
    re.compile(r"\bquick host\b", re.IGNORECASE),
    re.compile(r"runtime=host", re.IGNORECASE),
    re.compile(r"\[docker\|host\]"),
]
SCRIPT_PAUSE_PATTERNS = [
    re.compile(r"\bpause_step\s*\("),
    re.compile(r"\bsleep\s+['\"]?\$?[A-Za-z0-9_{-]+"),
]
SCRIPT_RUNTIME_PAUSE_PATTERNS = [
    re.compile(r"\bpause_step\b"),
    re.compile(r"\bsleep\s+['\"]?\$?[A-Za-z0-9_{-]+"),
]
SCRIPT_COLOR_PATTERNS = [
    re.compile(r"\\033\[[0-9;]+m"),
    re.compile(r"\$'\\033\[[0-9;]+m"),
    re.compile(r"\btput\s+setaf\b"),
    re.compile(r"\bC_(?:RED|GREEN|YELLOW|BLUE|MAGENTA|CYAN|RESET|BOLD)\b"),
]
SCRIPT_STEP_PATTERNS = [
    re.compile(r"Step\s+\d+/\d+"),
    re.compile(r"步骤\s*\d+/\d+"),
    re.compile(r"\bannounce_step\b"),
    re.compile(r"\bprint_banner\b"),
]
ZH_REVIEW_MARKERS = ["模式：", "运行环境：", "关键代码位置", "执行命令：", "证据汇总"]
EN_REVIEW_MARKERS = ["Mode:", "Runtime:", "Key code location:", "Run command:", "Evidence Summary"]
ZH_SUPPLEMENT_MARKERS = ["补充复现说明", "建议的最短复现路径", "关键成功证据"]
EN_SUPPLEMENT_MARKERS = ["Reproduction Supplement", "Recommended Shortest Reproduction Path", "Key Success Evidence"]
FORBIDDEN_BUNDLE_DIRS = {".omc", ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv", "evidence"}
ZH_ANALYSIS_MARKERS = ["位置：", "入口/可控输入：", "危险函数/危险操作：", "触发路径：", "根因：", "现有校验为何失效："]
EN_ANALYSIS_MARKERS = [
    "Location:",
    "Entry / controllable input:",
    "Dangerous operation:",
    "Trigger path:",
    "Root cause:",
    "Why existing checks fail:",
]
ZH_REPRODUCTION_MARKERS = ["环境准备", "执行", "预期", "实际", "结果证据"]
EN_REPRODUCTION_MARKERS = ["Environment", "Run command", "Expected", "Observed", "Evidence"]
ZH_QUALITY_LABELS = {
    "attacker": ["攻击者条件", "攻击前提", "攻击者前提"],
    "server": ["服务端条件", "服务端前提", "服务端配置条件"],
    "impact": ["安全影响", "安全影响说明"],
}
EN_QUALITY_LABELS = {
    "attacker": ["Attacker Condition", "Attack Preconditions", "Attacker Preconditions"],
    "server": ["Server Condition", "Server Preconditions", "Server Configuration Condition"],
    "impact": ["Security Impact", "Confirmed Security Impact"],
}
ZH_LEGACY_QUALITY_MARKERS = {
    "attacker": ["入口/可控输入："],
    "server": ["服务端条件：", "服务端前提：", "默认配置", "默认 IMPORT_IP_DENY_LIST", "服务端配置"],
    "impact": ["实际影响/边界：", "评估依据：", "结果证据：", "安全影响："],
}
EN_LEGACY_QUALITY_MARKERS = {
    "attacker": ["Entry / controllable input:"],
    "server": ["Server condition:", "Server precondition:", "default configuration", "server configuration"],
    "impact": ["Practical impact / boundary:", "Assessment rationale:", "Evidence:", "Security impact:"],
}
ZH_QUALITY_PLACEHOLDERS = {
    "待补充",
    "暂无",
    "无",
    "未知",
    "不详",
    "请补充",
    "占位",
    "todo",
    "tbd",
    "n/a",
}
EN_QUALITY_PLACEHOLDERS = {
    "pending",
    "todo",
    "tbd",
    "n/a",
    "na",
    "none",
    "unknown",
    "placeholder",
    "fillin",
    "notprovided",
}
SOURCE_PATH_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_./~-])"
    r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+"
    r"\.(?:js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|kt|kts|cs|c|cc|cpp|h|hpp|hh|rs|swift|scala|sh|bash|zsh|ps1|"
    r"yml|yaml|json|xml|html|vue|svelte|sql|ini|conf|toml|properties)"
    r"(?::\d+(?:-\d+)?)?",
    re.IGNORECASE,
)
LINE_LOCATION_PATTERN = re.compile(
    r"(?:[:#]L?|\bline(?:s)?\s+|行(?:号)?[:：]?\s*)\d+(?:\s*[-–]\s*\d+)?",
    re.IGNORECASE,
)
LINE_UNAVAILABLE_PATTERN = re.compile(
    r"line numbers? (?:are )?unavailable|line number unavailable|"
    r"行号不可用|无法提供行号|未提供行号",
    re.IGNORECASE,
)
CODE_LIKE_KEYWORD_PATTERN = re.compile(
    r"^\s*(?:const|let|var|function|return|if|else|for|while|class|def|import|from|export|await|async|try|catch|"
    r"throw|raise|public|private|protected|final|func|package|use|require|module\.exports|\$[A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*\s*[=:])\b"
)
CODE_LIKE_SYMBOL_PATTERN = re.compile(
    r"=>|==|!=|<=|>=|\|\||&&|[{}();=]|\.[A-Za-z_][A-Za-z0-9_]*\s*\(|"
    r"\b(?:require|fetch|axios|get|post|sendFile|readFileSync|writeFileSync|exec|eval|open|curl_exec|requests\.)\b",
    re.IGNORECASE,
)
CODE_CONTEXT_PLACEHOLDER_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^\s*(?:\d+\.\s*)?代码上下文\s*\d+\s*$",
        r"^\s*(?:\d+\.\s*)?Key\s+Code\s+Context\s*\d+\s*$",
        r"\bTODO\b",
        r"\bTBD\b",
        r"待补充",
        r"请补充",
        r"占位",
    )
]
CODE_CONTEXT_ABBREVIATION_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^\s*(?://|#|--|/\*)?\s*(?:\.\.\.|…)\s*(?:\*/)?\s*$",
        r"^\s*(?://|#|--)\s*(?:omitted|省略|略|snip|truncated)\b",
        r"\b(?:omitted|truncated for brevity|省略|略去|此处省略)\b",
    )
]
CODE_CONTEXT_EXPLANATION_MARKERS = {
    "zh-CN": {
        "input/source": ("攻击者", "可控", "不可信", "输入", "请求", "参数", "入口", "前提"),
        "propagation path": ("传播", "传递", "流向", "到达", "进入", "调用链", "触发路径", "路径"),
        "sink/dangerous operation": ("危险", "汇聚点", "sink", "调用", "执行", "读取", "写入", "fetch", "require", "sendfile", "readfilesync"),
        "missing guard/validation": ("缺失校验", "缺少校验", "未校验", "未验证", "没有校验", "validation", "guard", "deny"),
        "adjacent checks/out of scope": ("现有校验", "相邻校验", "已有校验", "不足", "失效", "无法阻断", "范围外", "out of scope"),
        "verified impact boundary": ("已验证", "边界", "不声称", "未声称", "docker", "poc", "影响", "危害"),
    },
    "en-US": {
        "input/source": ("attacker", "controlled", "untrusted", "input", "request", "parameter", "source", "precondition"),
        "propagation path": ("propagation", "propagate", "flow", "reaches", "passed", "call chain", "trigger path", "path"),
        "sink/dangerous operation": ("sink", "dangerous", "operation", "exec", "read", "write", "fetch", "require", "sendfile", "readfilesync"),
        "missing guard/validation": ("missing guard", "missing validation", "no validation", "not validate", "unchecked", "denylist", "allowlist"),
        "adjacent checks/out of scope": ("adjacent check", "existing check", "insufficient", "does not block", "out of scope", "bypass"),
        "verified impact boundary": ("verified", "impact boundary", "not claim", "not claimed", "docker", "poc", "impact", "boundary"),
    },
}
ZH_IMPACT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"机密性",
        r"数据泄露|信息泄露|敏感(?:信息|文件|数据)?(?:读取|泄露|暴露)?",
        r"读取|窃取|泄露|暴露|内网|SSRF",
        r"完整性|未授权|越权|篡改|修改|写入|伪造|权限",
        r"可用性|拒绝服务|DoS|崩溃|资源耗尽",
    )
]
EN_IMPACT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"confidentiality|data exposure|information disclosure",
        r"sensitive (?:file|data|information)|read|exfiltrat|leak|disclos",
        r"integrity|unauthori[sz]ed|authorization|modify|write|tamper|forge|privilege",
        r"availability|denial of service|DoS|crash|resource exhaustion",
        r"SSRF|internal service|internal network",
    )
]
ALLOWED_VERIFICATION_STATUSES = {
    "confirmed_in_docker",
    "high_confidence_unverified_due_to_sandbox_limitation",
}
PLACEHOLDER_VERIFICATION_VALUES = {
    "project-specific Docker image or Docker Compose service",
}
REQUIRED_VERIFICATION_FIELDS = {
    "schema_version",
    "finding_slug",
    "verification_status",
    "docker_required",
    "docker_image",
    "docker_command",
    "poc_path",
    "expected_observation",
    "observed_observation",
    "oracle_token",
    "evidence_files",
    "severity_escalation_attempted",
    "severity_escalation_result",
}
BROAD_AFFECTED_VERSION_PATTERNS = [
    re.compile(r"\ball\s+versions\b", re.IGNORECASE),
    re.compile(r"\bpotentially\s+all\s+versions\b", re.IGNORECASE),
    re.compile(r"所有版本"),
    re.compile(r"可能影响所有版本"),
]
RUNTIME_MISMATCH_TEXT_PATTERNS = [
    re.compile(r"source/runtime mismatch", re.IGNORECASE),
    re.compile(r"runtime/source mismatch", re.IGNORECASE),
    re.compile(r"source[- ]runtime mismatch", re.IGNORECASE),
    re.compile(r"源码/运行时不匹配"),
    re.compile(r"源代码/运行时不匹配"),
    re.compile(r"运行时.*不匹配"),
]
UNAUTHENTICATED_TITLE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bunauthenticated\b",
        r"\bno[- ]auth\b",
        r"\bpre[- ]auth(?:enticated|entication)?\b",
        r"未认证",
        r"未授权",
        r"无需认证",
        r"认证前",
    )
]
AUTHENTICATED_FLOW_MARKERS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"/auth/login",
        r"Authorization:\s*Bearer",
        r"\baccess_token\b",
        r"\brefresh_token\b",
    )
]
RECORDING_ZERO_STEP_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\[0/\d+\]",
        r"\b0/\d+\b",
        r"\bStep\s+0/\d+\b",
        r"步骤\s*0/\d+",
    )
]
SHELL_CONFIRMATION_PHRASE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bVULNERABILITY CONFIRMED\b",
        r"\bATTACK SUCCESS\b",
        r"漏洞已确认",
        r"攻击成功",
    )
]
SHELL_CONFIRMATION_PRINT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:echo|printf|highlight_success|highlight_danger|print_banner)\b.*(?:VULNERABILITY CONFIRMED|ATTACK SUCCESS)\b",
        r"\b(?:echo|printf|highlight_success|highlight_danger|print_banner)\b.*(?:漏洞已确认|攻击成功)",
    )
]
VARIANT_CANDIDATE_CONFIRMATION_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bvariant candidate confirmed\b",
        r"\bconfirmed variant candidate\b",
        r"同类候选已确认",
        r"变体候选已确认",
    )
]
VARIANT_CANDIDATE_REQUIRED_FIELDS = (
    "schema_version",
    "candidate_id",
    "variant_of",
    "bug_class",
    "file",
    "entry",
    "source_match",
    "sink_match",
    "root_cause_similarity",
    "negative_evidence",
    "rank",
    "score",
    "status",
    "recommended_next_step",
    "evidence_basis",
)
VARIANT_CANDIDATE_FORBIDDEN_FILE_PARTS = {
    ".git",
    "attachments",
    "confirmed",
    "node_modules",
    "vendor",
}
VARIANT_CANDIDATE_FORBIDDEN_TEXT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bconfirmed_in_docker\b",
        r"\bvulnerability confirmed\b",
        r"\bVULNERABILITY CONFIRMED\b",
        r"\bATTACK SUCCESS\b",
        r"漏洞已确认",
        r"同类候选已确认",
        r"变体候选已确认",
        r"(?<![A-Za-z0-9_-])confirmed/[^\s`'\"<>]*",
        r"\bconfirmed\s+(?:bundle|report|docx)\s+generation\b",
        r"\bgenerate\s+(?:a\s+)?(?:confirmed\s+)?(?:DOCX|report|bundle)\b",
        r"\brender_confirmed_vuln_docx\b",
        r"\bDOCX\b",
        r"生成\s*(?:confirmed\s*)?(?:DOCX|报告|bundle|证据包)",
        r"写入\s*confirmed/",
        r"进入\s*confirmed/",
    )
]
VARIANT_CANDIDATE_SIMILARITY_CONFIRMATION_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:similarity|resemblance|ranking|score)\b.{0,80}\b(?:sufficient|enough)\b.{0,80}\bconfirm",
        r"\bconfirm(?:ed|ation)?\b.{0,80}\b(?:because|since)\b.{0,80}\b(?:resembles?|similar|same seed|seed)\b",
        r"\b(?:candidate ranking|candidate score|ranked candidate)\b.{0,80}\b(?:docker proof|proof of docker|verification evidence|confirms?)\b",
        r"\b(?:seed similarity|similarity to (?:the )?seed)\b.{0,80}\b(?:proves?|confirms?|confirmation)\b",
        r"相似.{0,40}(?:足以|可以|能够|直接).{0,40}确认",
        r"(?:排序|排名|分数).{0,40}(?:Docker|复现|验证).{0,40}(?:证明|证据|确认)",
        r"因为.{0,40}(?:相似|类似|同根因|同类).{0,40}(?:确认|已确认)",
    )
]
VARIANT_CANDIDATE_MISUSE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"variant-candidates\.jsonl.{0,120}\b(?:proves?|proof|confirms?|confirmed|confirmation)\b",
        r"\b(?:proves?|proof|confirms?|confirmed|confirmation)\b.{0,120}variant-candidates\.jsonl",
        r"variant-candidates\.jsonl.{0,80}(?:证明|确认|已确认|确认依据)",
        r"(?:证明|确认|已确认|确认依据).{0,80}variant-candidates\.jsonl",
        r"\b(?:candidate ranking|candidate score|ranked candidate)\b.{0,120}\b(?:docker proof|proof of docker|verification evidence|confirms?|confirmed)\b",
        r"(?:候选排序|候选排名|候选分数).{0,80}(?:Docker|复现|验证).{0,40}(?:证明|证据|确认)",
        r"\b(?:candidate-only|candidate only)\s+evidence\b.{0,120}\b(?:substitute|replace|instead of)\b.{0,120}\b(?:verification-evidence\.json|replay evidence|direct-impact evidence)\b",
        r"候选.{0,40}证据.{0,40}(?:替代|代替).{0,40}(?:verification-evidence\.json|复现证据|直接影响证据)",
        r"\bvariant candidate\b.{0,120}\bconfirmed\b.{0,120}\b(?:resembles?|similar|similarity|same root cause|seed)\b",
        r"\bconfirmed\b.{0,120}\bvariant candidate\b.{0,120}\b(?:resembles?|similar|similarity|same root cause|seed)\b",
        r"(?:同类候选|变体候选).{0,80}(?:因为|由于).{0,40}(?:相似|类似|同根因|seed|种子).{0,40}(?:确认|已确认)",
        r"(?:同类候选|变体候选).{0,80}status.{0,20}(?:confirmed_in_docker|confirmed)",
        r"variant-candidates\.jsonl.{0,120}\"status\"\s*:\s*\"(?:confirmed_in_docker|confirmed)\"",
    )
]
GENERATED_WORKSPACE_PART_PATTERN = re.compile(r"^security-research-.+")
VARIANT_SEED_REQUIRED_FIELDS = (
    "schema_version",
    "seed_id",
    "confirmed_bundle_path",
    "bug_class",
    "root_cause",
    "source_pattern",
    "propagation_pattern",
    "sink_pattern",
    "missing_constraint_pattern",
    "trigger_condition",
    "docker_success_oracle",
    "search_scope",
    "negative_filters",
)
VARIANT_SEED_FINAL_NO_UNKNOWN_FIELDS = (
    "root_cause",
    "source_pattern",
    "sink_pattern",
    "docker_success_oracle",
)
VARIANT_SEED_ATTACKER_SOURCE_PATTERN = re.compile(
    r"\b(attacker|user[- ]controlled|untrusted|external|request|http|upload|webhook|"
    r"low[- ]privilege|authenticated user|anonymous user|cli argument|user input)\b|"
    r"攻击者|用户可控|不可信|外部输入|请求|上传|低权限|匿名用户|命令行参数",
    re.IGNORECASE,
)
VARIANT_SEED_SINK_FAMILY_PATTERN = re.compile(
    r"\b(sink|api|exec|command|shell|fetch|request|http client|open-url|filesystem|file read|"
    r"file write|path traversal|deseriali[sz]e|template|sql|query|redirect|eval|dangerous behavior)\b|"
    r"汇聚点|危险行为|文件读|文件写|命令执行|反序列化|模板|查询|重定向",
    re.IGNORECASE,
)
VARIANT_SEED_ORACLE_RUNTIME_PATTERN = re.compile(
    r"\b(docker|compose|container|verification-evidence\.json|confirmed_in_docker|replay|"
    r"runtime evidence|log|oracle|success marker)\b|运行时证据|复现日志|成功判据|容器",
    re.IGNORECASE,
)
VARIANT_SEED_UNBOUNDED_SCOPE_PATTERN = re.compile(
    r"\b(all repositories|any repository|global search|internet|github-wide|cross[- ]repo)\b|"
    r"全网|所有仓库|跨仓库",
    re.IGNORECASE,
)
VARIANT_SEED_SAME_REPO_SCOPE_PATTERN = re.compile(
    r"\b(same|target|repository|repo)\b|同一仓库|目标仓库",
    re.IGNORECASE,
)
SHELL_SUCCESS_ORACLE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bjq\s+-e\b",
        r"\bgrep\s+-q\b",
        r"\btest\s+",
        r"\[\[",
        r"^\s*case\s+",
        r"^\s*if\b",
        r";\s*then\b",
        r"\bHTTP[_ -]?(?:status|code)?\b",
        r"\bstatus_code\b",
        r"\bresponse[_-]?(?:body|json|content)?\b",
        r"\bjson\b",
        r"\b(?:require|assert|check|verify)[A-Za-z0-9_ -]*(?:success|marker|oracle|status|response|json|ok)\b",
        r"\bexit\s+1\b",
    )
]
SHELL_FAIL_OPEN_ORACLE_COMMAND_PATTERN = re.compile(
    r"\b(?:grep|jq|curl|docker\s+logs|test)\b|\[\[|\[\s",
    re.IGNORECASE,
)
SHELL_FAIL_OPEN_SOFTENER_PATTERN = re.compile(r"\|\|\s*(?:echo|printf|true|:)\b", re.IGNORECASE)
SHELL_FAIL_CLOSED_SOFTENER_PATTERN = re.compile(r"\|\|.*\b(?:exit|return)\s+[1-9][0-9]*\b", re.IGNORECASE)
COMPOSE_FILE_PATTERN = re.compile(r"^(?:docker-compose.*|compose.*)\.ya?ml$", re.IGNORECASE)
TECHNICAL_TEXT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"https?://",
        r"\b(?:curl|docker|python3?|jq|grep|sed|awk|npm|yarn|pnpm|uv|bash|sh)\b",
        r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/",
        r"\b(?:Authorization|Content-Type|Accept|Cookie|User-Agent):",
        r"\bCVSS:\d\.\d/",
        r"\b[A-Za-z_][A-Za-z0-9_]*=",
        r"[{}[\]<>`$]",
        r"(?:^|\s)/(?:[A-Za-z0-9_.-]+/)+",
        r"\b(?:VULNERABILITY CONFIRMED|ATTACK SUCCESS)\b",
        r"漏洞已确认|攻击成功",
    )
]
STRUCTURED_TARGET_FIELDS = ("attack_target", "ssrf_target", "target_url")
ZH_REAL_WORLD_HEADINGS = {
    "实际场景中的危害与利用方式",
    "实际利用场景",
    "真实利用链",
    "攻击路径与影响外显",
}
EN_REAL_WORLD_HEADINGS = {
    "Real-World Exploitability",
    "Practical Exploitation Path",
    "Real-World Impact",
    "Attack Path and Observable Impact",
    "Practical Impact and Exploitation Path",
}
ZH_EXPLOITABILITY_MARKERS = {
    "scenario": ("场景", "真实", "实际", "部署", "业务", "应用", "系统", "服务", "消费", "上游"),
    "attacker": ("攻击者", "用户", "可控", "控制", "污染", "提交", "访问", "认证", "权限", "输入", "参数"),
    "call_chain": ("调用链", "触发链", "链路", "路径", "进入", "到达", "流向", "函数", "组件", "接口", "Sink", "汇聚点"),
    "direct_impact": ("直接危害", "直接影响", "业务后果", "危害", "后果", "响应", "输出", "回调", "流量", "不可用", "泄露", "绕过", "DIRECT_IMPACT"),
    "boundary": ("已验证", "验证", "Docker", "PoC", "证明", "确认", "边界", "限定", "不声称", "未验证", "不扩大", "仅"),
}
EN_EXPLOITABILITY_MARKERS = {
    "scenario": ("scenario", "real-world", "practical", "deployment", "business", "application", "service", "consumer", "upstream"),
    "attacker": ("attacker", "user", "control", "influence", "poison", "submit", "access", "authenticated", "privilege", "input"),
    "call_chain": ("call chain", "trigger path", "path", "reaches", "flows", "function", "component", "api", "endpoint", "sink"),
    "direct_impact": ("direct impact", "direct consequence", "business consequence", "impact", "response", "output", "callback", "traffic", "unavailable", "exposure", "bypass", "DIRECT_IMPACT"),
    "boundary": ("verified", "docker", "poc", "confirmed", "proven", "boundary", "limited", "not claim", "not verified", "stronger"),
}
EXPLOITABILITY_DISPLAY = {
    "zh-CN": {
        "scenario": "真实使用/业务场景",
        "attacker": "攻击者条件/可控输入",
        "call_chain": "攻击者输入到受影响代码的触发链",
        "direct_impact": "直接危害/业务后果证据",
        "boundary": "已验证影响边界/未声称影响",
    },
    "en-US": {
        "scenario": "real-world/business scenario",
        "attacker": "attacker condition / controllable input",
        "call_chain": "attacker input to affected-code trigger path",
        "direct_impact": "direct impact / business consequence evidence",
        "boundary": "verified impact boundary / non-claimed impact",
    },
}
STRONG_ATTACKER_CONTROL_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"arbitrary code execution",
        r"malicious\s+JS",
        r"恶意\s*JS",
        r"攻击者已能执行",
        r"直接执行(?:恶意|攻击者|JS|Python|PHP|可执行|本地源文件)",
        r"写入可执行文件",
        r"attacker controls? a local source file",
        r"attacker-controlled local source file",
    )
]
PACKAGE_MANAGER_INSTALL_PATTERN = re.compile(r"\b(?:npm|yarn|pnpm)\s+(?:install|i|ci|add)\b", re.IGNORECASE)
INSTALL_LIFECYCLE_SAFE_PATTERN = re.compile(
    r"--ignore-scripts|--offline|--prefer-offline|file:|\.tgz\b|attachments/|vendor/",
    re.IGNORECASE,
)
SCRIPT_PARENT_TRAVERSAL_PATTERN = re.compile(
    r"(?P<token>(?:\$\{?(?:SCRIPT_DIR|BUNDLE_ROOT|ATTACH_DIR|PWD)\}?/)?(?:\.\./)+(?:[A-Za-z0-9_.${}/-]+)?)"
)
POC_LABEL_PATTERN = re.compile(r"\bP(?:o)?C[-\s]*(\d+)\b", re.IGNORECASE)
VIDEO_SUFFIXES = {".mp4", ".mov", ".webm", ".mkv"}
TEXT_EVIDENCE_SUFFIXES = {
    ".bash",
    ".cjs",
    ".conf",
    ".env",
    ".ini",
    ".js",
    ".json",
    ".log",
    ".mjs",
    ".md",
    ".php",
    ".py",
    ".rb",
    ".sh",
    ".txt",
    ".yaml",
    ".yml",
}
DIRECT_IMPACT_ORACLE_PATTERN = re.compile(
    r"\bDIRECT_(?:[A-Z0-9_]+_)?IMPACT_CONFIRMED\b|"
    r"\bDIRECT_AVAILABILITY_IMPACT_CONFIRMED\b|"
    r"\b(?:DoS|DOS|SSRF|RCE|AUTH|SESSION|POLLUTION|CODE_INJECTION|PATH_TRAVERSAL)_CONFIRMED\b|"
    r"直接危害标记已写入|Direct-impact marker recorded|"
    r"callback received|SSRF callback|session forged|authentication bypass confirmed|code execution confirmed|"
    r"拒绝服务成功|收到回调|回调已触发|认证绕过成功|会话伪造成功|代码执行成功",
    re.IGNORECASE,
)
RAW_STRUCTURED_OBJECT_PATTERNS = [
    re.compile(r"^\s*[\[{]\s*['\"][A-Za-z0-9_ .:/-]{2,}['\"]\s*:", re.DOTALL),
    re.compile(r"^\s*[\[{].{0,500}\b(?:True|False|None)\b.{0,500}[\]}]\s*$", re.DOTALL),
    re.compile(r"\b(?:OrderedDict|defaultdict|SimpleNamespace|Namespace)\s*\(", re.IGNORECASE),
]
RAW_STRUCTURED_KEY_VALUE_PATTERN = re.compile(r"['\"][A-Za-z0-9_ .:/-]{2,}['\"]\s*:")
RAW_STRUCTURED_CODE_PREFIX_PATTERN = re.compile(
    r"^\s*(?:const|let|var|return|if|else|for|while|function|def|class|import|export|"
    r"echo|printf|cat|curl|docker|python3?|node|php|bash|sh)\b",
    re.IGNORECASE,
)
MUTABLE_RUNTIME_IDENTITY_PATTERN = re.compile(
    r"(?:测试版本/分支|测试版本|测试分支|影响版本|版本号|target\s+version|affected\s+version|"
    r"tested\s+(?:version|branch|commit)|branch|tag|docker\s+image|image)[^\n。.;]{0,100}"
    r"(?:\blatest\b|\bmain\b|\bmaster\b|\bcurrent\s+(?:version|branch|commit)\b|当前版本|当前分支|最新版本|主分支)"
    r"|(?<![A-Za-z0-9_.-])[A-Za-z0-9][A-Za-z0-9_.\/-]+:latest\b",
    re.IGNORECASE,
)
STABLE_RUNTIME_IDENTITY_ANCHOR_PATTERN = re.compile(
    r"\b(?:v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9_.-]+)?|[0-9a-f]{7,40}|"
    r"sha256:[0-9a-f]{16,}|20\d{2}-\d{2}-\d{2}|default configuration|默认配置|"
    r"pinned|固定|digest|commit|tagged release|release)\b",
    re.IGNORECASE,
)
DIRECT_IMPACT_MARKER_TOKEN_PATTERN = re.compile(
    r"\bDIRECT_(?:[A-Z0-9_]+_)?IMPACT_CONFIRMED\b|\bDIRECT_AVAILABILITY_IMPACT_CONFIRMED\b"
)
SSRF_HINT_PATTERN = re.compile(
    r"\bSSRF\b|server[- ]side request forgery|服务端请求伪造|内网请求|metadata service|169\.254\.169\.254",
    re.IGNORECASE,
)
SSRF_HIT_ONLY_PATTERN = re.compile(
    r"\b(?:HIT|METADATA HIT|request received|callback received|SSRF callback|listener callback)\b|"
    r"收到请求|收到回调|请求命中|回调命中|监听器收到",
    re.IGNORECASE,
)
SSRF_RESPONSE_EXPOSURE_PATTERN = re.compile(
    r"\b(?:INTERNAL_RESPONSE_[A-Z0-9_]*CONFIRMED|RESPONSE_[A-Z0-9_]*EXFILTRATED|"
    r"INTERNAL_[A-Z0-9_]*(?:EXFILTRATED|EXPOSED|DISCLOSED|LEAKED)_CONFIRMED|"
    r"(?:internal|metadata|service)\s+(?:response|body|content|state|secret|data).{0,80}"
    r"(?:exfiltrat|expos|disclos|leak|returned|logged|written|output)|"
    r"(?:internal|metadata|service|secret|credential)\s+(?:response|body|content|state|secret|data).{0,80}"
    r"(?:visible|observable|in target output|in log|returned to caller)|"
    r"SecretAccessKey|AccessKeyId|credential|bounded direct impact|bounded impact)\b|"
    r"内部(?:响应|服务|状态|数据|凭证|密钥)|"
    r"响应内容.{0,40}(?:外显|泄露|进入目标输出|写入日志|返回)|"
    r"(?:敏感|内部).{0,30}(?:外显|泄露|进入目标输出|写入日志|返回)|"
    r"有界直接危害",
    re.IGNORECASE,
)
SSRF_RESPONSE_EXPOSURE_ORACLE_PATTERN = re.compile(
    r"\b(?:INTERNAL_RESPONSE_[A-Z0-9_]*CONFIRMED|RESPONSE_[A-Z0-9_]*EXFILTRATED|"
    r"INTERNAL_[A-Z0-9_]*(?:EXFILTRATED|EXPOSED|DISCLOSED|LEAKED)_CONFIRMED|"
    r"SecretAccessKey|AccessKeyId|credential_value_observed|sensitive_value_observed)\b|"
    r"(?:response|body|content|secret|credential).{0,80}"
    r"(?:reached|returned to|visible in|observable in|written to|logged in).{0,80}"
    r"(?:target output|attacker output|reviewer output|replay log|evidence log|file|page)|"
    r"(?:响应内容|内部内容|敏感数据|凭证|密钥).{0,50}(?:进入目标输出|返回给攻击者|写入日志|写入文件|审核可见)",
    re.IGNORECASE,
)
SSRF_CALLBACK_BOUNDARY_PATTERN = re.compile(
    r"\b(?:outbound request reachability|callback observed|callback-only|reachability only|listener callback only|"
    r"request callback|server-side request was issued|bounded to callback|bounded reachability)\b|"
    r"(?:仅|只)声称.{0,40}(?:回调|请求可达|出站请求|callback)|"
    r"(?:不声称|未验证|not claim|not claimed|not verified).{0,60}(?:响应内容|配置|凭据|敏感|response content|configuration|credential|sensitive)",
    re.IGNORECASE,
)
SSRF_STRONG_IMPACT_CLAIM_PATTERNS = (
    r"\b(?:response|body|content).{0,80}(?:exfiltrat|expos|disclos|leak|returned|readable|visible)\b",
    r"\b(?:configuration|config|credential|secret|token|sensitive data|sensitive information).{0,80}(?:expos|disclos|leak|read|exfiltrat)\b",
    r"\b(?:metadata|internal service).{0,80}(?:response|body|content|credential|secret).{0,80}(?:expos|disclos|leak|returned|readable)\b",
    r"响应内容.{0,50}(?:外显|泄露|暴露|返回|读取)",
    r"(?:配置|凭据|密钥|敏感(?:信息|数据)?).{0,50}(?:泄露|暴露|读取|外显)",
    r"内部(?:服务|metadata|元数据).{0,50}(?:响应|内容|凭据|密钥).{0,50}(?:泄露|暴露|返回|读取)",
)
REPLAY_LOG_PLACEHOLDER_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"Zhulong reviewer replay log placeholder",
        r"Run the bundle-root replay script to refresh this file",
        r"\bplaceholder\b",
        r"待补充",
        r"占位",
    )
]
REPLAY_TRANSCRIPT_COMMAND_PATTERNS = [
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in (
        r"^\s*(?:\[command\]|COMMAND:|Run command:|执行命令[:：]|命令[:：])",
        r"^\s*(?:\$|\+)\s*(?:docker|python3?|node|php|bash|sh|curl|jq|grep)\b",
        r"\brun_logged_command\b",
    )
]
REPLAY_TRANSCRIPT_RAW_OUTPUT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in (
        r"^\s*(?:RAW OUTPUT|stdout|stderr|command output|proof output|container logs?)\s*[:：]",
        r"^\s*(?:原始输出|命令输出|证明输出|容器日志)\s*[:：]",
    )
]
REPLAY_TRANSCRIPT_ORACLE_CHECK_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bgrep\s+-[A-Za-z]*F?q[A-Za-z]*\b",
        r"\bjq\s+-e\b",
        r"\bsuccess marker verified\b",
        r"\bdeterministic success marker verified\b",
        r"\bverified\b.{0,80}\b(?:success|oracle|marker)\b",
        r"确定性成功标记.{0,40}(?:验证|已验证)",
        r"成功标记.{0,40}(?:验证|已验证)",
        r"直接危害标记已写入|Direct-impact marker recorded",
    )
]
REPLAY_TRANSCRIPT_EXIT_STATUS_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:exit(?:\s+status|\s+code)?|return\s+code|status)\s*[:=]\s*0\b",
        r"\b(?:result|结果)\s*[:：]\s*(?:success|passed|ok|成功|通过)\b",
    )
]
REPLAY_LOG_HEADING_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^Zhulong reviewer replay log$",
        r"^Generated at:",
        r"^Replay contract direct-impact marker:",
        r"^#+\s*.*replay.*$",
    )
]
REPLAY_LOG_UNTRUSTED_MESSAGE = (
    "is placeholder-only or marker-only; run/copy a real replay transcript "
    "with command/output/oracle evidence"
)
REPLAY_CLASSIFICATION_ISSUE_CODES = {
    "empty_or_nearly_empty": "REPLAY_LOG_EMPTY",
    "placeholder_log": "REPLAY_LOG_PLACEHOLDER",
    "marker_only_log": "REPLAY_LOG_MARKER_ONLY",
    "thin_or_explanatory_log": "REPLAY_LOG_THIN_TRANSCRIPT",
}
COLLECTABLE_ISSUE_CODES = {
    "REVIEWER_INDEX_ARTIFACT_MISSING",
    "REPLAY_LOG_UNREGISTERED",
    "REPLAY_LOG_UNTRUSTED",
    *REPLAY_CLASSIFICATION_ISSUE_CODES.values(),
    "DIRECT_IMPACT_MARKER_MISMATCH",
    "REPLAY_LOG_MARKER_MISSING",
    "FIXTURE_PROVENANCE_MISSING",
    "SSRF_IMPACT_OVERCLAIM",
    "CODE_CONTEXT_MINIMUM_QUALITY",
    "REPLAY_HELPER_PAUSE_CONTRACT",
    "REPLAY_HELPER_READINESS_PAUSE_SEPARATION",
    "REPLAY_HELPER_ABSOLUTE_EVIDENCE_PATH",
    "LOCAL_HELPER_MISSING",
    "ROOT_SCRIPT_CONTEXT_MISSING",
    "ROOT_SCRIPT_SUCCESS_CHECK_MISSING",
    "RAW_STRUCTURED_OBJECT_LEAK",
    "IMPACT_CLAIM_UNSUPPORTED",
    "DEPLOYMENT_PREREQUISITE_OMITTED",
    "BUG_CLASS_EVIDENCE_MISMATCH",
    "SEVERITY_EVIDENCE_MISMATCH",
    "CVSS_INVALID",
    "CVSS_SCORE_MISMATCH",
    "CVSS_DEPENDENCY_MISSING",
    "VALIDITY_VERDICT_NOT_PROMOTABLE",
    "SOURCE_BINDING_MISSING",
    "SOURCE_REF_MISMATCH",
    "BUILD_MANIFEST_INVALID",
    "REPLAY_PROVISIONING_UNSUPPORTED",
    "REPLAY_STARTUP_MISSING",
}
COPIED_REPLAY_SOURCE_KINDS = {"copied_successful_transcript", "historical_successful_transcript"}
BUILD_MANIFEST_LEGACY_PATH_FIELDS = (
    "contract_path",
    "staging_path",
    "final_path",
    "renderer_input_path",
)
BUILD_MANIFEST_RUNTIME_PHASES = (
    "target_build",
    "target_startup",
    "health_check",
    "local_replay",
    "clean_room_replay",
)
BUILD_MANIFEST_STATIC_STATUSES = {"pending", "passed", "failed"}
BUILD_MANIFEST_PROMOTION_STATUSES = {"not_promoted", "promoted", "failed"}
BUILD_MANIFEST_RUNTIME_STATUSES = {"not_executed", "passed", "failed", "not_applicable", "evidence_unverifiable"}
SHA256_HEX_PATTERN = re.compile(r"[0-9a-f]{64}")
ROOT_ARTIFACT_REFERENCE_PATTERNS = [
    re.compile(r"\bdocker\s+build\b[^\n;&|]*?(?:-f|--file)\s+(?P<path>[^\s'\";&|]+)", re.IGNORECASE),
    re.compile(r"\bdocker\s+compose\b[^\n;&|]*?-f\s+(?P<path>[^\s'\";&|]+)", re.IGNORECASE),
    re.compile(
        r"\b(?:python3?|node|bash|sh|php|ruby)\s+(?P<path>\./)?(?P<file>[A-Za-z0-9_.-]+\.(?:py|js|mjs|cjs|sh|bash|php|rb))\b",
        re.IGNORECASE,
    ),
    re.compile(r"(?<![A-Za-z0-9_/.-])(?P<path>\./[A-Za-z0-9_.-]+\.(?:sh|bash|py|js|mjs|cjs|php|rb))\b", re.IGNORECASE),
]
STRUCTURED_NARRATIVE_FIELDS = (
    "root_cause",
    "root_cause_zh",
    "root_cause_en",
    "missing_guard",
    "missing_guard_zh",
    "missing_guard_en",
    "missing_constraint",
    "missing_constraint_zh",
    "missing_constraint_en",
    "dangerous_sink",
    "sink",
    "call_chain",
    "propagation_path",
    "impact_boundary",
    "direct_impact_marker",
)
SHELL_ASSIGNMENT_PATTERN_TEMPLATE = r"^\s*{name}=(?:'([^']*)'|\"([^\"]*)\"|([^#\s]+))"
URL_HOST_PATTERN = re.compile(r"https?://([^/\s'\"`$)]+)", re.IGNORECASE)
READINESS_CHECK_LINE_PATTERN = re.compile(r"\b(?:readiness|ready|health|healthcheck|健康|就绪)\b", re.IGNORECASE)
FUNCTIONAL_WAIT_SCOPE_PATTERN = re.compile(
    r"(?:readiness|ready|health|healthcheck|startup|retry|backoff|poll|wait|启动|重试|退避|健康|就绪)",
    re.IGNORECASE,
)
FUNCTIONAL_WAIT_VARIABLE_ASSIGNMENT_PATTERN = re.compile(
    r"\b(?:READY|READINESS|HEALTH|STARTUP|RETRY|BACKOFF|WAIT|POLL)[A-Z0-9_]*\s*="
)
REVIEWER_PAUSE_VARIABLE_REFERENCE_PATTERN = re.compile(
    r"(?:\$\{?(?:REVIEWER_PAUSE_SHORT|REVIEWER_PAUSE_LONG|PAUSE_SHORT|PAUSE_LONG)\}?|"
    r"\b(?:REVIEWER_PAUSE_SHORT|REVIEWER_PAUSE_LONG|PAUSE_SHORT|PAUSE_LONG)\b)"
)
SLEEP_COMMAND_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])sleep\s+")
REVIEWER_OUTPUT_ABSOLUTE_EVIDENCE_VAR_PATTERN = re.compile(
    r"(?:\$\{(?:REPLAY_LOG|EVIDENCE_DIR|ATTACH_DIR)\}|"
    r"\$(?:REPLAY_LOG|EVIDENCE_DIR|ATTACH_DIR)(?![A-Za-z0-9_]))"
)
DISPLAYED_REPLAY_COMMAND_PATTERN = re.compile(
    r"\b(?:docker\s+(?:run|compose|exec|logs|build|cp)|"
    r"(?:python3?|node|php|bash|sh)\s+(?:attachments/|\./|\$\{?(?:SCRIPT_DIR|ATTACH_DIR|BUNDLE_ROOT)\}?/))",
    re.IGNORECASE,
)
EXECUTED_REPLAY_COMMAND_PATTERN = re.compile(
    r"^\s*(?!.*\b(?:function|record|show|print|echo|printf)\b)"
    r"(?:run_logged_command\b|"
    r"(?:docker\s+(?:run|compose|exec|logs|build|cp)|"
    r"(?:python3?|node|php|bash|sh)\s+(?:attachments/|\./|\$\{?(?:SCRIPT_DIR|ATTACH_DIR|BUNDLE_ROOT)\}?/)))",
    re.IGNORECASE,
)
LOCAL_HELPER_REFERENCE_PATTERNS = [
    re.compile(
        r"\b(?:bash|sh|python3?|node|php)\s+(?P<path>['\"]?\./[A-Za-z0-9_.-]+(?:\.(?:sh|bash|py|js|mjs|cjs|php))?)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z0-9_/.-])(?P<path>\./[A-Za-z0-9_.-]+(?:\.(?:sh|bash|py|js|mjs|cjs|php))?)",
        re.IGNORECASE,
    ),
]
REVIEWER_EVIDENCE_ADDENDUM = "reviewer-evidence-and-impact.md"
REVIEWER_EVIDENCE_INDEX = Path("attachments/reviewer-evidence-index.json")
REVIEWER_INDEX_ARTIFACT_KEYS = {
    "artifact",
    "artifacts",
    "artifact_file",
    "artifact_files",
    "artifact_path",
    "artifact_paths",
    "build_context",
    "evidence_file",
    "evidence_files",
    "evidence_output",
    "evidence_outputs",
    "file",
    "files",
    "fixture_file",
    "fixture_files",
    "media",
    "poc_file",
    "poc_files",
    "source_evidence",
    "source_file",
    "source_files",
    "vendor_fixture",
    "video_evidence",
    "video_file",
    "video_files",
}
REVIEWER_INDEX_ORACLE_KEYS = {
    "oracle_token",
    "oracle_tokens",
    "success_oracle",
    "success_oracles",
    "success_token",
    "success_tokens",
}
REVIEWER_COMMAND_KEYS = (
    "bundle_root_command",
    "replay_command",
    "reviewer_command",
    "shortest_replay_command",
)
REVIEWER_ADDENDUM_MARKERS = {
    "boundary": (
        "attacker",
        "capability",
        "boundary",
        "precondition",
        "condition",
        "not claim",
        "not verified",
        "攻击者",
        "前提",
        "条件",
        "边界",
        "不声称",
        "未验证",
        "不主张",
    ),
    "impact": ("impact", "harm", "verified", "影响", "危害", "已验证", "实测"),
    "oracle": ("oracle", "success token", "evidence", "成功判据", "证据", "token"),
    "replay": ("./run-", "docker", "replay command", "复现命令", "最短复现", "审核方最短"),
}
REVIEWER_PLACEHOLDER_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bTODO\b",
        r"\bTBD\b",
        r"\bplaceholder\b",
        r"待补充",
        r"请补充",
        r"占位",
        r"暂无",
    )
]
SUBMITTER_LOCAL_IMAGE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bselftest:local(?:[-_.A-Za-z0-9]*)?\b",
        r"\b[A-Za-z0-9_.-]*selftest[A-Za-z0-9_.-]*:local(?:[-_.A-Za-z0-9]*)?\b",
        r"\b[A-Za-z0-9_.-]+:local(?:[-_.A-Za-z0-9]*)\b",
        r"\b[A-Za-z0-9_.-]+:latest-local(?:[-_.A-Za-z0-9]*)?\b",
    )
]
REMOTE_LATEST_IMAGE_PATTERN = re.compile(
    r"\b(?:docker\s+(?:run|pull|build|compose)|image:)\b[^\n`'\"]*:[Ll]atest\b",
    re.IGNORECASE,
)
FIXTURE_HINT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bminimal\s+fixture\b",
        r"\bfixture[- ]based\b",
        r"\bvendored?\b",
        r"\bvendor/",
        r"attachments/vendor",
        r"attachments/fixture",
        r"uses_bundle_local_fixture",
        r"uses_bundle_local_vendor",
        r"最小\s*fixture",
        r"内置\s*fixture",
    )
]
LIBRARY_HINT_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\blibrary vulnerability\b",
        r"\blibrary/package\b",
        r"\bpublic API\b",
        r"\bconsumer application\b",
        r"\bpackage vulnerability\b",
        r"\bprototype pollution\b",
        r"\bObject\.prototype\b",
        r"\bQ\.(?:set|get|post|invoke)\b",
        r"库漏洞",
        r"库本身",
        r"上层应用",
        r"消费方",
        r"原型链污染",
        r"全局\s*Object\.prototype",
    )
]
NONCLAIM_MARKERS = (
    "not claim",
    "not claimed",
    "not verified",
    "does not claim",
    "no direct",
    "未验证",
    "不声称",
    "不主张",
    "不作为",
    "不应",
    "不是",
    "没有在本包中验证",
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate a confirmed vulnerability report bundle for structural and content stability."
    )
    parser.add_argument("--bundle-dir", help="Per-vulnerability bundle directory under confirmed/.")
    parser.add_argument(
        "--variant-seed-card",
        help="Validate one P6.2 Variant Seed Card JSON object or JSONL file instead of a confirmed bundle.",
    )
    parser.add_argument(
        "--workspace-dir",
        help=(
            "Audit workspace root for variant seed confirmed-bundle gating. "
            "When omitted, formal evidence/variant-analysis/seeds.jsonl paths are inferred fail-closed."
        ),
    )
    parser.add_argument(
        "--variant-candidates",
        help="Validate one P6.4 variant-candidates JSONL file or JSON array instead of a confirmed bundle.",
    )
    parser.add_argument(
        "--variant-seed-draft",
        action="store_true",
        help="Allow draft-only unknown values in non-final Variant Seed Cards.",
    )
    parser.add_argument(
        "--language",
        choices=["zh-CN", "en-US", "auto"],
        default="auto",
        help="Expected output language. Defaults to auto-detect from filenames/content.",
    )
    parser.add_argument(
        "--require-original-input",
        action="store_true",
        help="Require supplied original-input text, PNG and DOCX binding; this is not capture authenticity or recording proof.",
    )
    parser.add_argument(
        "--require-standalone-replay",
        action="store_true",
        help="Require static provisioning inputs for the supported literal Compose replay subset; does not execute build/replay or prove offline availability.",
    )
    parser.add_argument(
        "--with-libreoffice",
        action="store_true",
        help="If LibreOffice is installed, also perform a headless DOCX->PDF conversion test.",
    )
    parser.add_argument(
        "--with-markitdown",
        action="store_true",
        help="If MarkItDown is installed, also perform a DOCX->Markdown extraction smoke test.",
    )
    parser.add_argument(
        "--write-audit-event",
        action="store_true",
        help=(
            "After successful validation, append a bundle_validated event to the workspace audit log. "
            "This is opt-in so standalone/offline bundle validation keeps its historical behavior."
        ),
    )
    parser.add_argument(
        "--all-errors",
        action="store_true",
        help="Collect focused high-churn final bundle issues instead of stopping at the first one.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="With --all-errors, emit a machine-readable validation issue report.",
    )
    parser.add_argument(
        "--output-errors",
        help="With --all-errors, write the machine-readable validation issue report to this JSON path.",
    )
    return parser.parse_args()


@dataclass
class ValidationIssue:
    code: str
    severity: str
    path: str
    message: str
    fix: str

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
            "fix": self.fix,
        }


class CollectedValidationFailure(Exception):
    pass


class IssueCollector:
    def __init__(self, *, all_errors: bool) -> None:
        self.all_errors = all_errors
        self.issues: list[ValidationIssue] = []
        self._seen: set[tuple[str, str, str]] = set()

    def add(
        self,
        message: str,
        *,
        code: str | None = None,
        path: str | None = None,
        fix: str | None = None,
        severity: str = "error",
    ) -> ValidationIssue:
        inferred_code, inferred_path, inferred_fix = infer_issue_details(message)
        issue = ValidationIssue(
            code=code or inferred_code,
            severity=severity,
            path=path or inferred_path,
            message=message,
            fix=fix or inferred_fix,
        )
        key = (issue.code, issue.path, issue.message)
        if key not in self._seen:
            self.issues.append(issue)
            self._seen.add(key)
        return issue


ACTIVE_ISSUE_COLLECTOR: IssueCollector | None = None


def first_match(pattern: str, text: str) -> str:
    match = re.search(pattern, text)
    return match.group(0) if match else "$"


def infer_issue_details(message: str) -> tuple[str, str, str]:
    lower = message.lower()
    if "registered replay log" in lower and ("does not exist inside bundle" in lower or "must point to a file" in lower):
        return (
            "REVIEWER_INDEX_ARTIFACT_MISSING",
            first_match(r"attachments/[^\s`'\"<>]+\.log", message),
            "Fix replay log registration so every registered .log exists inside the delivered bundle.",
        )
    if "reviewer evidence index referenced artifact path does not exist" in lower:
        return (
            "REVIEWER_INDEX_ARTIFACT_MISSING",
            first_match(r"(?:attachments|\.?\.?)/[^\s`'\"<>]+", message),
            "Fix attachments/reviewer-evidence-index.json so every artifact path is bundle-relative and exists.",
        )
    if "replay .log evidence must be registered" in lower or ".log output is not registered" in lower or "must be registered" in lower:
        return (
            "REPLAY_LOG_UNREGISTERED",
            first_match(r"attachments/[^\s`'\"<>]+\.log", message),
            "Register the replay log in verification-evidence.json evidence_files or attachments/reviewer-evidence-index.json.",
        )
    if REPLAY_LOG_UNTRUSTED_MESSAGE in message:
        return (
            "REPLAY_LOG_UNTRUSTED",
            first_match(r"attachments/[^\s`'\"<>]+\.log", message),
            "Replace placeholder/thin replay output with a real command/output/oracle transcript.",
        )
    if "direct_impact_marker does not match" in lower or "direct-impact marker is inconsistent" in lower:
        return (
            "DIRECT_IMPACT_MARKER_MISMATCH",
            "verification-evidence.json",
            "Use the same direct-impact marker across the replay helper, evidence JSON, replay log, and reviewer material.",
        )
    if "does not contain the deterministic direct-impact marker" in lower:
        return (
            "REPLAY_LOG_MARKER_MISSING",
            first_match(r"attachments/[^\s`'\"<>]+\.log", message),
            "Regenerate the replay log from the root helper so it records the deterministic direct-impact marker.",
        )
    if "source-grounded provenance" in lower or "fixture-based or vendored-source replay" in lower:
        return (
            "FIXTURE_PROVENANCE_MISSING",
            "reviewer-facing material",
            "Document upstream source, preserved vulnerable behavior, sufficiency rationale, and non-claims for fixture replay.",
        )
    if "ssrf" in lower and ("overclaim" in lower or "callback/reachability" in lower or "response-exposure" in lower):
        return (
            "SSRF_IMPACT_OVERCLAIM",
            "reviewer-facing material",
            "Bound callback-only SSRF claims or add artifact-backed response/config/credential/sensitive-data oracle evidence.",
        )
    if "report " in lower and ("code context" in lower or "关键代码上下文" in message) and (
        "placeholder-only" in lower
        or "actual code-like snippet" in lower
        or "at least two code-like lines" in lower
        or "project-relative source path" in lower
        or "line number/range" in lower
        or "code-level explanation" in lower
        or "too thin" in lower
        or "too abbreviated" in lower
    ):
        return (
            "CODE_CONTEXT_MINIMUM_QUALITY",
            "report docx",
            "Add project-relative source path, line metadata, multi-line snippet, input-to-sink explanation, missing guard, and impact boundary.",
        )
    if (
        "fixed reviewer pause" in lower
        or "reviewer pause settings" in lower
        or "pause before proof command execution transitions" in lower
        or "pause after proof command output transitions" in lower
        or "pause after the code-context screen" in lower
        or "pause after the code-level vulnerability analysis screen" in lower
        or "pause after the realistic exploitability / impact-boundary screen" in lower
        or "opening tested software/version identity screen" in lower
        or "final evidence summary/conclusion screen" in lower
    ):
        return (
            "REPLAY_HELPER_PAUSE_CONTRACT",
            first_match(r"run-[A-Za-z0-9_.-]+\.sh", message),
            "Keep overrideable reviewer pauses around identity, context, analysis, impact-boundary, proof output, and final summary screens.",
        )
    if "readiness/startup/retry/backoff" in lower or "functional readiness" in lower:
        return (
            "REPLAY_HELPER_READINESS_PAUSE_SEPARATION",
            first_match(r"run-[A-Za-z0-9_.-]+\.sh", message),
            "Use READY_/RETRY_/BACKOFF variables for functional waits; reserve REVIEWER_PAUSE_*/PAUSE_* for visual reviewer holds.",
        )
    if "absolute evidence path" in lower or "bundle-relative replay log path" in lower:
        return (
            "REPLAY_HELPER_ABSOLUTE_EVIDENCE_PATH",
            first_match(r"run-[A-Za-z0-9_.-]+\.sh", message),
            "Print bundle-relative evidence paths such as attachments/evidence/replay-output.log in reviewer-facing output.",
        )
    if "missing local helper" in lower or "references helper outside" in lower:
        return (
            "LOCAL_HELPER_MISSING",
            first_match(r"\./[A-Za-z0-9_.-]+(?:\.(?:sh|bash|py|js|mjs|cjs|php))?", message),
            "Include the referenced helper in the bundle or point reviewers to the bundle-root run-*.sh helper.",
        )
    if "reviewer-facing" in lower and (
        "context" in lower
        or "target software/package" in lower
        or "code-context screen" in lower
        or "code-level vulnerability analysis" in lower
        or "impact-boundary" in lower
        or "final evidence summary" in lower
    ):
        return (
            "ROOT_SCRIPT_CONTEXT_MISSING",
            first_match(r"run-[A-Za-z0-9_.-]+\.sh", message),
            "Update the bundle-root replay helper to show target identity, code context, analysis, impact boundary, and final evidence summary screens.",
        )
    if "success-marker check" in lower or "concrete success oracle" in lower or "softens a success-oracle" in lower:
        return (
            "ROOT_SCRIPT_SUCCESS_CHECK_MISSING",
            first_match(r"run-[A-Za-z0-9_.-]+\.sh", message),
            "Fail closed with grep -q/grep -Fq/jq -e/test/case or a closed success-marker helper before final confirmation.",
        )
    if "raw serialized structured data" in lower:
        return (
            "RAW_STRUCTURED_OBJECT_LEAK",
            first_match(r"(?:report docx|attachment note|reproduction supplement|reviewer evidence addendum)", message),
            "Rewrite raw dict/list/object literals into reviewer-facing prose, bullets, code blocks, or JSON attachments.",
        )
    return (
        "VALIDATION_FAILED",
        "$",
        "Fix the reported bundle validation failure and rerun validate_report_bundle.py.",
    )


def fail(
    message: str,
    *,
    code: str | None = None,
    path: str | None = None,
    fix: str | None = None,
) -> None:
    if ACTIVE_ISSUE_COLLECTOR is not None:
        issue = ACTIVE_ISSUE_COLLECTOR.add(message, code=code, path=path, fix=fix)
        if ACTIVE_ISSUE_COLLECTOR.all_errors and issue.code in COLLECTABLE_ISSUE_CODES:
            return
        raise CollectedValidationFailure(message)
    raise SystemExit(f"VALIDATION FAILED: {message}")


def warn(message: str) -> None:
    print(f"WARN: {message}", file=sys.stderr)


def is_unknown_value(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower() == "unknown"


def require_variant_seed_text(card: dict[str, object], field: str) -> str:
    value = card.get(field)
    if not isinstance(value, str) or not value.strip():
        fail(f"variant seed card field {field!r} must be a non-empty string")
    return value.strip()


def stringify_variant_seed_value(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(stringify_variant_seed_value(item) for item in value)
    if isinstance(value, dict):
        return " ".join(stringify_variant_seed_value(item) for item in value.values())
    return "" if value is None else str(value)


def validate_variant_seed_path(value: str) -> None:
    if value.startswith("file://") or value.startswith("~") or Path(value).is_absolute():
        fail("variant seed confirmed_bundle_path must be bundle-relative or workspace-relative")
    if re.match(r"^[A-Za-z]:[\\/]", value):
        fail("variant seed confirmed_bundle_path must not be an operator-local absolute path")
    if any(pattern.search(value) for pattern in ABSOLUTE_PATH_PATTERNS):
        fail("variant seed confirmed_bundle_path must not contain an operator-local absolute path")


def is_relative_to_path(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def infer_workspace_from_variant_seed_path(path: Path) -> Path | None:
    resolved = path.expanduser().resolve()
    if (
        resolved.name == "seeds.jsonl"
        and resolved.parent.name == "variant-analysis"
        and resolved.parent.parent.name == "evidence"
    ):
        return resolved.parent.parent.parent
    return None


def require_variant_seed_workspace(workspace_dir: Path | None, seed_card_path: Path | None) -> Path | None:
    if workspace_dir is not None:
        workspace = workspace_dir.expanduser().resolve()
        if not workspace.is_dir():
            fail(f"variant seed workspace-dir does not exist: {workspace}")
        return workspace
    if seed_card_path is None:
        return None
    inferred = infer_workspace_from_variant_seed_path(seed_card_path)
    if inferred is None:
        return None
    if not inferred.is_dir():
        fail(f"variant seed inferred workspace does not exist: {inferred}")
    return inferred


def validate_variant_seed_confirmed_bundle_gate(card: dict[str, object], workspace_dir: Path) -> None:
    raw_path = require_variant_seed_text(card, "confirmed_bundle_path")
    if "#" in raw_path:
        fail("variant seed confirmed_bundle_path must point to a bundle directory, not a markdown row or anchor")
    if "\\" in raw_path:
        fail("variant seed confirmed_bundle_path must be a POSIX workspace-relative path")
    path = PurePosixPath(raw_path)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        fail("variant seed confirmed_bundle_path must be a normalized workspace-relative confirmed/<bundle> path")
    lowered_parts = [part.lower() for part in path.parts]
    forbidden_parts = {
        "candidate-findings.md",
        "candidate-findings",
        "false-positives.md",
        "unverified-leads.md",
        "unverified",
        "evidence",
        "docker",
        "variant-analysis",
    }
    if any(part in forbidden_parts for part in lowered_parts) or raw_path.lower().endswith(".md"):
        fail("variant seed confirmed_bundle_path must not point to candidate/manual/evidence-only material")
    if len(path.parts) != 2 or path.parts[0] != "confirmed" or path.parts[1].startswith("."):
        fail("variant seed confirmed_bundle_path must identify a final confirmed/<bundle> directory")

    bundle_dir = (workspace_dir / Path(*path.parts)).resolve()
    confirmed_dir = (workspace_dir / "confirmed").resolve()
    if not is_relative_to_path(bundle_dir, confirmed_dir) or bundle_dir == confirmed_dir:
        fail("variant seed confirmed_bundle_path must resolve inside workspace confirmed/")
    if not bundle_dir.is_dir():
        fail(f"variant seed confirmed bundle directory does not exist: {raw_path}")

    validator = Path(__file__).resolve()
    proc = subprocess.run(
        [sys.executable, str(validator), "--bundle-dir", str(bundle_dir)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if len(output) > 600:
            output = output[:600] + "..."
        fail(
            "variant seed confirmed_bundle_path must reference a validated confirmed bundle; "
            f"validator failed for {raw_path}: {output or 'no validator output'}"
        )


def validate_variant_seed_card(
    card: dict[str, object],
    *,
    final: bool = True,
    workspace_dir: Path | None = None,
    seed_card_path: Path | None = None,
) -> None:
    if not isinstance(card, dict):
        fail("variant seed card must be a JSON object")
    missing = [field for field in VARIANT_SEED_REQUIRED_FIELDS if field not in card]
    if missing:
        fail(f"variant seed card missing required field(s): {', '.join(missing)}")
    if type(card.get("schema_version")) is not int or card["schema_version"] != 1:
        fail("variant seed card schema_version must be integer 1")

    for field in (
        "seed_id",
        "confirmed_bundle_path",
        "bug_class",
        "root_cause",
        "source_pattern",
        "propagation_pattern",
        "sink_pattern",
        "missing_constraint_pattern",
        "trigger_condition",
        "docker_success_oracle",
    ):
        require_variant_seed_text(card, field)

    if final:
        unknown_fields = [
            field for field in VARIANT_SEED_FINAL_NO_UNKNOWN_FIELDS if is_unknown_value(card.get(field))
        ]
        if unknown_fields:
            fail(
                "final variant seed card must not use unknown for required root-cause/source/sink/oracle field(s): "
                + ", ".join(unknown_fields)
            )

    confirmed_bundle_path = require_variant_seed_text(card, "confirmed_bundle_path")
    validate_variant_seed_path(confirmed_bundle_path)

    source_pattern = require_variant_seed_text(card, "source_pattern")
    if not is_unknown_value(source_pattern) and not VARIANT_SEED_ATTACKER_SOURCE_PATTERN.search(source_pattern):
        fail("variant seed source_pattern must describe attacker-controlled or untrusted input")

    sink_pattern = require_variant_seed_text(card, "sink_pattern")
    if not is_unknown_value(sink_pattern) and not VARIANT_SEED_SINK_FAMILY_PATTERN.search(sink_pattern):
        fail("variant seed sink_pattern must describe a sink family/API or dangerous behavior")

    oracle = require_variant_seed_text(card, "docker_success_oracle")
    if not is_unknown_value(oracle) and not VARIANT_SEED_ORACLE_RUNTIME_PATTERN.search(oracle):
        fail("variant seed docker_success_oracle must tie back to Docker/runtime evidence")

    search_scope = card.get("search_scope")
    search_scope_text = stringify_variant_seed_value(search_scope).strip()
    if not search_scope_text:
        fail("variant seed search_scope must be non-empty")
    if VARIANT_SEED_UNBOUNDED_SCOPE_PATTERN.search(search_scope_text):
        fail("variant seed search_scope must stay bounded to the same target repository")
    if not VARIANT_SEED_SAME_REPO_SCOPE_PATTERN.search(search_scope_text):
        fail("variant seed search_scope should explicitly name the same target repository")

    negative_filters = card.get("negative_filters")
    if isinstance(negative_filters, list):
        if not all(isinstance(item, str) for item in negative_filters):
            fail("variant seed negative_filters must contain only strings")
    elif not isinstance(negative_filters, str):
        fail("variant seed negative_filters must be a string or list of strings")

    workspace = require_variant_seed_workspace(workspace_dir, seed_card_path) if final else None
    if workspace is not None:
        validate_variant_seed_confirmed_bundle_gate(card, workspace)


def load_variant_seed_cards(path: Path) -> list[dict[str, object]]:
    if not path.exists() or not path.is_file():
        fail(f"variant seed card file does not exist: {path}")
    text = path.read_text(encoding="utf-8")
    records: list[dict[str, object]] = []
    if path.suffix.lower() == ".jsonl":
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                value = json.loads(stripped)
            except json.JSONDecodeError as exc:
                fail(f"variant seed JSONL line {line_number} is invalid JSON: {exc}")
            if not isinstance(value, dict):
                fail(f"variant seed JSONL line {line_number} must be a JSON object")
            records.append(value)
    else:
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            fail(f"variant seed card JSON is invalid: {exc}")
        if isinstance(value, list):
            if not all(isinstance(item, dict) for item in value):
                fail("variant seed card JSON array must contain only objects")
            records = value
        elif isinstance(value, dict):
            records = [value]
        else:
            fail("variant seed card JSON must be an object, array of objects, or JSONL")
    if not records:
        fail("variant seed card file did not contain any seed card records")
    return records


def load_variant_candidate_records(path: Path) -> list[dict[str, object]]:
    if not path.exists() or not path.is_file():
        fail(f"variant candidates file does not exist: {path}")
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        fail("variant candidates file did not contain any candidate records")

    records: list[dict[str, object]] = []
    if stripped.startswith("["):
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError as exc:
            fail(f"variant candidates JSON array is invalid: {exc}")
        if not isinstance(value, list):
            fail("variant candidates JSON must be an array of objects or JSONL")
        for index, item in enumerate(value, start=1):
            if not isinstance(item, dict):
                fail(f"variant candidates JSON array item {index} must be a JSON object")
            records.append(item)
    else:
        for line_number, line in enumerate(text.splitlines(), start=1):
            line_text = line.strip()
            if not line_text:
                continue
            try:
                value = json.loads(line_text)
            except json.JSONDecodeError as exc:
                fail(f"variant candidates JSONL line {line_number} is invalid JSON: {exc}")
            if not isinstance(value, dict):
                fail(f"variant candidates JSONL line {line_number} must be a JSON object")
            records.append(value)

    if not records:
        fail("variant candidates file did not contain any candidate records")
    return records


def require_variant_candidate_text(record: dict[str, object], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        fail(f"variant candidate field {field!r} must be a non-empty string")
    return value.strip()


def validate_variant_candidate_file_path(value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        fail("variant candidate file must be a non-empty repo-relative path")
    raw = value.strip()
    if raw.startswith("file://") or raw.startswith("~"):
        fail("variant candidate file must not be a file URI or home-relative path")
    if "\\" in raw:
        fail("variant candidate file must be a POSIX repo-relative path, not a Windows-style path")
    if re.match(r"^[A-Za-z]:[\\/]", raw):
        fail("variant candidate file must not be a Windows absolute path")
    if any(pattern.search(raw) for pattern in ABSOLUTE_PATH_PATTERNS):
        fail("variant candidate file must not contain an operator-local absolute path")

    path = PurePosixPath(raw)
    if path.is_absolute():
        fail("variant candidate file must not be absolute")
    parts = path.parts
    if not parts or raw in {".", "./"}:
        fail("variant candidate file must point to a repository file")
    if any(part in {"", ".", ".."} for part in parts):
        fail("variant candidate file must not use path traversal")

    lowered_parts = [part.lower() for part in parts]
    for part in lowered_parts:
        if part in VARIANT_CANDIDATE_FORBIDDEN_FILE_PARTS:
            fail(f"variant candidate file must not point under {part}/")
    if any(GENERATED_WORKSPACE_PART_PATTERN.match(part) for part in parts):
        fail("variant candidate file must not point under generated security-research-* workspaces")
    for index in range(len(lowered_parts) - 1):
        if lowered_parts[index] == "evidence" and lowered_parts[index + 1] == "variant-analysis":
            fail("variant candidate file must not point under evidence/variant-analysis/")


def validate_variant_candidate_next_step(record: dict[str, object]) -> None:
    next_step = require_variant_candidate_text(record, "recommended_next_step")
    lowered = next_step.lower()
    has_docker_verification = (
        ("docker" in lowered or "docker compose" in lowered or "docker-compose" in lowered)
        and ("verification" in lowered or "verify" in lowered or "验证" in next_step or "复现" in next_step)
    )
    has_bundle_validation = (
        "confirmed-bundle validation" in lowered
        or "confirmed bundle validation" in lowered
        or "bundle validation" in lowered
        or "证据包校验" in next_step
        or "bundle 校验" in next_step
    )
    has_before_confirmation = (
        "before any confirmation" in lowered
        or "before confirmation" in lowered
        or "before any confirmed" in lowered
        or "确认前" in next_step
        or "才可" in next_step and "确认" in next_step
    )
    if not (has_docker_verification and has_bundle_validation and has_before_confirmation):
        fail(
            "variant candidate recommended_next_step must require Docker/Docker Compose verification "
            "and confirmed-bundle validation before any confirmation decision"
        )


def validate_variant_candidate_forbidden_text(record: dict[str, object]) -> None:
    text = json.dumps(record, ensure_ascii=False, sort_keys=True)
    for pattern in ABSOLUTE_PATH_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(f"variant candidate output contains an operator-local absolute path: {match.group(0)}")
    for pattern in VARIANT_CANDIDATE_FORBIDDEN_TEXT_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(f"variant candidate output contains forbidden confirmation/report wording: {match.group(0)}")
    for pattern in VARIANT_CANDIDATE_SIMILARITY_CONFIRMATION_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(
                "variant candidate output must not claim seed similarity, score, or ranking is sufficient "
                f"for confirmation: {match.group(0)}"
            )


def validate_variant_candidate_record(record: dict[str, object]) -> None:
    missing = [field for field in VARIANT_CANDIDATE_REQUIRED_FIELDS if field not in record]
    if missing:
        fail(f"variant candidate missing required field(s): {', '.join(missing)}")
    if type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        fail("variant candidate schema_version must be integer 1")

    candidate_id = require_variant_candidate_text(record, "candidate_id")
    if not candidate_id.startswith("candidate-"):
        fail("variant candidate candidate_id must start with candidate-")
    require_variant_candidate_text(record, "variant_of")
    status = require_variant_candidate_text(record, "status")
    if status != "candidate":
        fail("variant candidate status must be exactly candidate")

    validate_variant_candidate_file_path(record.get("file"))
    rank = record.get("rank")
    if type(rank) is not int or rank < 1:
        fail("variant candidate rank must be a positive integer")
    score = record.get("score")
    if type(score) not in {int, float} or not math.isfinite(float(score)):
        fail("variant candidate score must be a finite JSON number")
    validate_variant_candidate_next_step(record)
    validate_variant_candidate_forbidden_text(record)


def validate_variant_candidate_records(records: list[dict[str, object]]) -> None:
    for record in records:
        validate_variant_candidate_record(record)


def find_audit_event_writer() -> Path | None:
    script_dir = Path(__file__).resolve().parent
    candidates = [
        script_dir / "write_audit_event.py",
        script_dir / "write-audit-event.py",
        script_dir.parent / "bin" / "write-audit-event.py",
    ]
    return next((path for path in candidates if path.exists()), None)


def write_bundle_validated_event(
    workspace_dir: Path,
    bundle_dir: Path,
    language: str,
    docx_path: Path,
    note_path: Path,
    supplement_path: Path,
    verification_evidence: dict[str, object],
) -> None:
    writer = find_audit_event_writer()
    if writer is None:
        fail("cannot write audit event because write_audit_event.py was not found next to the validator")

    # The first validated bundle can move a running verification/variant path
    # into packaging. A later validation while packaging is already running is
    # evidence collection within that stage, not a second packaging advance.
    # This snapshot is only an intent selection hint: the writer revalidates
    # the actual source state while holding the P9.2 workspace lock.
    try:
        from audit_state_io import AuditStateError, normalize_workspace_state
    except ImportError as exc:
        fail(f"cannot determine audit state for bundle_validated event: {exc}")
    try:
        normalized_state = normalize_workspace_state(workspace_dir)
    except AuditStateError as exc:
        fail(f"cannot determine audit state for bundle_validated event: {exc.code}: {exc.message}")

    stage_argument = "reporting"
    status_argument = "running"
    transition_kind = "advance"
    if (
        normalized_state.get("mode") == "r2"
        and normalized_state.get("stage") == "packaging"
        and normalized_state.get("status") == "running"
    ):
        stage_argument = "current"
        status_argument = "current"
        transition_kind = "observe"

    details = {
        "bundle": f"confirmed/{bundle_dir.name}",
        "language": language,
        "verification_status": str(verification_evidence.get("verification_status") or ""),
        "finding_slug": str(verification_evidence.get("finding_slug") or ""),
        "docx": docx_path.name,
        "attachment_note": note_path.name,
        "reproduction_supplement": supplement_path.name,
    }
    bundle_ref = f"confirmed/{bundle_dir.name}"
    command = [
        sys.executable,
        str(writer),
        "--workspace-dir",
        str(workspace_dir),
        "--event",
        "bundle_validated",
        "--stage",
        stage_argument,
        "--status",
        status_argument,
        "--transition-kind",
        transition_kind,
        "--event-status",
        "ok",
        "--message",
        f"Confirmed bundle validated: {bundle_dir.name}",
        "--accept-current-revision",
        "--evidence-ref",
        f"{bundle_ref}/verification-evidence.json",
        "--evidence-ref",
        f"{bundle_ref}/{docx_path.name}",
        "--evidence-ref",
        f"{bundle_ref}/{note_path.name}",
        "--evidence-ref",
        f"{bundle_ref}/{supplement_path.name}",
        "--details-json",
        json.dumps(details, ensure_ascii=False, sort_keys=True),
    ]
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        fail(f"failed to write bundle_validated audit event: {output}")


def docx_text(docx_path: Path) -> list[str]:
    doc = Document(docx_path)
    return [p.text.strip() for p in doc.paragraphs if p.text.strip()]


def find_single(paths: list[Path], label: str) -> Path:
    if not paths:
        fail(f"missing {label}")
    if len(paths) > 1:
        fail(f"expected exactly one {label}, found {len(paths)}")
    return paths[0]


def detect_language(docx_path: Path, lines: Iterable[str], note_path: Path | None) -> str:
    if "漏洞报告" in docx_path.name:
        return "zh-CN"
    if docx_path.name.endswith("_report.docx"):
        return "en-US"
    content = "\n".join(lines)
    if "漏洞描述" in content or (note_path and "附件目录说明" in note_path.name):
        return "zh-CN"
    return "en-US"


def validate_docx_container(docx_path: Path) -> None:
    if not zipfile.is_zipfile(docx_path):
        fail(f"{docx_path.name} is not a valid OOXML/ZIP container")
    with zipfile.ZipFile(docx_path) as zf:
        names = set(zf.namelist())
    missing = REQUIRED_DOCX_MEMBERS - names
    if missing:
        fail(f"{docx_path.name} is missing OOXML members: {sorted(missing)}")


def validate_required_headings(lines: list[str], language: str) -> None:
    joined = "\n".join(lines)
    required = ZH_HEADINGS if language == "zh-CN" else EN_HEADINGS
    missing = [heading for heading in required if heading not in joined]
    if missing:
        fail(f"missing required headings for {language}: {missing}")


def section_text(lines: list[str], heading: str, next_headings: set[str]) -> str:
    start = None
    for index, line in enumerate(lines):
        if line.strip() == heading:
            start = index + 1
            break
    if start is None:
        return ""
    end = len(lines)
    for index in range(start, len(lines)):
        if lines[index].strip() in next_headings:
            end = index
            break
    return "\n".join(lines[start:end]).strip()


def code_context_headings(language: str) -> tuple[str, set[str]]:
    if language == "zh-CN":
        return "关键代码上下文", ZH_HEADINGS | {"验证环境关键文件", "Key Verification Environment Files"}
    return "Key Code Context", EN_HEADINGS | {"Key Verification Environment Files", "验证环境关键文件"}


def is_code_like_line(line: str) -> bool:
    stripped = line.strip()
    if len(stripped) < 3:
        return False
    lowered = stripped.lower()
    if lowered.startswith(("位置：", "location:", "summary:", "说明：", "explanation:")):
        return False
    if CODE_LIKE_KEYWORD_PATTERN.search(stripped):
        return True
    if CODE_LIKE_SYMBOL_PATTERN.search(stripped):
        cjk_count = sum(1 for char in stripped if "\u4e00" <= char <= "\u9fff")
        return cjk_count <= max(4, len(stripped) // 4)
    return False


def missing_code_context_explanation_kinds(text: str, language: str) -> list[str]:
    lowered = text.lower()
    missing: list[str] = []
    for kind, markers in CODE_CONTEXT_EXPLANATION_MARKERS[language].items():
        if not any(marker.lower() in lowered for marker in markers):
            missing.append(kind)
    return missing


def verified_source_quote_paragraphs(
    bundle_dir: Path, docx_path: Path, lines: list[str], finding: dict[str, object] | None, language: str,
) -> set[int]:
    """Classify exact quote positions, never text occurrences or source-role claims."""
    if not isinstance(finding, dict) or not isinstance(finding.get("code_context"), list):
        return set()
    items = [item for item in finding["code_context"] if isinstance(item, dict)]
    if not any("source_attachment" in item for item in items):
        return set()

    def invalid() -> set[int]:
        fail("source quote does not match its bundled source, bound range, or DOCX position",
             code="SOURCE_QUOTE_MISMATCH", path="findings.json.code_context")
        return set()

    from evidence_io import SafeEvidenceError, safe_read_bytes
    try:
        renderer = load_renderer_module()
    except ImportError:
        return invalid()
    localized_string = renderer.localized_string

    binding = finding.get("source_binding")
    if not isinstance(binding, dict) or not isinstance(binding.get("source_references"), list):
        return invalid()
    expected: list[str] = []
    quote_offsets: dict[int, str] = {}
    for number, item in enumerate(items, 1):
        location = str(item.get("location") or "").strip()
        snippet = str(item.get("snippet", "")).rstrip("\r\n")
        bound = "source_attachment" in item
        if bound:
            match = re.fullmatch(r"([^:\\]+):([1-9][0-9]*)(?:-([1-9][0-9]*))?", location)
            rel = item["source_attachment"]
            if (not match or not isinstance(rel, str) or not rel.startswith("attachments/")
                    or any(part in {"", ".", ".."} for part in rel.split("/")) or "\\" in rel):
                return invalid()
            source_path, start, end = match.group(1), int(match.group(2)), int(match.group(3) or match.group(2))
            if source_path.startswith(("/", "~")) or ".." in source_path.split("/"):
                return invalid()
            try:
                raw = safe_read_bytes(bundle_dir, bundle_dir / rel)
                source_lines = raw.decode("utf-8").splitlines(keepends=True)
            except (SafeEvidenceError, UnicodeError, OSError):
                return invalid()
            if not 1 <= start <= end <= len(source_lines):
                return invalid()
            selected = "".join(source_lines[start - 1:end])
            if snippet != selected.rstrip("\r\n"):
                return invalid()
            references = [ref for ref in binding["source_references"] if isinstance(ref, dict)
                          and ref.get("path") == source_path
                          and type(ref.get("start_line")) is int and ref["start_line"] == start
                          and type(ref.get("end_line")) is int and ref["end_line"] == end]
            if not any(ref.get("hash_kind") in ("file", "snippet")
                       and ref.get("sha256") == hashlib.sha256(raw if ref["hash_kind"] == "file" else selected.encode("utf-8")).hexdigest()
                       and isinstance(ref.get("exact_token"), str) and ref["exact_token"]
                       and ref["exact_token"] in selected for ref in references):
                return invalid()
        if location:
            expected.append(f"{number}. {location}")
        summary = localized_string(item, "summary", language)
        if summary:
            expected.append(summary)
        for line in snippet.splitlines():
            if line.strip():
                if bound:
                    quote_offsets[len(expected)] = line
                expected.append(line.strip())
        explanation = localized_string(item, "explanation", language)
        if explanation:
            expected.append(explanation)
    heading, stops = code_context_headings(language)
    if lines.count(heading) != 1:
        return invalid()
    start = lines.index(heading) + 1
    end = next((index for index in range(start, len(lines)) if lines[index] in stops), len(lines))
    if lines[start:end] != expected:
        return invalid()
    raw_paragraphs = [p.text for p in Document(docx_path).paragraphs if p.text.strip()]
    if any(raw_paragraphs[start + offset] != text for offset, text in quote_offsets.items()):
        return invalid()
    return {start + offset for offset in quote_offsets}


def validate_code_context_section(lines: list[str], language: str, quoted_paragraphs: set[int] | None = None) -> None:
    heading, stop_headings = code_context_headings(language)
    section = section_text(lines, heading, stop_headings)
    if not section:
        fail(f"report {heading} section is missing or empty; include source path, line metadata, snippet, and code-level explanation")

    abbreviated_lines = 0
    prose_section = section_text(
        [line for index, line in enumerate(lines) if index not in (quoted_paragraphs or set())], heading, stop_headings,
    )
    for raw_line in prose_section.splitlines():
        stripped = raw_line.strip()
        if any(pattern.search(stripped) for pattern in CODE_CONTEXT_PLACEHOLDER_PATTERNS):
            fail(f"report {heading} section contains placeholder-only code context; replace it with real source snippets")
        if any(pattern.search(stripped) for pattern in CODE_CONTEXT_ABBREVIATION_PATTERNS):
            abbreviated_lines += 1

    paths = SOURCE_PATH_PATTERN.findall(section)
    if not paths:
        fail(f"report {heading} section must include at least one project-relative source path")
    if any(str(path).startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", str(path)) for path in paths):
        fail(f"report {heading} section must use project-relative source paths")

    has_line_metadata = bool(LINE_LOCATION_PATTERN.search(section))
    has_unavailable_line_with_detail = bool(LINE_UNAVAILABLE_PATTERN.search(section) and paths)
    if not (has_line_metadata or has_unavailable_line_with_detail):
        fail(f"report {heading} section must include a line number/range or explicitly explain why line numbers are unavailable")

    code_lines = [line for line in section.splitlines() if is_code_like_line(line)]
    if not code_lines:
        fail(f"report {heading} section must include actual code-like snippet lines, not only prose")
    if len(code_lines) < 2:
        fail(
            f"report {heading} section is too thin; include a compact vulnerable-chain snippet, "
            "not only one isolated sink line"
        )
    if abbreviated_lines >= 2 or abbreviated_lines >= max(1, len(code_lines) // 2):
        fail(
            f"report {heading} section is too abbreviated; include compact complete snippets instead of repeated // ... "
            "or omitted-logic placeholders"
        )

    missing = missing_code_context_explanation_kinds(section, language)
    if missing:
        fail(
            f"report {heading} section is missing code-level explanation for: "
            + ", ".join(missing)
        )


def line_looks_like_raw_structured_object(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if RAW_STRUCTURED_CODE_PREFIX_PATTERN.search(stripped):
        return False
    if any(pattern.search(stripped) for pattern in RAW_STRUCTURED_OBJECT_PATTERNS):
        return True
    if RAW_STRUCTURED_KEY_VALUE_PATTERN.search(stripped):
        hits = len(RAW_STRUCTURED_KEY_VALUE_PATTERN.findall(stripped))
        starts_like_object = stripped.startswith(("{", "[", "- {", "- [", "• {", "• ["))
        has_python_repr = bool(re.search(r"\b(?:True|False|None)\b|^\s*[\[{].*'", stripped))
        if starts_like_object or (hits >= 2 and has_python_repr):
            return True
    return False


def validate_no_raw_structured_objects(text: str, label: str) -> None:
    for line_number, line in enumerate(text.splitlines(), start=1):
        if line_looks_like_raw_structured_object(line):
            preview = re.sub(r"\s+", " ", line.strip())
            if len(preview) > 140:
                preview = preview[:137] + "..."
            fail(
                f"{label} contains raw serialized structured data near line {line_number}; "
                f"rewrite dict/list/object literals into reviewer-facing prose: {preview}"
            )


def validate_mutable_runtime_identity(text: str, label: str) -> None:
    for match in MUTABLE_RUNTIME_IDENTITY_PATTERN.finditer(text):
        start = max(0, match.start() - 120)
        end = min(len(text), match.end() + 120)
        context = text[start:end]
        if STABLE_RUNTIME_IDENTITY_ANCHOR_PATTERN.search(context):
            continue
        preview = re.sub(r"\s+", " ", context).strip()
        if len(preview) > 180:
            preview = preview[:177] + "..."
        fail(
            f"{label} uses a mutable runtime/version identity without a stable commit, digest, "
            f"release, date, or default-configuration anchor: {preview}"
        )


def validate_report_depth(lines: list[str], language: str) -> None:
    if language == "zh-CN":
        headings = ZH_HEADINGS | {"关键代码上下文", "验证环境关键文件"}
        analysis_heading = "漏洞分析"
        reproduction_heading = "漏洞复现"
        analysis_markers = ZH_ANALYSIS_MARKERS
        reproduction_markers = ZH_REPRODUCTION_MARKERS
    else:
        headings = EN_HEADINGS | {"Key Code Context", "Verification Environment Key Files"}
        analysis_heading = "Vulnerability Analysis"
        reproduction_heading = "Reproduction"
        analysis_markers = EN_ANALYSIS_MARKERS
        reproduction_markers = EN_REPRODUCTION_MARKERS

    analysis = section_text(lines, analysis_heading, headings)
    reproduction = section_text(lines, reproduction_heading, headings)
    analysis_hits = sum(1 for marker in analysis_markers if marker in analysis)
    reproduction_hits = sum(1 for marker in reproduction_markers if marker in reproduction)

    if len(analysis) < 220 or analysis_hits < 4:
        fail(
            "report Vulnerability Analysis section is too thin; it must explain location, controllable input, "
            "dangerous operation, trigger path, root cause, and why existing checks fail"
        )
    if len(reproduction) < 260 or reproduction_hits < 4:
        fail(
            "report Reproduction section is too thin; it must include setup, exact execution commands, "
            "expected result, observed result, and explicit success evidence"
        )


def validate_workspace_metadata(bundle_dir: Path) -> Path:
    confirmed_dir = bundle_dir.parent
    if confirmed_dir.name == ".staging" and confirmed_dir.parent.name == "confirmed":
        confirmed_dir = confirmed_dir.parent
    if confirmed_dir.name != "confirmed":
        fail(f"bundle must live under a confirmed/ directory, got: {bundle_dir}")
    workspace_dir = confirmed_dir.parent
    config_path = workspace_dir / "asr-config.json"
    if not config_path.exists():
        fail(f"workspace config missing: {config_path}")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"workspace config is unreadable: {config_path} ({exc})")
    if not isinstance(data, dict):
        fail("workspace config must be a JSON object")
    workspace_root = str(data.get("workspace_root", "")).strip()
    workspace_created_at = str(data.get("workspace_created_at", "")).strip()
    confirmed_output_dir = str(data.get("confirmed_output_dir", "")).strip()
    if workspace_dir.name == "security-research":
        fail("legacy bare repo/security-research workspace is not allowed for final deliverables")
    if workspace_root != workspace_dir.name:
        fail(
            f"workspace_root mismatch in asr-config.json: expected {workspace_dir.name}, got {workspace_root or '<missing>'}"
        )
    if not workspace_created_at:
        fail("workspace_created_at is missing in asr-config.json; this workspace looks legacy or inconsistent")
    if confirmed_output_dir != f"{workspace_dir.name}/confirmed":
        fail(
            "confirmed_output_dir mismatch in asr-config.json: "
            f"expected {workspace_dir.name}/confirmed, got {confirmed_output_dir or '<missing>'}"
        )
    return workspace_dir


def validate_output_filenames(docx_path: Path, note_path: Path, language: str) -> None:
    if docx_path.name in GENERIC_DOCX_FILENAMES:
        fail(f"generic docx filename is not allowed: {docx_path.name}")
    if note_path.name in GENERIC_NOTE_FILENAMES:
        fail(f"generic attachment note filename is not allowed: {note_path.name}")
    if language == "zh-CN" and "漏洞报告" not in docx_path.stem:
        fail(f"Chinese report filename must be finding-specific and include 漏洞报告: {docx_path.name}")
    if language == "en-US" and not docx_path.stem.endswith("_report"):
        fail(f"English report filename must be finding-specific and end with _report: {docx_path.name}")
    expected_note = f"{docx_path.stem}{'_attachment_index.md' if language == 'en-US' else '_附件目录说明.md'}"
    if note_path.name != expected_note:
        fail(f"attachment note filename must match the report stem: expected {expected_note}, got {note_path.name}")


def expected_supplement_filename(docx_path: Path, language: str) -> str:
    return f"{docx_path.stem}{'_reproduction_note.md' if language == 'en-US' else '_补充复现说明.md'}"


def normalize_token(text: str) -> str:
    return "".join(ch.lower() for ch in str(text) if ch.isalnum() or "\u4e00" <= ch <= "\u9fff")


def strip_quality_prefix(line: str) -> str:
    return re.sub(r"^[\s#>*\-•\d.、)）]+", "", str(line).strip()).strip()


def quality_labels(language: str) -> dict[str, list[str]]:
    return ZH_QUALITY_LABELS if language == "zh-CN" else EN_QUALITY_LABELS


def legacy_quality_markers(language: str) -> dict[str, list[str]]:
    return ZH_LEGACY_QUALITY_MARKERS if language == "zh-CN" else EN_LEGACY_QUALITY_MARKERS


def quality_display_name(language: str, kind: str) -> str:
    if language == "zh-CN":
        return {"attacker": "攻击者条件", "server": "服务端条件", "impact": "安全影响"}[kind]
    return {"attacker": "Attacker Condition", "server": "Server Condition", "impact": "Security Impact"}[kind]


def split_quality_label_line(line: str, labels: list[str]) -> tuple[str, str] | None:
    stripped = strip_quality_prefix(line)
    if not stripped:
        return None
    lowered = stripped.lower()
    for label in labels:
        label_lower = label.lower()
        if lowered == label_lower:
            return label, ""
        for sep in ("：", ":"):
            prefix = f"{label}{sep}"
            if stripped.startswith(prefix) or lowered.startswith(prefix.lower()):
                return label, stripped[len(prefix):].strip()
    return None


def find_explicit_quality_text(
    lines: list[str],
    labels: list[str],
    stop_headings: set[str],
    all_quality_labels: list[str],
) -> str:
    for index, line in enumerate(lines):
        match = split_quality_label_line(line, labels)
        if match is None:
            continue
        _, inline_text = match
        if inline_text:
            return inline_text
        collected: list[str] = []
        for follow in lines[index + 1:]:
            stripped = follow.strip()
            if not stripped:
                continue
            if stripped in stop_headings:
                break
            if split_quality_label_line(stripped, all_quality_labels) is not None:
                break
            collected.append(stripped)
        return "\n".join(collected).strip()
    return ""


def has_any_explicit_quality_label(lines: list[str], language: str) -> bool:
    labels = [label for group in quality_labels(language).values() for label in group]
    return any(split_quality_label_line(line, labels) is not None for line in lines)


def legacy_quality_search_space(lines: list[str], language: str) -> str:
    if language == "zh-CN":
        headings = ZH_HEADINGS | {"关键代码上下文", "验证环境关键文件"}
        analysis_heading = "漏洞分析"
        risk_heading = "漏洞危险性评估"
    else:
        headings = EN_HEADINGS | {"Key Code Context", "Verification Environment Key Files"}
        analysis_heading = "Vulnerability Analysis"
        risk_heading = "Risk Assessment"
    analysis = section_text(lines, analysis_heading, headings)
    risk = section_text(lines, risk_heading, headings)
    return "\n".join(part for part in (risk, analysis) if part).strip() or "\n".join(lines)


def find_legacy_quality_text(lines: list[str], language: str, kind: str) -> str:
    search_space = legacy_quality_search_space(lines, language)
    markers = legacy_quality_markers(language)[kind]
    hits = []
    lowered_markers = [marker.lower() for marker in markers]
    for raw in search_space.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if any(marker in line or marker in lowered for marker in markers + lowered_markers):
            hits.append(line)
    if kind == "attacker" and not hits:
        for raw in search_space.splitlines():
            line = raw.strip()
            if language == "zh-CN" and "攻击者" in line and ("可控" in line or "认证" in line or "权限" in line):
                hits.append(line)
            elif language == "en-US" and "attacker" in line.lower() and (
                "control" in line.lower() or "auth" in line.lower() or "privilege" in line.lower()
            ):
                hits.append(line)
    if kind == "server" and not hits:
        for raw in search_space.splitlines():
            line = raw.strip()
            lowered = line.lower()
            if language == "zh-CN" and ("默认" in line or "配置" in line or "环境" in line):
                hits.append(line)
            elif language == "en-US" and ("default" in lowered or "configuration" in lowered or "environment" in lowered):
                hits.append(line)
    if kind == "impact" and not hits:
        patterns = ZH_IMPACT_PATTERNS if language == "zh-CN" else EN_IMPACT_PATTERNS
        for raw in search_space.splitlines():
            line = raw.strip()
            if any(pattern.search(line) for pattern in patterns):
                hits.append(line)
    return "\n".join(hits[:3]).strip()


def placeholder_only_quality_text(text: str, language: str) -> bool:
    normalized = normalize_token(text)
    if not normalized:
        return True
    placeholders = ZH_QUALITY_PLACEHOLDERS if language == "zh-CN" else EN_QUALITY_PLACEHOLDERS
    return normalized in {normalize_token(item) for item in placeholders}


def validate_quality_text_meaningful(text: str, language: str, kind: str) -> None:
    label = quality_display_name(language, kind)
    if not text.strip():
        fail(f"report quality gate missing {label}; add a non-empty {label} section")
    if placeholder_only_quality_text(text, language):
        fail(f"report quality gate {label} is placeholder-only; replace it with concrete reviewer-facing conditions")


def validate_quality_impact_wording(text: str, language: str) -> None:
    patterns = ZH_IMPACT_PATTERNS if language == "zh-CN" else EN_IMPACT_PATTERNS
    if not any(pattern.search(text) for pattern in patterns):
        label = quality_display_name(language, "impact")
        fail(
            f"report quality gate {label} must mention a concrete CIA impact or equivalent "
            "such as data exposure, unauthorized modification, DoS, SSRF/internal access, or information disclosure"
        )


def validate_quality_gate(lines: list[str], language: str) -> None:
    labels_by_kind = quality_labels(language)
    all_quality_labels = [label for group in labels_by_kind.values() for label in group]
    stop_headings = (
        ZH_HEADINGS | {"关键代码上下文", "验证环境关键文件"}
        if language == "zh-CN"
        else EN_HEADINGS | {"Key Code Context", "Verification Environment Key Files"}
    )
    strict_explicit_mode = has_any_explicit_quality_label(lines, language)

    extracted: dict[str, str] = {}
    for kind, labels in labels_by_kind.items():
        explicit_text = find_explicit_quality_text(lines, labels, stop_headings, all_quality_labels)
        extracted[kind] = explicit_text if strict_explicit_mode else (explicit_text or find_legacy_quality_text(lines, language, kind))
        validate_quality_text_meaningful(extracted[kind], language, kind)

    validate_quality_impact_wording(extracted["impact"], language)


def real_world_heading_aliases(language: str) -> set[str]:
    return ZH_REAL_WORLD_HEADINGS if language == "zh-CN" else EN_REAL_WORLD_HEADINGS


def line_contains_heading_alias(line: str, aliases: set[str]) -> bool:
    stripped = re.sub(r"^[#>\-\s\d.、)）]+", "", str(line).strip())
    lowered = stripped.lower()
    return any(alias.lower() in lowered for alias in aliases)


def exploitability_stop_headings(language: str) -> set[str]:
    common = {
        "关键代码上下文",
        "验证环境关键文件",
        "补充材料说明",
        "结论",
        "Attachment Usage",
        "Bundled Materials",
        "Conclusion",
        "Key Code Context",
        "Key Verification Environment Files",
    }
    return (ZH_HEADINGS | common) if language == "zh-CN" else (EN_HEADINGS | common)


def extract_real_world_sections(lines: list[str], language: str) -> list[str]:
    aliases = real_world_heading_aliases(language)
    stops = exploitability_stop_headings(language)
    sections: list[str] = []
    for index, line in enumerate(lines):
        if not line_contains_heading_alias(line, aliases):
            continue
        collected: list[str] = []
        for follow in lines[index + 1:]:
            stripped = follow.strip()
            if not stripped:
                continue
            markdown_heading = re.match(r"^#{1,4}\s+", stripped)
            if stripped in stops or (markdown_heading and not line_contains_heading_alias(stripped, aliases)):
                break
            collected.append(stripped)
        sections.append("\n".join(collected).strip())
    return sections


def exploitability_markers(language: str) -> dict[str, tuple[str, ...]]:
    return ZH_EXPLOITABILITY_MARKERS if language == "zh-CN" else EN_EXPLOITABILITY_MARKERS


def exploitability_section_placeholder_only(text: str, language: str) -> bool:
    normalized = normalize_token(text)
    if not normalized or len(normalized) < 24:
        return True
    placeholders = ZH_QUALITY_PLACEHOLDERS if language == "zh-CN" else EN_QUALITY_PLACEHOLDERS
    placeholder_tokens = {normalize_token(item) for item in placeholders}
    return normalized in placeholder_tokens


def exploitability_missing_kinds(text: str, language: str) -> list[str]:
    lowered = text.lower()
    missing: list[str] = []
    for kind, markers in exploitability_markers(language).items():
        if not any(marker.lower() in lowered for marker in markers):
            missing.append(kind)
    return missing


def is_concrete_exploitability_text(text: str, language: str) -> bool:
    if exploitability_section_placeholder_only(text, language):
        return False
    return not exploitability_missing_kinds(text, language)


def legacy_exploitability_search_text(lines: list[str], supplement_text: str, language: str) -> str:
    if language == "zh-CN":
        headings = ZH_HEADINGS | {"关键代码上下文", "验证环境关键文件"}
        analysis = section_text(lines, "漏洞分析", headings)
        reproduction = section_text(lines, "漏洞复现", headings)
    else:
        headings = EN_HEADINGS | {"Key Code Context", "Key Verification Environment Files"}
        analysis = section_text(lines, "Vulnerability Analysis", headings)
        reproduction = section_text(lines, "Reproduction", headings)
    return "\n".join(part for part in (analysis, reproduction, supplement_text) if part).strip()


def validate_real_world_exploitability(lines: list[str], supplement_text: str, language: str) -> str:
    sections = extract_real_world_sections(lines, language)
    sections.extend(extract_real_world_sections(supplement_text.splitlines(), language))
    for section in sections:
        if is_concrete_exploitability_text(section, language):
            return section

    if sections:
        display = EXPLOITABILITY_DISPLAY[language]
        missing = exploitability_missing_kinds("\n".join(sections), language)
        missing_text = ", ".join(display[kind] for kind in missing) if missing else "concrete non-placeholder text"
        fail(
            "real-world exploitability section is too thin or placeholder-only; "
            f"add reviewer-facing detail for: {missing_text}"
        )

    legacy_text = legacy_exploitability_search_text(lines, supplement_text, language)
    if is_concrete_exploitability_text(legacy_text, language):
        warn(
            "real-world exploitability explanation was accepted from existing analysis/reproduction wording; "
            "prefer a dedicated Real-World Exploitability section in future bundles"
        )
        return legacy_text

    display = EXPLOITABILITY_DISPLAY[language]
    missing = exploitability_missing_kinds(legacy_text, language)
    missing_text = ", ".join(display[kind] for kind in missing) if missing else "concrete non-placeholder text"
    fail(
        "missing real-world exploitability explanation; add a concise section explaining "
        f"{missing_text}"
    )


def validate_direct_impact_evidence(material_text: str, exploitability_text: str, language: str) -> None:
    _ = exploitability_text
    if DIRECT_IMPACT_ORACLE_PATTERN.search(material_text):
        return
    display = EXPLOITABILITY_DISPLAY[language]["direct_impact"]
    fail(
        "missing direct-impact replay evidence; add a deterministic DIRECT_IMPACT_CONFIRMED-style marker "
        f"or an equivalent programmatic oracle that proves {display}"
    )


def validate_ssrf_direct_impact_evidence(reviewer_story_text: str) -> None:
    if not SSRF_HINT_PATTERN.search(reviewer_story_text):
        return
    has_direct_marker = bool(DIRECT_IMPACT_MARKER_TOKEN_PATTERN.search(reviewer_story_text))
    has_callback = bool(SSRF_HIT_ONLY_PATTERN.search(reviewer_story_text))
    has_response_oracle = bool(SSRF_RESPONSE_EXPOSURE_ORACLE_PATTERN.search(reviewer_story_text))
    strong_claims = claim_matches_without_nonclaim(reviewer_story_text, SSRF_STRONG_IMPACT_CLAIM_PATTERNS)
    if strong_claims and not has_response_oracle:
        preview = strong_claims[0]
        if len(preview) > 120:
            preview = preview[:117] + "..."
        fail(
            "SSRF impact overclaim: response content, configuration leakage, credentials, or sensitive data "
            f"are claimed without concrete response-exposure evidence: {preview}"
        )
    if has_direct_marker and has_response_oracle:
        return
    if has_direct_marker and has_callback and SSRF_CALLBACK_BOUNDARY_PATTERN.search(reviewer_story_text):
        return
    if has_callback:
        fail(
            "SSRF callback/reachability-only bundles must clearly bound the claim to outbound request "
            "reachability and explicitly avoid response-content/configuration/sensitive-data overclaims"
        )
    if not has_response_oracle:
        fail(
            "SSRF confirmed bundles must include either bounded callback/reachability wording or concrete "
            "response-exposure evidence with an oracle token"
        )


def validate_poc_attacker_capability_boundary(material_text: str, exploitability_text: str, language: str) -> None:
    matches = sorted({match.group(0) for pattern in STRONG_ATTACKER_CONTROL_PATTERNS for match in pattern.finditer(material_text)})
    if not matches:
        return
    lowered = exploitability_text.lower()
    boundary_markers = (
        ("边界", "限定", "不声称", "未验证", "不扩大", "更强")
        if language == "zh-CN"
        else ("boundary", "limited", "not claim", "not verified", "stronger", "unrelated capability")
    )
    if not any(marker.lower() in lowered for marker in boundary_markers):
        fail(
            "strong-attacker-control PoC wording appears without an explicit target-component boundary explanation: "
            + ", ".join(matches[:5])
        )


def severity_cn_from_any(value: object) -> str:
    text = str(value or "").strip()
    lowered = text.lower()
    if "critical" in lowered or "严重" in text:
        return "严重"
    if "high" in lowered or "高危" in text:
        return "高危"
    if "medium" in lowered or "中危" in text:
        return "中危"
    if "low" in lowered or "低危" in text:
        return "低危"
    if "informational" in lowered or "info" == lowered or "信息" in text:
        return "信息"
    return "中危"


def severity_en_from_any(value: object) -> str:
    text = str(value or "").strip()
    lowered = text.lower()
    if "critical" in lowered or "严重" in text:
        return "Critical"
    if "high" in lowered or "高危" in text:
        return "High"
    if "medium" in lowered or "中危" in text:
        return "Medium"
    if "low" in lowered or "低危" in text:
        return "Low"
    if "informational" in lowered or "info" == lowered or "信息" in text:
        return "Informational"
    return "Medium"


def severity_label_from_score(score_text: object, language: str) -> str:
    try:
        score = float(str(score_text).strip())
    except ValueError:
        return "Medium" if language == "en-US" else "中危"
    if score >= 9:
        return "Critical" if language == "en-US" else "严重"
    if score >= 7:
        return "High" if language == "en-US" else "高危"
    if score >= 4:
        return "Medium" if language == "en-US" else "中危"
    if score == 0:
        return "Informational" if language == "en-US" else "信息"
    return "Low" if language == "en-US" else "低危"


def resolve_findings_path(bundle_dir: Path) -> Path | None:
    local_findings = bundle_dir / "findings.json"
    if local_findings.exists():
        return local_findings
    if bundle_dir.parent.name == ".staging" and bundle_dir.parent.parent.name == "confirmed":
        staging_confirmed_findings = bundle_dir.parent.parent / "findings.json"
        if staging_confirmed_findings.exists():
            return staging_confirmed_findings
    confirmed_findings = bundle_dir.parent / "findings.json"
    if confirmed_findings.exists():
        return confirmed_findings
    return None


def load_selected_finding(findings_path: Path, bundle_name: str, workspace_dir: Path) -> tuple[dict[str, object], dict[str, object]]:
    try:
        data = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"bundle findings.json is unreadable: {findings_path} ({exc})")

    defaults: dict[str, object] = {}
    findings: list[dict[str, object]] = []
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        defaults = {k: v for k, v in data.items() if k != "findings"}
        findings = [item for item in data["findings"] if isinstance(item, dict)]
    elif isinstance(data, dict):
        findings = [data]
    elif isinstance(data, list):
        findings = [item for item in data if isinstance(item, dict)]
    else:
        fail(f"bundle findings.json must be a JSON object or array: {findings_path}")

    if not findings:
        fail(f"bundle findings.json does not contain any finding objects: {findings_path}")
    if findings_path.parent.name == bundle_name and len(findings) != 1:
        fail(
            "per-bundle findings.json must describe exactly one confirmed vulnerability. "
            f"Found {len(findings)} findings; split them into one bundle per finding."
        )

    selected = None
    for item in findings:
        slug = str(item.get("slug", "")).strip()
        report_file = Path(str(item.get("report_file", "")).strip() or "x").stem
        filename = Path(str(item.get("filename", "")).strip() or "x").stem
        if slug == bundle_name or report_file == bundle_name or filename == bundle_name:
            selected = item
            break
    if selected is None and len(findings) == 1:
        selected = findings[0]
    if selected is None:
        fail(f"could not match {findings_path.name} to bundle directory {bundle_name}")

    return defaults, selected


def load_bundle_identity(findings_path: Path, bundle_name: str, workspace_dir: Path) -> tuple[str, list[str], dict[str, object]]:
    defaults, selected = load_selected_finding(findings_path, bundle_name, workspace_dir)

    project_name = (
        str(selected.get("project_name") or selected.get("project") or defaults.get("project_name") or defaults.get("project")).strip()
    )
    if not project_name:
        project_name = workspace_dir.parent.name
    project_name = project_name.split("/")[-1]

    raw_title_tokens = [
        str(selected.get("title", "")).strip(),
        str(selected.get("title_zh", "")).strip(),
        str(selected.get("title_en", "")).strip(),
        str(selected.get("vulnerability_name", "")).strip(),
        str(selected.get("vulnerability_name_zh", "")).strip(),
        str(selected.get("vulnerability_name_en", "")).strip(),
        str(selected.get("vuln_type", "")).strip(),
        str(selected.get("vuln_type_zh", "")).strip(),
        str(selected.get("vuln_type_en", "")).strip(),
        str(selected.get("type", "")).strip(),
        str(selected.get("vulnerability_type", "")).strip(),
    ]
    title_tokens = [token for token in raw_title_tokens if token]
    return project_name, title_tokens, selected


def looks_like_short_vulnerability_name(value: object) -> bool:
    text = str(value or "").strip()
    if not text or "\n" in text or "\r" in text:
        return False
    lowered = text.lower()
    if "漏洞报告" in text or "vulnerability report" in lowered:
        return False
    if len(text) > 80:
        return False
    if not any("\u4e00" <= ch <= "\u9fff" for ch in text) and len(text.split()) > 12:
        return False
    return True


def validate_finding_vulnerability_name(finding: dict[str, object]) -> None:
    explicit_names = [
        finding.get("vulnerability_name"),
        finding.get("vulnerability_name_zh"),
        finding.get("vulnerability_name_en"),
    ]
    if any(looks_like_short_vulnerability_name(value) for value in explicit_names):
        return
    explicit_types = [
        finding.get("vuln_type"),
        finding.get("vuln_type_zh"),
        finding.get("vuln_type_en"),
        finding.get("vulnerability_type"),
        finding.get("type"),
    ]
    if any(looks_like_short_vulnerability_name(value) for value in explicit_types):
        return
    title = str(finding.get("title") or finding.get("title_zh") or finding.get("title_en") or "").strip()
    fail(
        "findings.json must include vulnerability_name/vulnerability_name_zh/vulnerability_name_en "
        "or a short vuln_type/vuln_type_zh/vuln_type_en; do not derive bundle identity from a long title"
        + (f": {title[:140]}" if title else "")
    )


def nested_value(data: object, dotted_key: str) -> object:
    current = data
    for part in dotted_key.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def boolish_false(value: object) -> bool:
    if value is False:
        return True
    text = str(value or "").strip().lower()
    return text in {"false", "no", "0", "mismatch", "not_matched", "runtime_only"}


def detect_runtime_mismatch(defaults: dict[str, object], finding: dict[str, object], workspace_dir: Path) -> bool:
    containers: list[object] = [
        defaults,
        finding,
        finding.get("runtime_scope") if isinstance(finding.get("runtime_scope"), dict) else {},
        finding.get("verification_evidence") if isinstance(finding.get("verification_evidence"), dict) else {},
        defaults.get("metadata") if isinstance(defaults.get("metadata"), dict) else {},
    ]
    for data in containers:
        if not isinstance(data, dict):
            continue
        for key in ("source_runtime_match", "runtime_source_match"):
            if key in data and boolish_false(data.get(key)):
                return True
        for key in ("verified_runtime_only", "runtime_scope"):
            value = data.get(key)
            if value is True or (isinstance(value, str) and value.strip()):
                return True

    for rel in ("workspace-report.md", "audit-report.md", "audit-research-report.md", "attack-surface.md"):
        path = workspace_dir / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if any(pattern.search(text) for pattern in RUNTIME_MISMATCH_TEXT_PATTERNS):
            return True
    return False


def runtime_scope_statement(defaults: dict[str, object], finding: dict[str, object], evidence: dict[str, object]) -> str:
    values = [
        finding.get("runtime_scope"),
        finding.get("verified_runtime_only"),
        finding.get("verified_runtime_version"),
        finding.get("runtime_version"),
        finding.get("runtime_image_digest"),
        finding.get("runtime_commit"),
        nested_value(defaults, "metadata.runtime_scope"),
        nested_value(defaults, "metadata.verified_runtime_only"),
        nested_value(defaults, "metadata.runtime_version"),
        nested_value(defaults, "metadata.docker_image"),
        evidence.get("runtime_scope"),
        evidence.get("verified_runtime_only"),
        evidence.get("docker_image"),
    ]
    return " ".join(str(value).strip() for value in values if str(value or "").strip())


def affected_version_text(defaults: dict[str, object], finding: dict[str, object]) -> str:
    impact = finding.get("impact") if isinstance(finding.get("impact"), dict) else {}
    values = [
        finding.get("affected_versions"),
        finding.get("affected_versions_zh"),
        finding.get("affected_versions_en"),
        impact.get("affected_versions") if isinstance(impact, dict) else "",
        impact.get("affected_versions_zh") if isinstance(impact, dict) else "",
        impact.get("affected_versions_en") if isinstance(impact, dict) else "",
        nested_value(defaults, "metadata.affected_versions"),
    ]
    return "\n".join(str(value).strip() for value in values if str(value or "").strip())


def validate_runtime_scope(
    defaults: dict[str, object],
    finding: dict[str, object],
    evidence: dict[str, object],
    workspace_dir: Path,
) -> None:
    if not detect_runtime_mismatch(defaults, finding, workspace_dir):
        return
    versions = affected_version_text(defaults, finding)
    for pattern in BROAD_AFFECTED_VERSION_PATTERNS:
        if pattern.search(versions):
            fail(
                "source/runtime mismatch detected; affected_versions must not overclaim broad unsupported scope "
                f"({pattern.pattern}). Limit the confirmed bundle to the verified runtime version/image/commit."
            )
    scope = runtime_scope_statement(defaults, finding, evidence)
    if not scope:
        fail(
            "source/runtime mismatch detected; include verified_runtime_only/runtime_scope or the verified "
            "runtime version, image digest, or commit before validating the confirmed bundle"
        )


def finding_cvss_score(finding: dict[str, object]) -> object:
    cvss = finding.get("cvss")
    if isinstance(cvss, dict):
        return cvss.get("score")
    score = finding.get("cvss4_score")
    return finding.get("cvss_score") if score is None or score == "" else score


def validate_severity_consistency(
    bundle_dir: Path,
    docx_path: Path,
    finding: dict[str, object],
    language: str,
) -> None:
    cvss = finding.get("cvss")
    score = finding_cvss_score(finding)
    declaration = cvss
    if "cvss" not in finding:
        vector = cvss_vector_from_finding(finding)
        declaration = {"vector": vector, "score": score} if vector or score is not None else None
    if "cvss" in finding or declaration is not None:
        try:
            validate_cvss_base(declaration)
        except CVSSValidationError as exc:
            fail(str(exc), code=exc.code, path="findings.json.cvss")
    score_text = str(score).strip() if score is not None else ""
    if isinstance(cvss, dict):
        severity_text = str(cvss.get("severity") or "").strip()
    else:
        severity_text = str(finding.get("severity_cn") if language == "zh-CN" else finding.get("severity") or "").strip()
    if not score_text and not severity_text:
        return

    expected = severity_label_from_score(score_text, language) if score_text else (
        severity_en_from_any(severity_text) if language == "en-US" else severity_cn_from_any(severity_text)
    )
    expected_norm = normalize_token(expected)
    if not expected_norm:
        return

    if severity_text:
        cvss_declared = severity_en_from_any(severity_text) if language == "en-US" else severity_cn_from_any(severity_text)
        if normalize_token(cvss_declared) != expected_norm:
            fail(
                "cvss.severity does not match the severity implied by cvss.score: "
                f"score={score_text}, severity={severity_text}"
            )

    explicit_severity = str(finding.get("severity_cn") if language == "zh-CN" else finding.get("severity") or "").strip()
    if explicit_severity:
        explicit_label = severity_en_from_any(explicit_severity) if language == "en-US" else severity_cn_from_any(explicit_severity)
        if normalize_token(explicit_label) != expected_norm:
            fail(
                "findings severity label does not match the severity implied by CVSS: "
                f"declared={explicit_severity}, expected={expected}"
            )

    if expected_norm not in normalize_token(docx_path.stem):
        fail(
            "report filename severity does not match the severity implied by CVSS: "
            f"expected {expected}, got {docx_path.stem}"
        )
    if expected_norm not in normalize_token(bundle_dir.name):
        fail(
            "bundle directory severity does not match the severity implied by CVSS: "
            f"expected {expected}, got {bundle_dir.name}"
        )

    explicit_filename = str(finding.get("filename") or finding.get("report_file") or "").strip()
    if explicit_filename and expected_norm not in normalize_token(Path(explicit_filename).stem):
        fail(
            "findings filename does not match the severity implied by CVSS: "
            f"expected {expected}, got {explicit_filename}"
        )


def cvss_vector_from_finding(finding: dict[str, object]) -> str:
    cvss = finding.get("cvss")
    if isinstance(cvss, dict):
        return str(cvss.get("vector") or "").strip()
    return str(finding.get("cvss_vector") or finding.get("cvss31_vector") or finding.get("cvss4_vector") or "").strip()


def cvss_requires_privileges(vector: str) -> bool:
    return bool(re.search(r"(?:^|/)PR:[LH](?:/|$)", str(vector or ""), re.IGNORECASE))


def unauthenticated_claim_matches(text: str) -> list[str]:
    return [match.group(0) for pattern in UNAUTHENTICATED_TITLE_PATTERNS for match in pattern.finditer(text or "")]


def contains_authenticated_flow_markers(text: str) -> bool:
    return any(pattern.search(text or "") for pattern in AUTHENTICATED_FLOW_MARKERS)


def finding_reproduction_text(finding: dict[str, object]) -> str:
    parts: list[str] = []
    raw_steps = finding.get("reproduction")
    if isinstance(raw_steps, list):
        for step in raw_steps:
            if isinstance(step, dict):
                parts.extend(str(value) for value in step.values())
            else:
                parts.append(str(step))
    for key in ("reproduction", "steps", "proof", "poc", "verification_evidence"):
        value = finding.get(key)
        if isinstance(value, (dict, list)):
            parts.append(json.dumps(value, ensure_ascii=False, sort_keys=True))
        elif value is not None:
            parts.append(str(value))
    return "\n".join(parts)


def validate_title_auth_cvss_consistency(
    bundle_dir: Path,
    docx_path: Path,
    docx_lines: list[str],
    finding: dict[str, object],
) -> None:
    title_values = [
        docx_lines[0] if docx_lines else "",
        bundle_dir.name,
        docx_path.stem,
        str(finding.get("title") or ""),
        str(finding.get("title_zh") or ""),
        str(finding.get("title_en") or ""),
        str(finding.get("filename") or ""),
        str(finding.get("report_file") or ""),
    ]
    title_text = "\n".join(value for value in title_values if str(value).strip())
    claims = unauthenticated_claim_matches(title_text)
    if not claims:
        return

    vector = cvss_vector_from_finding(finding)
    auth_markers = contains_authenticated_flow_markers(finding_reproduction_text(finding) + "\n" + "\n".join(docx_lines))
    if cvss_requires_privileges(vector) or auth_markers:
        reason = f"CVSS vector {vector or '<missing>'} requires privileges" if cvss_requires_privileges(vector) else "reproduction uses authenticated-flow markers"
        fail(
            "title/CVSS/auth consistency failure: report title, DOCX first line, bundle directory, "
            "or findings title must not claim unauthenticated/pre-auth reachability when "
            f"{reason}. Offending title term(s): {', '.join(sorted(set(claims)))}"
        )


def validate_bundle_identity(bundle_dir: Path, docx_lines: list[str], workspace_dir: Path) -> None:
    findings_path = resolve_findings_path(bundle_dir)
    if findings_path is None:
        return
    project_name, title_tokens, _ = load_bundle_identity(findings_path, bundle_dir.name, workspace_dir)
    combined_text = "\n".join(docx_lines)
    first_line = docx_lines[0] if docx_lines else ""
    normalized_first_line = normalize_token(first_line)
    normalized_combined = normalize_token(combined_text)
    normalized_project = normalize_token(project_name)

    if normalized_project and normalized_project not in normalized_combined:
        fail(f"report content does not mention the expected project identity from findings.json: {project_name}")
    if normalized_project and normalized_project not in normalized_first_line:
        fail(f"report title does not match the expected project identity from findings.json: {project_name}")

    normalized_titles = [normalize_token(token) for token in title_tokens if normalize_token(token)]
    if normalized_titles and not any(token in normalized_combined for token in normalized_titles):
        fail("report content does not match the expected vulnerability identity from findings.json")
    if normalized_titles and not any(token in normalized_first_line for token in normalized_titles):
        fail("report title does not match the expected vulnerability identity from findings.json")

    generic_title_tokens = {normalize_token("安全漏洞"), normalize_token("Vulnerability")}
    if normalized_titles and normalize_token(first_line) in generic_title_tokens:
        fail("report title is generic; use the finding-specific vulnerability identity from findings.json")


def validate_material_identity(text: str, label: str, project_name: str, title_tokens: list[str]) -> None:
    normalized_text = normalize_token(text)
    normalized_project = normalize_token(project_name)
    if normalized_project and normalized_project not in normalized_text:
        fail(f"{label} does not mention the expected project identity from findings.json: {project_name}")

    normalized_titles = [normalize_token(token) for token in title_tokens if normalize_token(token)]
    if normalized_titles and not any(token in normalized_text for token in normalized_titles):
        fail(f"{label} does not match the expected vulnerability identity from findings.json")


def validate_language_consistency(
    text: str,
    label: str,
    language: str,
    *,
    expected_markers: list[str],
    opposite_markers: list[str],
) -> None:
    if not any(marker in text for marker in expected_markers):
        fail(f"{label} is missing obvious reviewer-facing markers for {language}")
    if any(marker in text for marker in opposite_markers):
        fail(f"{label} contains reviewer-facing markers from the wrong output language")


def validate_no_absolute_paths(text: str) -> None:
    for pattern in ABSOLUTE_PATH_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(f"found absolute/operator-local path reference: {match.group(0)}")


def validate_no_non_standalone_paths(text: str, label: str) -> None:
    for pattern in NON_STANDALONE_PATH_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(
                f"{label} contains submitter-local or non-standalone path text: "
                f"{match.group(0)}"
            )


def validate_no_placeholder_text(text: str, language: str, label: str) -> None:
    for placeholder in PLACEHOLDER_REPORT_TEXT.get(language, []):
        if placeholder in text:
            fail(f"{label} contains placeholder text that must be resolved before validation: {placeholder}")


def collect_json_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        strings: list[str] = []
        for nested in value.values():
            strings.extend(collect_json_strings(nested))
        return strings
    if isinstance(value, list):
        strings = []
        for nested in value:
            strings.extend(collect_json_strings(nested))
        return strings
    return []


def addendum_placeholder_only(text: str) -> bool:
    body = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    body = re.sub(r"^[#>\-\s\d.、)）]+", "", body, flags=re.MULTILINE).strip()
    normalized = normalize_token(body)
    if len(normalized) < 80:
        return True
    meaningful_lines = [
        line.strip()
        for line in body.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not meaningful_lines:
        return True
    placeholder_lines = sum(
        1 for line in meaningful_lines
        if any(pattern.search(line) for pattern in REVIEWER_PLACEHOLDER_PATTERNS)
    )
    return placeholder_lines == len(meaningful_lines)


def validate_reviewer_evidence_addendum(bundle_dir: Path, language: str) -> str:
    path = bundle_dir / REVIEWER_EVIDENCE_ADDENDUM
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8")
    validate_no_absolute_paths(text)
    validate_relative_attachment_refs(text, bundle_dir)
    validate_no_placeholder_text(text, language, "reviewer evidence addendum")
    if addendum_placeholder_only(text):
        fail("reviewer-evidence-and-impact.md is placeholder-only; add attacker boundary, evidence, oracles, and replay detail")

    lowered = text.lower()
    missing = [
        group
        for group, markers in REVIEWER_ADDENDUM_MARKERS.items()
        if not any(marker.lower() in lowered for marker in markers)
    ]
    if missing:
        fail(
            "reviewer-evidence-and-impact.md is missing useful reviewer evidence wording for: "
            + ", ".join(missing)
        )
    return text


def reviewer_index_artifact_key(key: str) -> bool:
    normalized = key.strip().lower()
    if normalized in REVIEWER_INDEX_ARTIFACT_KEYS:
        return True
    return normalized.endswith(("_artifact", "_artifacts", "_file", "_files", "_path", "_paths"))


def collect_reviewer_index_artifact_paths(value: object, key: str = "") -> list[tuple[str, str]]:
    paths: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            if reviewer_index_artifact_key(str(child_key)):
                for item in collect_json_strings(child_value):
                    if item.strip():
                        paths.append((str(child_key), item.strip()))
            else:
                paths.extend(collect_reviewer_index_artifact_paths(child_value, str(child_key)))
    elif isinstance(value, list):
        for item in value:
            paths.extend(collect_reviewer_index_artifact_paths(item, key))
    return paths


def collect_reviewer_index_oracles(value: object, key: str = "") -> list[str]:
    tokens: list[str] = []
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            normalized = str(child_key).strip().lower()
            if normalized in REVIEWER_INDEX_ORACLE_KEYS:
                tokens.extend(item.strip() for item in collect_json_strings(child_value) if item.strip())
            else:
                tokens.extend(collect_reviewer_index_oracles(child_value, normalized))
    elif isinstance(value, list):
        for item in value:
            tokens.extend(collect_reviewer_index_oracles(item, key))
    return tokens


def collect_reviewer_command(data: dict[str, object]) -> str:
    for key in REVIEWER_COMMAND_KEYS:
        value = str(data.get(key) or "").strip()
        if value:
            return value
    return ""


def validate_reviewer_index_artifact_path(bundle_dir: Path, raw: str, label: str) -> None:
    if not raw:
        fail(f"reviewer evidence index {label} must not be empty")
    if re.search(r"\b(?:submitter-workspace|parent-audit-workspace|external-source-checkout)\b", raw, re.IGNORECASE):
        fail(f"reviewer evidence index {label} contains submitter repository path text: {raw}")
    if re.search(r"/tmp/[A-Za-z0-9_.-]+-audit\b", raw):
        fail(f"reviewer evidence index {label} contains submitter-local audit path: {raw}")
    for pattern in ABSOLUTE_PATH_PATTERNS:
        if pattern.search(raw):
            fail(f"reviewer evidence index {label} must be bundle-relative, got operator-local path: {raw}")
    if "://" in raw:
        fail(f"reviewer evidence index {label} must reference a bundle-local file, not a URL: {raw}")
    if re.match(r"^[A-Za-z]:[\\/]", raw):
        fail(f"reviewer evidence index {label} must not use a Windows absolute path: {raw}")
    path = Path(raw)
    if path.is_absolute() or raw.startswith("~"):
        fail(f"reviewer evidence index {label} must be bundle-relative, got absolute path: {raw}")
    if ".." in path.parts:
        fail(f"reviewer evidence index {label} must stay inside the bundle and not use '..': {raw}")
    resolved = (bundle_dir / path).resolve()
    try:
        resolved.relative_to(bundle_dir.resolve())
    except ValueError:
        fail(f"reviewer evidence index {label} escapes the bundle root: {raw}")
    if not resolved.exists():
        fail(f"reviewer evidence index referenced artifact path does not exist: {raw}")


def validate_reviewer_command(bundle_dir: Path, command: str) -> None:
    if not command:
        fail("attachments/reviewer-evidence-index.json must include a bundle-root reviewer replay command")
    if (
        re.search(r"\b(?:submitter-workspace|parent-audit-workspace|external-source-checkout)\b", command, re.IGNORECASE)
        or re.search(r"/tmp/[A-Za-z0-9_.-]+-audit\b", command)
    ):
        fail("reviewer evidence index replay command must not require the submitter repository or audit workspace")
    for pattern in ABSOLUTE_PATH_PATTERNS:
        if pattern.search(command):
            fail(f"reviewer evidence index replay command must be bundle-root local, got: {command}")
    if re.search(r"(^|[;&|]\s*)cd\s+\.\.", command) or "../" in command:
        fail(f"reviewer evidence index replay command must not climb to a parent repository: {command}")
    script_refs = re.findall(r"(?:^|\s)(?:bash\s+|sh\s+|zsh\s+)?(\./[A-Za-z0-9_.\-/]+\.sh)\b", command)
    if not script_refs:
        fail("reviewer evidence index replay command must call a bundle-root ./run-*.sh helper")
    for ref in script_refs:
        script = (bundle_dir / ref[2:]).resolve()
        try:
            script.relative_to(bundle_dir.resolve())
        except ValueError:
            fail(f"reviewer evidence index replay command script escapes bundle: {ref}")
        if not script.exists():
            fail(f"reviewer evidence index replay command references a missing script: {ref}")


def read_text_source(path: Path) -> str:
    try:
        if path.stat().st_size > 1_500_000:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def reviewer_oracle_source_corpus(
    bundle_dir: Path,
    excluded: set[Path],
    docx_text_value: str,
    note_text: str,
    supplement_text: str,
    addendum_text: str,
    evidence: dict[str, object],
) -> str:
    parts = [
        docx_text_value,
        note_text,
        supplement_text,
        addendum_text,
        json.dumps(evidence, ensure_ascii=False, sort_keys=True),
    ]
    for path in sorted(bundle_dir.rglob("*")):
        if not path.is_file() or path.resolve() in excluded:
            continue
        if path.suffix.lower() not in TEXT_EVIDENCE_SUFFIXES:
            continue
        parts.append(read_text_source(path))
    return "\n".join(part for part in parts if part)


def validate_reviewer_evidence_index(
    bundle_dir: Path,
    evidence: dict[str, object],
    docx_text_value: str,
    note_text: str,
    supplement_text: str,
    addendum_text: str,
) -> tuple[str, dict[str, object] | None]:
    path = bundle_dir / REVIEWER_EVIDENCE_INDEX
    if not path.exists():
        return "", None
    raw_text = path.read_text(encoding="utf-8")
    validate_no_absolute_paths(raw_text)
    if re.search(r"\b(?:submitter-workspace|parent-audit-workspace|external-source-checkout)\b", raw_text, re.IGNORECASE):
        fail("attachments/reviewer-evidence-index.json must not contain submitter repository path text")
    if re.search(r"/tmp/[A-Za-z0-9_.-]+-audit\b", raw_text):
        fail("attachments/reviewer-evidence-index.json must not contain submitter-local audit paths")
    for pattern in SUBMITTER_LOCAL_IMAGE_PATTERNS:
        match = pattern.search(raw_text)
        if match:
            fail(f"attachments/reviewer-evidence-index.json references a submitter-local image name: {match.group(0)}")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        fail(f"attachments/reviewer-evidence-index.json is invalid JSON: {exc}")
    if not isinstance(data, dict):
        fail("attachments/reviewer-evidence-index.json must contain a JSON object")

    artifact_paths = collect_reviewer_index_artifact_paths(data)
    if not artifact_paths:
        fail("attachments/reviewer-evidence-index.json must map evidence artifacts to bundle-local paths")
    for label, raw in artifact_paths:
        validate_reviewer_index_artifact_path(bundle_dir, raw, label)

    command = collect_reviewer_command(data)
    validate_reviewer_command(bundle_dir, command)

    oracle_tokens = sorted(set(collect_reviewer_index_oracles(data)))
    if str(evidence.get("oracle_token") or "").strip() and not oracle_tokens:
        fail("attachments/reviewer-evidence-index.json must list success oracle tokens")
    corpus = reviewer_oracle_source_corpus(
        bundle_dir,
        {path.resolve()},
        docx_text_value,
        note_text,
        supplement_text,
        addendum_text,
        evidence,
    )
    corpus_lower = corpus.lower()
    for token in oracle_tokens:
        if token not in corpus and token.lower() not in corpus_lower:
            suffix = re.sub(r"^[A-Za-z][A-Za-z _-]{1,40}:\s*", "", token).strip()
            if suffix and len(suffix) >= 8 and (suffix in corpus or suffix.lower() in corpus_lower):
                warn(
                    "reviewer evidence index oracle token was accepted by matching its concrete value "
                    f"without the display label: {token}"
                )
                continue
            fail(
                "reviewer evidence index success oracle token is not present in scripts, evidence, "
                f"supplements, addendum, or verification-evidence.json: {token}"
            )

    for label, raw in artifact_paths:
        if "video" not in label.lower() and Path(raw).suffix.lower() not in VIDEO_SUFFIXES:
            continue
        if Path(raw).suffix.lower() not in VIDEO_SUFFIXES:
            fail(f"reviewer evidence index video reference must point to a media file: {raw}")

    return raw_text, data


def registered_replay_log_paths(
    evidence: dict[str, object],
    reviewer_index: dict[str, object] | None,
) -> set[str]:
    paths = {
        str(item).strip()
        for item in (evidence.get("evidence_files") if isinstance(evidence.get("evidence_files"), list) else [])
        if str(item).strip().endswith(".log")
    }
    if reviewer_index:
        for _label, raw in collect_reviewer_index_artifact_paths(reviewer_index):
            text = str(raw or "").strip()
            if text.endswith(".log"):
                paths.add(text)
    return {Path(path).as_posix() for path in paths}


def validate_replay_log_evidence_registration(
    bundle_dir: Path,
    root_script_paths: list[Path],
    evidence: dict[str, object],
    reviewer_index: dict[str, object] | None,
) -> None:
    declared_logs: set[str] = set()
    for script_path in root_script_paths:
        text = script_path.read_text(encoding="utf-8", errors="ignore")
        declared_logs.update(collect_root_script_replay_log_paths(text))
    if not declared_logs:
        fail("bundle-root replay scripts must declare at least one bundle-local .log evidence output")

    registered_logs = registered_replay_log_paths(evidence, reviewer_index)
    if not registered_logs:
        fail(
            "bundle replay .log evidence must be registered in verification-evidence.json evidence_files "
            "or attachments/reviewer-evidence-index.json"
        )
    declared_proof_logs = declared_logs - {RUNTIME_REPLAY_LOG_RELATIVE_PATH}
    missing = sorted(declared_proof_logs - registered_logs)
    if missing:
        fail(
            "bundle-root replay script .log output is not registered as reviewer evidence: "
            + ", ".join(missing)
        )
    manifest_entries = build_manifest_replay_entries(bundle_dir)
    for rel in sorted(registered_logs):
        validate_bundle_relative_file(rel, bundle_dir, f"registered replay log {rel}")
        if not (bundle_dir / rel).is_file():
            continue
        validate_registered_replay_log_content(bundle_dir, rel, manifest_entries.get(rel))


def shell_assignment_value(text: str, name: str) -> str:
    pattern = re.compile(SHELL_ASSIGNMENT_PATTERN_TEMPLATE.format(name=re.escape(name)), re.MULTILINE)
    match = pattern.search(text)
    if not match:
        return ""
    for group in match.groups():
        if group is not None:
            return group.strip()
    return ""


def collect_direct_impact_marker_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for match in DIRECT_IMPACT_MARKER_TOKEN_PATTERN.finditer(text):
        tail = text[match.end(): match.end() + 24].lower()
        if tail.startswith("-equivalent") or tail.startswith(" equivalent") or tail.startswith(" 等价"):
            continue
        tokens.add(match.group(0))
    return tokens


def validate_marker_synchronization(
    bundle_dir: Path,
    root_script_paths: list[Path],
    evidence: dict[str, object],
    reviewer_index: dict[str, object] | None,
    reviewer_story_text: str,
) -> None:
    script_direct_markers: set[str] = set()
    script_success_markers: set[str] = set()
    for script_path in root_script_paths:
        text = script_path.read_text(encoding="utf-8", errors="ignore")
        direct = shell_assignment_value(text, "DIRECT_IMPACT_MARKER")
        success = shell_assignment_value(text, "SUCCESS_MARKER")
        if direct:
            script_direct_markers.add(direct)
        if success:
            script_success_markers.add(success)

    evidence_direct = str(evidence.get("direct_impact_marker") or "").strip()
    if evidence_direct:
        if script_direct_markers and evidence_direct not in script_direct_markers:
            fail(
                "verification-evidence.json direct_impact_marker does not match bundle-root replay script "
                f"DIRECT_IMPACT_MARKER: {evidence_direct}"
            )
        script_direct_markers.add(evidence_direct)

    material_tokens = collect_direct_impact_marker_tokens(reviewer_story_text)
    unexpected = sorted(token for token in material_tokens if script_direct_markers and token not in script_direct_markers)
    if unexpected:
        fail(
            "direct-impact marker is inconsistent across reviewer artifacts; unexpected marker token(s): "
            + ", ".join(unexpected)
        )
    if material_tokens and not script_direct_markers:
        fail("reviewer artifacts mention a direct-impact marker but bundle-root replay scripts do not define DIRECT_IMPACT_MARKER")

    registered_logs = registered_replay_log_paths(evidence, reviewer_index)
    expected_direct_markers = script_direct_markers or material_tokens
    if expected_direct_markers:
        for rel in sorted(registered_logs):
            path = bundle_dir / rel
            if path.suffix.lower() != ".log" or not path.exists():
                continue
            text = read_text_source(path)
            if not any(marker in text for marker in expected_direct_markers):
                fail(
                    f"registered replay log {rel} does not contain the deterministic direct-impact marker "
                    "used by the replay script and reviewer evidence"
                )

    oracle_token = str(evidence.get("oracle_token") or "").strip()
    if oracle_token and script_success_markers and oracle_token not in script_success_markers:
        if not any(
            marker.endswith(oracle_token) or oracle_token.endswith(marker)
            for marker in script_success_markers
            if len(marker) >= 8
        ):
            fail(
                "verification-evidence.json oracle_token does not match the replay script SUCCESS_MARKER"
            )


def material_has_pattern(patterns: list[re.Pattern[str]], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def validate_no_submitter_local_images(text: str) -> None:
    for pattern in SUBMITTER_LOCAL_IMAGE_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(
                "final reviewer materials reference a submitter-local Docker image name; "
                f"use a bundle-local fixture or public pinned/base image instead: {match.group(0)}"
            )


def warn_remote_latest_without_fixture_rationale(text: str) -> None:
    if not REMOTE_LATEST_IMAGE_PATTERN.search(text):
        return
    lowered = text.lower()
    fallback_markers = (
        "bundle-local",
        "attachments/fixture",
        "uses_bundle_local_fixture",
        "requires_librespeed_latest\": false",
        "requires latest: false",
        "不依赖旧",
        "不依赖不可拉取",
        "内置 fixture",
        "本目录内置",
    )
    if any(marker.lower() in lowered for marker in fallback_markers):
        return
    warn(
        "reviewer replay appears to reference a remote :latest image without an obvious bundle-local fallback "
        "or fixture rationale"
    )


def has_fixture_provenance(text: str) -> bool:
    lowered = text.lower()
    context_blocks = [
        block
        for block in split_markdown_paragraphs(text) + text.splitlines()
        if material_has_pattern(FIXTURE_HINT_PATTERNS, block)
    ]
    context = "\n".join(context_blocks).lower()
    structured_index_provenance = (
        "source_evidence" in lowered
        and ("fixture_files" in lowered or "vendor_fixture" in lowered or "uses_bundle_local_vendor" in lowered)
    )
    source_grounded = any(
        marker in context
        for marker in (
            "source file",
            "vulnerable source",
            "vulnerable pattern",
            "source-grounded",
            "preserve",
            "vendored",
            "attachments/vendor",
            "original source",
            "源码",
            "原始源码",
            "危险源码",
            "漏洞模式",
            "保留",
            "sed",
            "entrypoint",
        )
    ) or structured_index_provenance
    sufficient = any(
        marker in context
        for marker in (
            "sufficient",
            "reproduce the vulnerability boundary",
            "minimal fixture",
            "fixture",
            "vendored",
            "attachments/vendor",
            "足以",
            "复现边界",
            "最小复现",
            "内置文件",
            "只依赖",
        )
    ) or structured_index_provenance
    nonclaim = any(marker in lowered for marker in NONCLAIM_MARKERS)
    return source_grounded and sufficient and nonclaim


def missing_library_boundary_kinds(text: str) -> list[str]:
    lowered = text.lower()
    checks = {
        "public API/function boundary": (
            "public api",
            " api",
            "function",
            "method",
            "q.set",
            "q.get",
            "q.post",
            "q.invoke",
            "函数",
            "方法",
            "api",
            "调用",
        ),
        "attacker-controlled argument": (
            "attacker-controlled",
            "attacker controlled",
            "attacker controls",
            "key",
            "name",
            "argument",
            "filename",
            "metadata",
            "source map",
            "config",
            "攻击者可控",
            "字段名",
            "属性名",
            "参数",
            "元数据",
        ),
        "consumer application pattern": (
            "consumer",
            "consuming application",
            "application-level",
            "upper-layer",
            "调用方",
            "消费方",
            "上层应用",
            "业务应用",
            "桥接",
        ),
        "library-local versus application-level boundary": (
            "library-local",
            "application-level",
            "library itself",
            "does not expose",
            "no direct network",
            "object.prototype",
            "global",
            "local",
            "库本身",
            "不提供网络入口",
            "目标对象",
            "全局",
            "局部",
            "不声称",
        ),
    }
    return [
        label
        for label, markers in checks.items()
        if not any(marker in lowered for marker in markers)
    ]


def has_variant_candidate_safe_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 160): min(len(text), end + 160)].lower()
    safe_markers = (
        "cannot prove",
        "does not prove",
        "must not",
        "should not",
        "not proof",
        "not evidence",
        "requires docker",
        "requires independent docker",
        "before confirmation",
        "before any confirmation",
        "不能证明",
        "不可证明",
        "不得",
        "不能作为",
        "不作为",
        "不应",
        "需要独立 docker",
        "需要 docker",
        "确认前",
    )
    return any(marker in window for marker in safe_markers)


def validate_variant_candidate_misuse(text: str) -> None:
    for pattern in VARIANT_CANDIDATE_MISUSE_PATTERNS:
        match = pattern.search(text)
        if match and not has_variant_candidate_safe_context(text, match.start(), match.end()):
            fail(
                "variant candidate output must not be used as confirmed evidence; "
                "use independent Docker reproduction, replay/direct-impact evidence, "
                "verification-evidence.json, and confirmed-bundle validation instead."
            )


def validate_reviewer_story_gates(text: str) -> None:
    for pattern in VARIANT_CANDIDATE_CONFIRMATION_PATTERNS:
        match = pattern.search(text)
        if match and not has_variant_candidate_safe_context(text, match.start(), match.end()):
            fail(
                "reviewer-facing materials must not assert a variant/同类候选已确认 before "
                "independent Docker reproduction and confirmed-bundle validation."
            )
    validate_variant_candidate_misuse(text)
    validate_no_submitter_local_images(text)
    warn_remote_latest_without_fixture_rationale(text)
    if material_has_pattern(FIXTURE_HINT_PATTERNS, text) and not has_fixture_provenance(text):
        fail(
            "fixture-based or vendored-source replay needs a source-grounded provenance explanation: "
            "state what source/pattern is preserved, why the fixture is sufficient, and what stronger impact is not claimed"
        )
    if material_has_pattern(LIBRARY_HINT_PATTERNS, text):
        missing = missing_library_boundary_kinds(text)
        if missing:
            fail(
                "library/package report is missing consumer application boundary wording for: "
                + ", ".join(missing)
            )


def has_nonclaim_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 120): min(len(text), end + 120)].lower()
    return any(marker.lower() in window for marker in NONCLAIM_MARKERS)


def claim_matches_without_nonclaim(text: str, patterns: tuple[str, ...]) -> list[str]:
    matches: list[str] = []
    for pattern_text in patterns:
        pattern = re.compile(pattern_text, re.IGNORECASE)
        for match in pattern.finditer(text):
            if not has_nonclaim_context(text, match.start(), match.end()):
                matches.append(match.group(0))
    return matches


def validate_claim_oracle_consistency(text: str) -> None:
    lowered = text.lower()
    webshell_claims = claim_matches_without_nonclaim(
        text,
        (
            r"\bwebshell\b",
            r"\bHTTP\s+(?:command execution|RCE)\b",
            r"HTTP\s*webshell",
            r"webshell\s*命令执行",
            r"HTTP\s*命令执行",
        ),
    )
    if webshell_claims and not any(
        marker.lower() in lowered
        for marker in (
            "webshell_confirmed",
            "code_execution_confirmed",
            "uid=",
            "www-data",
            "whoami",
            "id output",
            "id 输出",
            "命令输出",
        )
    ):
        fail(
            "report claims webshell or HTTP command execution, but reviewer materials do not show a matching oracle"
        )

    dos_claims = claim_matches_without_nonclaim(
        text,
        (
            r"已验证[^。\n]{0,40}(?:拒绝服务|DoS)",
            r"(?:拒绝服务|DoS)[^。\n]{0,40}(?:已确认|攻击成功|成功触发)",
            r"\bDoS_CONFIRMED\b",
            r"\bdenial of service confirmed\b",
            r"\bcauses denial of service\b",
        ),
    )
    if dos_claims and not any(
        marker.lower() in lowered
        for marker in ("dos_confirmed", "crash", "崩溃", "oom", "timeout", "resource exhausted", "拒绝服务成功")
    ):
        fail("report claims confirmed DoS, but reviewer materials do not show a direct DoS oracle")

    broad_claims = claim_matches_without_nonclaim(
        text,
        (
            r"container escape",
            r"容器逃逸",
            r"host\s+RCE",
            r"宿主机[^。\n]{0,30}(?:代码执行|命令执行|RCE)",
            r"unauthenticated public exploitability",
            r"无需认证[^。\n]{0,30}直接触发",
            r"匿名[^。\n]{0,30}直接触发",
        ),
    )
    if broad_claims:
        fail(
            "report claims container escape, host RCE, or unauthenticated public exploitability without an explicit non-claim boundary"
        )


def validate_time_based_proof_drift(text: str) -> None:
    for match in EXACT_TIMING_PATTERN.finditer(text):
        start = max(0, match.start() - 220)
        end = min(len(text), match.end() + 220)
        context = text[start:end]
        lowered = context.lower()
        if not TIME_PROOF_TRIGGER_PATTERN.search(context):
            continue
        if any(marker.lower() in lowered for marker in TIMING_STABILITY_MARKERS):
            continue
        preview = re.sub(r"\s+", " ", context).strip()
        if len(preview) > 180:
            preview = preview[:177] + "..."
        fail(
            "time-based proof summaries must not present stale exact timings as stable facts; "
            "store exact values in fresh logs and use thresholds/ranges or latest-log references. "
            f"Found exact timing {match.group(0)!r} near: {preview!r}"
        )


def explicit_body_severity_labels(lines: list[str], language: str) -> list[str]:
    labels: list[str] = []
    patterns = (
        (
            r"(?:等级判定|风险等级|严重性|漏洞危险性|危险等级|最终评级)\s*[:：]\s*(严重|高危|中危|低危|Critical|High|Medium|Low)",
            r"(?:Severity|Risk rating|Final rating|Base severity)\s*[:：]\s*(Critical|High|Medium|Low|严重|高危|中危|低危)",
        )
        if language == "zh-CN"
        else (
            r"(?:Severity|Risk rating|Final rating|Base severity)\s*[:：]\s*(Critical|High|Medium|Low|严重|高危|中危|低危)",
            r"(?:等级判定|风险等级|严重性|最终评级)\s*[:：]\s*(严重|高危|中危|低危|Critical|High|Medium|Low)",
        )
    )
    for line in lines:
        for pattern in patterns:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                labels.append(match.group(1))
    return labels


def validate_report_body_severity_consistency(
    bundle_dir: Path,
    docx_path: Path,
    lines: list[str],
    finding: dict[str, object],
    language: str,
) -> None:
    score = finding_cvss_score(finding)
    score_text = str(score).strip() if score is not None else ""
    if not score_text:
        return
    expected = severity_label_from_score(score_text, language)
    expected_norm = normalize_token(expected)
    if not expected_norm:
        return
    for label in explicit_body_severity_labels(lines, language):
        normalized = severity_en_from_any(label) if language == "en-US" else severity_cn_from_any(label)
        if normalize_token(normalized) != expected_norm:
            fail(
                "report body severity does not match the severity implied by CVSS: "
                f"score={score_text}, expected={expected}, body={label}, bundle={bundle_dir.name}, docx={docx_path.name}"
            )


def validate_bundle_cleanliness(bundle_dir: Path) -> None:
    for path in bundle_dir.rglob("variant-candidates.jsonl"):
        if path.is_file():
            rel = path.relative_to(bundle_dir).as_posix()
            fail(
                "final confirmed bundle must not include variant-candidates.jsonl as primary evidence: "
                + rel
            )
    for child in bundle_dir.iterdir():
        if child.is_dir() and child.name in FORBIDDEN_BUNDLE_DIRS:
            if child.name == "evidence":
                fail("final confirmed bundle must not use evidence/ as a delivery directory; move evidence files under attachments/")
            fail(f"final confirmed bundle must not contain runtime or source-control directory: {child.name}/")


def validate_bundle_relative_file(value: object, bundle_dir: Path, label: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        if label == "poc_path":
            fail(
                "verification-evidence.json poc_path must not be empty; set "
                "findings[].verification_evidence.poc_path to a bundle-relative "
                "PoC file under attachments/."
            )
        fail(f"verification-evidence.json {label} must not be empty")
    if raw.startswith("file://"):
        fail(f"verification-evidence.json {label} must be bundle-relative, got file URI: {raw}")
    if re.match(r"^[A-Za-z]:[\\/]", raw):
        fail(f"verification-evidence.json {label} must be bundle-relative, got Windows absolute path: {raw}")
    path = Path(raw)
    if path.is_absolute():
        fail(f"verification-evidence.json {label} must be bundle-relative, got absolute path: {raw}")
    if ".." in path.parts:
        fail(f"verification-evidence.json {label} must not escape the bundle with '..': {raw}")
    # Path.resolve() follows symlinks; the relative_to() check below therefore
    # rejects symlink escapes as well as ordinary path traversal.
    resolved = (bundle_dir / path).resolve()
    try:
        resolved.relative_to(bundle_dir.resolve())
    except ValueError:
        fail(f"verification-evidence.json {label} escapes the bundle root: {raw}")
    if not resolved.exists():
        fail(f"verification-evidence.json {label} does not exist inside bundle: {raw}")
    if not resolved.is_file():
        fail(f"verification-evidence.json {label} must point to a file: {raw}")
    return path.as_posix()


def replay_log_is_placeholder(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    return any(pattern.search(stripped) for pattern in REPLAY_LOG_PLACEHOLDER_PATTERNS)


def replay_log_substantive_lines(text: str) -> list[str]:
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if any(pattern.search(line) for pattern in REPLAY_LOG_HEADING_PATTERNS):
            continue
        if DIRECT_IMPACT_MARKER_TOKEN_PATTERN.fullmatch(line):
            continue
        lines.append(line)
    return lines


def replay_log_has_any(patterns: list[re.Pattern[str]], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def classify_replay_transcript(text: str) -> dict[str, object]:
    stripped = text.strip()
    substantive_lines = replay_log_substantive_lines(text)
    signals = {
        "command": replay_log_has_any(REPLAY_TRANSCRIPT_COMMAND_PATTERNS, text),
        "raw_output": replay_log_has_any(REPLAY_TRANSCRIPT_RAW_OUTPUT_PATTERNS, text),
        "oracle_check": replay_log_has_any(REPLAY_TRANSCRIPT_ORACLE_CHECK_PATTERNS, text),
        "exit_status": replay_log_has_any(REPLAY_TRANSCRIPT_EXIT_STATUS_PATTERNS, text),
    }
    direct_marker = bool(DIRECT_IMPACT_MARKER_TOKEN_PATTERN.search(text))
    signal_count = sum(1 for present in signals.values() if present)
    result: dict[str, object] = {
        "classification": "trusted_transcript",
        "direct_impact_marker": direct_marker,
        "signals": signals,
        "signal_count": signal_count,
    }
    if not stripped or len(stripped) < 40:
        result["classification"] = "empty_or_nearly_empty"
    elif replay_log_is_placeholder(text):
        result["classification"] = "placeholder_log"
    elif direct_marker and not substantive_lines:
        result["classification"] = "marker_only_log"
    elif signal_count < 2:
        result["classification"] = "thin_or_explanatory_log"
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fail_build_manifest(message: str, path: str = "bundle-build-manifest.json") -> None:
    fail(
        message,
        code="BUILD_MANIFEST_INVALID",
        path=path,
        fix=(
            "Regenerate the bundle manifest so build-only paths are scoped as metadata "
            "and replay artifacts have bundle-local evidence; this manifest cannot verify runtime execution."
        ),
    )


def validate_manifest_no_absolute_paths(text: str) -> None:
    for pattern in ABSOLUTE_PATH_PATTERNS:
        if pattern.search(text):
            fail_build_manifest(
                "bundle-build-manifest.json contains an absolute/operator-local path reference",
                "bundle-build-manifest.json",
            )


def manifest_workspace_relative_path(value: object, label: str, *, required: bool = True) -> str:
    raw = str(value or "").strip()
    if not raw:
        if required:
            fail_build_manifest(f"bundle-build-manifest.json {label} must not be empty", f"bundle-build-manifest.json.{label}")
        return ""
    if raw.startswith("file://") or "://" in raw:
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must be workspace-relative metadata, not a URL",
            f"bundle-build-manifest.json.{label}",
        )
    if re.match(r"^[A-Za-z]:[\\/]", raw):
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must be workspace-relative metadata, not a Windows absolute path",
            f"bundle-build-manifest.json.{label}",
        )
    normalized = raw.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or raw.startswith("~"):
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must be workspace-relative metadata, not an absolute path",
            f"bundle-build-manifest.json.{label}",
        )
    if ".." in path.parts:
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must not escape its workspace scope",
            f"bundle-build-manifest.json.{label}",
        )
    return path.as_posix()


def manifest_sha256(value: object, label: str, *, required: bool = True) -> str:
    raw = str(value or "").strip()
    if not raw:
        if required:
            fail_build_manifest(
                f"bundle-build-manifest.json {label} must contain a sha256 digest",
                f"bundle-build-manifest.json.{label}",
            )
        return ""
    if not SHA256_HEX_PATTERN.fullmatch(raw):
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must contain a lowercase sha256 digest",
            f"bundle-build-manifest.json.{label}",
        )
    return raw


def manifest_bundle_file_reference(
    bundle_dir: Path,
    value: object,
    label: str,
    *,
    allowed_suffixes: set[str] | None = None,
) -> tuple[str, Path]:
    rel = manifest_workspace_relative_path(value, label)
    resolved = (bundle_dir / rel).resolve()
    try:
        resolved.relative_to(bundle_dir.resolve())
    except ValueError:
        fail_build_manifest(
            f"bundle-build-manifest.json {label} escapes the bundle root",
            f"bundle-build-manifest.json.{label}",
        )
    if not resolved.exists():
        fail_build_manifest(
            f"bundle-build-manifest.json {label} does not exist inside bundle: {rel}",
            f"bundle-build-manifest.json.{label}",
        )
        return rel, resolved
    if not resolved.is_file():
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must point to a file: {rel}",
            f"bundle-build-manifest.json.{label}",
        )
        return rel, resolved
    if allowed_suffixes is not None and resolved.suffix.lower() not in allowed_suffixes:
        fail_build_manifest(
            f"bundle-build-manifest.json {label} must reference one of {sorted(allowed_suffixes)}: {rel}",
            f"bundle-build-manifest.json.{label}",
        )
    return rel, resolved


def validate_build_manifest_build_inputs(data: dict[str, object]) -> None:
    for field in BUILD_MANIFEST_LEGACY_PATH_FIELDS:
        if field in data:
            manifest_workspace_relative_path(data.get(field), field)

    build_inputs = data.get("build_inputs")
    if build_inputs is None:
        return
    if not isinstance(build_inputs, list):
        fail_build_manifest("bundle-build-manifest.json build_inputs must be a list", "bundle-build-manifest.json.build_inputs")
        return
    seen_roles: set[str] = set()
    for index, item in enumerate(build_inputs):
        label = f"build_inputs[{index}]"
        if not isinstance(item, dict):
            fail_build_manifest(
                f"bundle-build-manifest.json {label} must be an object",
                f"bundle-build-manifest.json.{label}",
            )
            continue
        role = str(item.get("role") or "").strip()
        if not role:
            fail_build_manifest(
                f"bundle-build-manifest.json {label}.role must not be empty",
                f"bundle-build-manifest.json.{label}.role",
            )
        if role in seen_roles:
            fail_build_manifest(
                f"bundle-build-manifest.json build_inputs role is duplicated: {role}",
                f"bundle-build-manifest.json.{label}.role",
            )
        seen_roles.add(role)
        manifest_workspace_relative_path(item.get("workspace_relative_path"), f"{label}.workspace_relative_path")
        path_scope = str(item.get("path_scope") or "").strip()
        if not path_scope:
            fail_build_manifest(
                f"bundle-build-manifest.json {label}.path_scope must not be empty",
                f"bundle-build-manifest.json.{label}.path_scope",
            )
        if item.get("delivered") is not False:
            fail_build_manifest(
                f"bundle-build-manifest.json {label}.delivered must be false for build-only inputs",
                f"bundle-build-manifest.json.{label}.delivered",
            )
        digest = manifest_sha256(item.get("sha256"), f"{label}.sha256")
        if role == "bundle_contract" and digest != str(data.get("contract_sha256") or "").strip():
            fail_build_manifest(
                "bundle-build-manifest.json build_inputs bundle_contract sha256 does not match contract_sha256",
                f"bundle-build-manifest.json.{label}.sha256",
            )


def validate_build_manifest_promotion(data: dict[str, object], bundle_dir: Path) -> None:
    promotion = data.get("promotion")
    if promotion is None:
        return
    if not isinstance(promotion, dict):
        fail_build_manifest("bundle-build-manifest.json promotion must be an object", "bundle-build-manifest.json.promotion")
        return
    manifest_workspace_relative_path(promotion.get("staging_path"), "promotion.staging_path")
    final_rel = manifest_workspace_relative_path(promotion.get("final_path"), "promotion.final_path")
    final_parts = PurePosixPath(final_rel).parts
    if len(final_parts) != 2 or final_parts[0] != "confirmed" or not final_parts[1]:
        fail_build_manifest(
            "bundle-build-manifest.json promotion.final_path must be confirmed/<bundle-slug>",
            "bundle-build-manifest.json.promotion.final_path",
        )
    if promotion.get("delivered") is not False:
        fail_build_manifest(
            "bundle-build-manifest.json promotion.delivered must be false for build-location metadata",
            "bundle-build-manifest.json.promotion.delivered",
        )
    path_scope = str(promotion.get("path_scope") or "").strip()
    if path_scope != "workspace_relative_build_location":
        fail_build_manifest(
            "bundle-build-manifest.json promotion.path_scope must be workspace_relative_build_location",
            "bundle-build-manifest.json.promotion.path_scope",
        )


def validate_build_manifest_status(data: dict[str, object], bundle_dir: Path) -> None:
    validation_status = str(data.get("validation_status") or "").strip()
    promote_status = str(data.get("promote_status") or "").strip()
    if validation_status and validation_status not in BUILD_MANIFEST_STATIC_STATUSES:
        fail_build_manifest(
            f"bundle-build-manifest.json validation_status is invalid: {validation_status}",
            "bundle-build-manifest.json.validation_status",
        )
    if promote_status and promote_status not in BUILD_MANIFEST_PROMOTION_STATUSES:
        fail_build_manifest(
            f"bundle-build-manifest.json promote_status is invalid: {promote_status}",
            "bundle-build-manifest.json.promote_status",
        )

    status = data.get("status")
    if status is None:
        return
    if not isinstance(status, dict):
        fail_build_manifest("bundle-build-manifest.json status must be an object", "bundle-build-manifest.json.status")
        return
    static_status = str(status.get("static_validation") or "").strip()
    if static_status not in BUILD_MANIFEST_STATIC_STATUSES:
        fail_build_manifest(
            f"bundle-build-manifest.json status.static_validation is invalid: {static_status or '<missing>'}",
            "bundle-build-manifest.json.status.static_validation",
        )
    if validation_status and static_status != validation_status:
        fail_build_manifest(
            "bundle-build-manifest.json status.static_validation does not match validation_status",
            "bundle-build-manifest.json.status.static_validation",
        )
    promotion_status = str(status.get("promotion") or "").strip()
    if promotion_status not in BUILD_MANIFEST_PROMOTION_STATUSES:
        fail_build_manifest(
            f"bundle-build-manifest.json status.promotion is invalid: {promotion_status or '<missing>'}",
            "bundle-build-manifest.json.status.promotion",
        )
    if promote_status and promotion_status != promote_status:
        fail_build_manifest(
            "bundle-build-manifest.json status.promotion does not match promote_status",
            "bundle-build-manifest.json.status.promotion",
        )
    for phase in BUILD_MANIFEST_RUNTIME_PHASES:
        phase_status = str(status.get(phase) or "").strip()
        if phase_status not in BUILD_MANIFEST_RUNTIME_STATUSES:
            fail_build_manifest(
                f"bundle-build-manifest.json status.{phase} is invalid: {phase_status or '<missing>'}",
                f"bundle-build-manifest.json.status.{phase}",
            )
        if phase_status == "passed":
            fail_build_manifest(
                f"bundle-build-manifest.json status.{phase} cannot be passed: "
                "this build manifest does not verify runtime execution",
                f"bundle-build-manifest.json.status.{phase}",
            )


def validate_build_manifest_replay_entry(
    bundle_dir: Path,
    entry: dict[str, object],
    index: int,
) -> tuple[str, dict[str, object]]:
    rel, resolved = manifest_bundle_file_reference(
        bundle_dir,
        entry.get("path"),
        f"replay_logs[{index}].path",
        allowed_suffixes={".log"},
    )
    claimed_sha256 = manifest_sha256(entry.get("sha256"), f"replay_logs[{index}].sha256", required=False)
    if not resolved.is_file():
        return rel, entry
    if claimed_sha256:
        actual_sha256 = sha256_file(resolved)
        if claimed_sha256 != actual_sha256:
            fail_build_manifest(
                f"bundle-build-manifest.json replay_logs[{index}].sha256 does not match bundled file: {rel}",
                f"bundle-build-manifest.json.replay_logs[{index}].sha256",
            )
    text = resolved.read_text(encoding="utf-8", errors="ignore")
    actual_classification = str(classify_replay_transcript(text).get("classification") or "")
    claimed_classification = str(entry.get("trust_classification") or "").strip()
    if claimed_classification and claimed_classification != actual_classification:
        fail_build_manifest(
            f"bundle-build-manifest.json replay_logs[{index}].trust_classification does not match bundled file: {rel}",
            f"bundle-build-manifest.json.replay_logs[{index}].trust_classification",
        )
    source_path = entry.get("source_path")
    if source_path is not None:
        manifest_workspace_relative_path(source_path, f"replay_logs[{index}].source_path")
    if entry.get("source_delivered") is True:
        fail_build_manifest(
            f"bundle-build-manifest.json replay_logs[{index}].source_delivered must be false for renderer-input provenance",
            f"bundle-build-manifest.json.replay_logs[{index}].source_delivered",
        )
    return rel, entry


def validate_build_manifest(data: dict[str, object], bundle_dir: Path) -> None:
    validate_build_manifest_build_inputs(data)
    validate_build_manifest_promotion(data, bundle_dir)
    validate_build_manifest_status(data, bundle_dir)
    finding_path = bundle_dir / "findings.json"
    finding = None
    if finding_path.is_file():
        _, finding = load_selected_finding(finding_path, bundle_dir.name, bundle_dir.parent.parent)
    if "dependency_resolution" in data:
        from dependency_resolution import validate_resolution_inputs
        try:
            replay_input_path(bundle_dir, bundle_dir, "findings.json")
            if finding is None or finding.get("dependency_resolution") != data["dependency_resolution"]:
                raise ValueError("DEPENDENCY_RESOLUTION_INVALID: finding and build manifest declarations differ")
            validate_resolution_inputs(bundle_dir, data["dependency_resolution"], str(data.get("tested_ref", "")))
            validate_standalone_replay_inputs(bundle_dir)
        except (ValueError, OSError, TypeError, AttributeError) as exc:
            fail(str(exc), code="DEPENDENCY_RESOLUTION_INVALID")
    elif finding is not None and "dependency_resolution" in finding:
        fail("DEPENDENCY_RESOLUTION_INVALID: missing build manifest declaration", code="DEPENDENCY_RESOLUTION_INVALID")


def build_manifest_replay_entries(bundle_dir: Path) -> dict[str, dict[str, object]]:
    path = bundle_dir / "bundle-build-manifest.json"
    if not path.exists():
        return {}
    raw_text = path.read_text(encoding="utf-8", errors="ignore")
    validate_manifest_no_absolute_paths(raw_text)
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        fail(f"bundle-build-manifest.json is invalid JSON: {exc}")
    if not isinstance(data, dict):
        fail("bundle-build-manifest.json must contain a JSON object")
    validate_build_manifest(data, bundle_dir)
    entries = data.get("replay_logs", [])
    if entries is None:
        return {}
    if not isinstance(entries, list):
        fail("bundle-build-manifest.json replay_logs must be a list when present")
    mapped: dict[str, dict[str, object]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            fail_build_manifest(
                f"bundle-build-manifest.json replay_logs[{index}] must be an object",
                f"bundle-build-manifest.json.replay_logs[{index}]",
            )
            continue
        rel, entry = validate_build_manifest_replay_entry(bundle_dir, entry, index)
        mapped[Path(rel).as_posix()] = entry
    return mapped


def copied_replay_manifest_has_provenance(entry: dict[str, object]) -> bool:
    provenance_keys = (
        "provenance",
        "source",
        "source_path",
        "source_bundle_path",
        "source_evidence_path",
        "copied_from",
        "historical_source",
    )
    for key in provenance_keys:
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return True
    return False


def validate_replay_manifest_provenance(rel: str, manifest_entry: dict[str, object] | None) -> None:
    if not manifest_entry:
        return
    source_kind = str(manifest_entry.get("source_kind") or "").strip()
    if source_kind in COPIED_REPLAY_SOURCE_KINDS and not copied_replay_manifest_has_provenance(manifest_entry):
        fail(
            f"registered replay log {rel} is marked as {source_kind} in bundle-build-manifest.json "
            "but lacks copied transcript provenance"
        )


def validate_registered_replay_log_content(
    bundle_dir: Path,
    rel: str,
    manifest_entry: dict[str, object] | None = None,
) -> None:
    path = bundle_dir / rel
    if path.suffix.lower() != ".log":
        return
    text = path.read_text(encoding="utf-8", errors="ignore")
    classification = classify_replay_transcript(text)
    if classification.get("classification") != "trusted_transcript":
        classification_name = str(classification.get("classification") or "")
        fail(
            f"registered replay log {rel} {REPLAY_LOG_UNTRUSTED_MESSAGE}; classification={classification_name}",
            code=REPLAY_CLASSIFICATION_ISSUE_CODES.get(classification_name, "REPLAY_LOG_UNTRUSTED"),
            path=rel,
            fix="Regenerate or copy a real replay transcript with command, raw output, oracle check, and exit-status evidence.",
        )
    validate_replay_manifest_provenance(rel, manifest_entry)


def validate_verification_evidence(bundle_dir: Path, finding: dict[str, object] | None = None) -> dict[str, object]:
    evidence_path = bundle_dir / "verification-evidence.json"
    if not evidence_path.exists():
        fail("confirmed bundle must include verification-evidence.json")
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"verification-evidence.json is unreadable: {exc}")
    if not isinstance(evidence, dict):
        fail("verification-evidence.json must contain a JSON object")

    missing = sorted(field for field in REQUIRED_VERIFICATION_FIELDS if field not in evidence)
    if missing:
        fail(f"verification-evidence.json is missing required fields: {missing}")
    if evidence.get("schema_version") != 1:
        fail("verification-evidence.json schema_version must be 1")

    finding_slug = str(evidence.get("finding_slug") or "").strip()
    if not finding_slug:
        fail("verification-evidence.json finding_slug must not be empty")
    if finding is not None:
        expected_slug = str(finding.get("slug") or "").strip()
        if expected_slug and finding_slug != expected_slug:
            fail(
                "verification-evidence.json finding_slug does not match findings.json: "
                f"expected {expected_slug}, got {finding_slug}"
            )

    status = str(evidence.get("verification_status") or "").strip()
    if status not in ALLOWED_VERIFICATION_STATUSES:
        fail(f"verification-evidence.json verification_status is invalid: {status or '<missing>'}")
    if status != "confirmed_in_docker":
        fail(
            "confirmed bundles under confirmed/ require verification_status=confirmed_in_docker; "
            f"got {status}"
        )

    if evidence.get("docker_required") is not True:
        fail("verification-evidence.json docker_required must be true for confirmed bundles")
    if evidence.get("severity_escalation_attempted") is not True:
        fail("verification-evidence.json severity_escalation_attempted must be true for confirmed bundles")

    for field in (
        "docker_image",
        "docker_command",
        "expected_observation",
        "observed_observation",
        "oracle_token",
        "severity_escalation_result",
    ):
        value = str(evidence.get(field) or "").strip()
        if not value:
            fail(f"verification-evidence.json {field} must not be empty")
        if value in PLACEHOLDER_VERIFICATION_VALUES:
            fail(f"verification-evidence.json {field} must not use placeholder text: {value}")

    validate_bundle_relative_file(evidence.get("poc_path"), bundle_dir, "poc_path")
    evidence_files = evidence.get("evidence_files")
    if not isinstance(evidence_files, list) or not evidence_files:
        fail("verification-evidence.json evidence_files must be a non-empty list")
    seen: set[str] = set()
    for index, item in enumerate(evidence_files, start=1):
        rel = validate_bundle_relative_file(item, bundle_dir, f"evidence_files[{index}]")
        if rel in seen:
            fail(f"verification-evidence.json evidence_files contains duplicate path: {rel}")
        seen.add(rel)
        validate_registered_replay_log_content(bundle_dir, rel)
    return evidence


def canonical_json_sha256(value: object) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_json_object(path: Path, label: str, *, code: str) -> dict[str, object]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"{label} is missing, unreadable, or invalid JSON: {exc}", code=code, path=path.name)
        return {}
    if not isinstance(data, dict):
        fail(f"{label} must contain one JSON object", code=code, path=path.name)
        return {}
    return data


def validate_docx_cvss(lines: list[str], language: str, declaration: dict) -> None:
    """Only the report's single risk assessment declares the official score."""
    heading = "漏洞危险性评估" if language == "zh-CN" else "Risk Assessment"
    text = section_text(lines, heading, ZH_HEADINGS if language == "zh-CN" else EN_HEADINGS)
    vectors = re.findall(
        r"^CVSS[ \t]+(3\.1|4\.0)[ \t]*(?:向量|Vector)[ \t]*[:：][ \t]*(.*)$",
        text, re.MULTILINE | re.IGNORECASE,
    )
    scores = re.findall(r"^(?:基础评分|Base Score)[ \t]*[:：][ \t]*(.*)$", text, re.MULTILINE | re.IGNORECASE)
    if (
        lines.count(heading) != 1 or len(vectors) != 1 or vectors[0][0] != declaration["version"]
        or vectors[0][1].strip() != declaration["vector"]
        or len(scores) != 1 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", scores[0].strip())
        or Decimal(scores[0]) != Decimal(str(declaration["score"]))
    ):
        fail("DOCX CVSS vector or base score differs from the validated review.", code="CVSS_SCORE_MISMATCH", path="report.cvss")


def validate_source_bound_validity_material(
    bundle_dir: Path,
    finding: dict[str, object] | None,
    evidence: dict[str, object],
    reviewer_index: dict[str, object] | None,
    docx_text_value: str,
    *,
    prose_lines: list[str],
    language: str,
) -> None:
    manifest_path = bundle_dir / "bundle-build-manifest.json"
    manifest = load_json_object(manifest_path, "bundle-build-manifest.json", code="SOURCE_BINDING_MISSING") if manifest_path.is_file() else {}
    source_bound = bool(manifest.get("source_binding_sha256")) or (bundle_dir / "validity-review.json").exists()
    if not source_bound:
        return
    for field in ("contract_sha256", "tested_ref", "source_binding_sha256"):
        if not str(manifest.get(field) or "").strip():
            fail(
                f"bundle-build-manifest.json is missing source-bound manifest field {field}",
                code="SOURCE_BINDING_MISSING",
                path=f"bundle-build-manifest.json.{field}",
                fix="Rebuild through build_confirmed_bundle.py with --repo-root after source-bound preflight.",
            )
    local_findings = bundle_dir / "findings.json"
    if not local_findings.is_file() or finding is None:
        fail(
            "source-bound bundle must contain one bundle-local findings.json",
            code="SOURCE_BINDING_MISSING",
            path="findings.json",
            fix="Render the selected finding into the staged bundle; do not rely only on shared workspace findings.",
        )
        return
    review_path = bundle_dir / "validity-review.json"
    payload = load_json_object(review_path, "validity-review.json", code="VALIDITY_VERDICT_NOT_PROMOTABLE")
    if payload.get("schema_version") != 1:
        fail("validity-review.json schema_version must be 1", code="VALIDITY_VERDICT_NOT_PROMOTABLE", path="validity-review.json.schema_version")
    if reviewer_index is None:
        fail(
            "source-bound bundle requires attachments/reviewer-evidence-index.json",
            code="SOURCE_BINDING_MISSING",
            path="attachments/reviewer-evidence-index.json",
        )
        reviewer_index = {}
    structured_fields = (
        "source_binding",
        "fixture_provenance",
        "impact_claims",
        "deployment_prerequisites",
        "validity_review",
    )
    for field in structured_fields:
        expected = payload.get(field)
        if expected is None:
            fail(f"validity-review.json is missing {field}", code="SOURCE_BINDING_MISSING", path=f"validity-review.json.{field}")
            continue
        for label, material in (
            ("findings.json", finding),
            ("verification-evidence.json", evidence),
            ("attachments/reviewer-evidence-index.json", reviewer_index),
        ):
            if material.get(field) != expected:
                issue_code = "SOURCE_REF_MISMATCH" if field == "source_binding" else "VALIDITY_VERDICT_NOT_PROMOTABLE"
                fail(
                    f"{field} differs between validity-review.json and {label}",
                    code=issue_code,
                    path=f"{label}.{field}",
                    fix="Regenerate all reviewer-facing structures from the same source-bound contract decision.",
                )
    source_binding = payload.get("source_binding")
    if not isinstance(source_binding, dict):
        fail("validity-review.json source_binding must be an object", code="SOURCE_BINDING_MISSING", path="validity-review.json.source_binding")
        return
    if canonical_json_sha256(source_binding) != str(manifest.get("source_binding_sha256") or ""):
        fail(
            "bundle source binding hash does not match bundle-build-manifest.json",
            code="SOURCE_REF_MISMATCH",
            path="bundle-build-manifest.json.source_binding_sha256",
            fix="Discard the staged output and rebuild from the validated contract.",
        )
    if str(source_binding.get("tested_ref") or "") != str(manifest.get("tested_ref") or ""):
        fail("tested ref differs between source binding and build manifest", code="SOURCE_REF_MISMATCH", path="bundle-build-manifest.json.tested_ref")
    review = payload.get("validity_review")
    if not isinstance(review, dict):
        fail("validity_review must be an object", code="VALIDITY_VERDICT_NOT_PROMOTABLE", path="validity-review.json.validity_review")
        return
    verdict = str(review.get("validity_verdict") or "")
    if verdict not in {"confirmed", "conditionally_confirmed"}:
        fail(
            f"validity verdict is not promotable: {verdict or '<missing>'}",
            code="VALIDITY_VERDICT_NOT_PROMOTABLE",
            path="validity-review.json.validity_review.validity_verdict",
        )
    final_class = str(review.get("final_bug_class") or "").strip()
    final_severity = str(review.get("final_severity") or "").strip()
    finding_class = str(finding.get("bug_class") or finding.get("vuln_type") or "").strip()
    finding_severity = severity_en_from_any(finding.get("severity") or finding.get("severity_cn"))
    if not final_class or finding_class != final_class:
        fail("final bug class differs between validity review and findings.json", code="BUG_CLASS_EVIDENCE_MISMATCH", path="findings.json")
    if not final_severity or finding_severity != final_severity:
        fail("final severity differs between validity review and findings.json", code="SEVERITY_EVIDENCE_MISMATCH", path="findings.json")
    if finding.get("cwe") != review.get("final_cwe"):
        fail("final CWE differs between validity review and findings.json", code="BUG_CLASS_EVIDENCE_MISMATCH", path="findings.json.cwe")
    review_cvss = review.get("cvss")
    finding_cvss = finding.get("cvss")
    if "cvss" in review:
        try:
            validate_cvss_base(review_cvss, require_version=True)
        except CVSSValidationError as exc:
            fail(str(exc), code=exc.code, path="validity-review.json.validity_review.cvss")
        else:
            validate_docx_cvss(prose_lines, language, review_cvss)
    if isinstance(review_cvss, dict):
        if not isinstance(finding_cvss, dict):
            fail("validity review CVSS is missing from findings.json", code="SEVERITY_EVIDENCE_MISMATCH", path="findings.json.cvss")
        else:
            try:
                score_matches = float(finding_cvss.get("score")) == float(review_cvss.get("score"))
            except (TypeError, ValueError):
                score_matches = False
            if (
                finding_cvss.get("version") != review_cvss.get("version")
                or finding_cvss.get("vector") != review_cvss.get("vector")
                or not score_matches
            ):
                fail("CVSS differs between validity review and findings.json", code="SEVERITY_EVIDENCE_MISMATCH", path="findings.json.cvss")
    elif isinstance(finding_cvss, dict) and any(finding_cvss.get(key) for key in ("version", "vector", "score")):
        fail("findings.json claims CVSS absent from validity review", code="SEVERITY_EVIDENCE_MISMATCH", path="findings.json.cvss")
    supported_ids = {str(item) for item in review.get("supported_impact_claim_ids", [])} if isinstance(review.get("supported_impact_claim_ids"), list) else set()
    claims = payload.get("impact_claims") if isinstance(payload.get("impact_claims"), list) else []
    claim_map = {str(item.get("id")): item for item in claims if isinstance(item, dict)}
    if not supported_ids or any(item not in claim_map for item in supported_ids):
        fail("validity review cites unsupported impact claim ids", code="IMPACT_CLAIM_UNSUPPORTED", path="validity-review.json.validity_review.supported_impact_claim_ids")
    prerequisites = payload.get("deployment_prerequisites") if isinstance(payload.get("deployment_prerequisites"), list) else []
    prerequisite_map = {str(item.get("id")): item for item in prerequisites if isinstance(item, dict)}
    prerequisite_ids = {str(item) for item in review.get("deployment_prerequisite_ids", [])} if isinstance(review.get("deployment_prerequisite_ids"), list) else set()
    if verdict == "conditionally_confirmed" and not prerequisite_ids:
        fail("conditional validity omits deployment prerequisites", code="DEPLOYMENT_PREREQUISITE_OMITTED", path="validity-review.json.validity_review.deployment_prerequisite_ids")
    if any(item not in prerequisite_map for item in prerequisite_ids):
        fail("validity review cites unknown deployment prerequisites", code="DEPLOYMENT_PREREQUISITE_OMITTED", path="validity-review.json.validity_review.deployment_prerequisite_ids")

    required_docx_values = [verdict, str(review.get("classification_decision") or ""), final_class, final_severity, str(review.get("rationale") or "")]
    required_docx_values.extend(str(claim_map[item].get("statement") or "") for item in supported_ids if item in claim_map)
    required_docx_values.extend(str(prerequisite_map[item].get("description") or "") for item in prerequisite_ids if item in prerequisite_map)
    required_docx_values.extend(str(item) for item in review.get("stronger_impacts_not_claimed", []) if str(item).strip())
    missing_docx = [value for value in required_docx_values if value and value not in docx_text_value]
    if missing_docx:
        issue_code = "DEPLOYMENT_PREREQUISITE_OMITTED" if any(value == str(prerequisite_map[item].get("description") or "") for value in missing_docx for item in prerequisite_ids if item in prerequisite_map) else "VALIDITY_VERDICT_NOT_PROMOTABLE"
        fail(
            "DOCX omits final validity/classification/severity/condition material: " + "; ".join(missing_docx[:3]),
            code=issue_code,
            path="report docx",
            fix="Render the source-bound validity decision and all conditional prerequisites into the report.",
        )


def validate_attachment_note(note_path: Path, language: str) -> None:
    text = note_path.read_text(encoding="utf-8")
    if language == "zh-CN":
        if "附件目录说明" not in text:
            fail("attachment note is missing the expected Chinese title")
        if "说明：" in text:
            fail("attachment note must not contain a standalone 说明 field")
        if "- 原始路径：" not in text or "- 用途：" not in text:
            fail("Chinese attachment note must contain 原始路径 and 用途 fields")
    else:
        if "Attachment Index" not in text:
            fail("attachment note is missing the expected English title")
        if "Note:" in text or "- Note:" in text:
            fail("English attachment note must not contain a standalone Note field")
        if "- Original Path:" not in text or "- Purpose:" not in text:
            fail("English attachment note must contain Original Path and Purpose fields")
    validate_no_absolute_paths(text)
    validate_relative_attachment_refs(text, note_path.parent)


def warn_attachment_hygiene(bundle_dir: Path, texts: list[str], evidence: dict[str, object]) -> None:
    refs: set[str] = set()
    for text in texts:
        refs.update(re.findall(r"attachments/[^\s`)>]+", text))
    evidence_files = evidence.get("evidence_files")
    if isinstance(evidence_files, list):
        refs.update(str(item).strip() for item in evidence_files if str(item).strip().startswith("attachments/"))
    poc_path = str(evidence.get("poc_path") or "").strip()
    if poc_path.startswith("attachments/"):
        refs.add(poc_path)

    nested_refs = sorted(ref for ref in refs if re.search(r"attachments/(?:[^/]+/)*security-research-\d{8}-\d{6}", ref))
    if nested_refs:
        warn(
            "nested workspace attachment paths detected; prefer stable bundle-local attachments/<short-name> paths: "
            + ", ".join(nested_refs[:5])
        )

    attachments_dir = bundle_dir / "attachments"
    basename_map: dict[str, list[str]] = {}
    if attachments_dir.exists():
        for path in attachments_dir.rglob("*"):
            if path.is_file():
                rel = path.relative_to(bundle_dir).as_posix()
                basename_map.setdefault(path.name, []).append(rel)
    duplicate_names = {
        name: sorted(paths)
        for name, paths in basename_map.items()
        if len(paths) > 1
    }
    if duplicate_names:
        preview = "; ".join(f"{name}: {', '.join(paths[:3])}" for name, paths in sorted(duplicate_names.items())[:5])
        warn(f"duplicate attachment basenames detected; consider deduping flat/nested evidence copies: {preview}")


def validate_reproduction_supplement(supplement_path: Path, language: str) -> str:
    text = supplement_path.read_text(encoding="utf-8")
    if supplement_path.name in GENERIC_SUPPLEMENT_FILENAMES:
        fail(f"generic reproduction supplement filename is not allowed: {supplement_path.name}")
    if language == "zh-CN":
        required_markers = ["补充复现说明", "关键成功证据", "结论"]
    else:
        required_markers = ["Reproduction Supplement", "Key Success Evidence", "Conclusion"]
    missing = [marker for marker in required_markers if marker not in text]
    if missing:
        fail(f"reproduction supplement is missing required sections: {missing}")
    validate_no_absolute_paths(text)
    validate_relative_attachment_refs(text, supplement_path.parent)
    validate_language_consistency(
        text,
        f"reproduction supplement {supplement_path.name}",
        language,
        expected_markers=ZH_SUPPLEMENT_MARKERS if language == "zh-CN" else EN_SUPPLEMENT_MARKERS,
        opposite_markers=EN_SUPPLEMENT_MARKERS if language == "zh-CN" else ZH_SUPPLEMENT_MARKERS,
    )
    return text


def validate_relative_attachment_refs(text: str, bundle_dir: Path | None = None) -> None:
    for match in re.findall(r"attachments/[^\s`)>]+", text):
        if match.startswith("/"):
            fail(f"attachment reference must be bundle-relative, got: {match}")
        if bundle_dir is not None:
            resolved = (bundle_dir / match).resolve()
            if not resolved.exists():
                fail(f"attachment reference does not exist inside bundle: {match}")


def validate_recording_step_labels(script_path: Path, text: str) -> None:
    for pattern in RECORDING_ZERO_STEP_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(
                f"bundle root recording script must not use 0/N step labels: "
                f"{script_path.name} contains {match.group(0)!r}. Use [代码]/[Code], [证据]/[Evidence], "
                "or another non-numeric label for non-reproduction sections."
            )


def shell_syntax_command(script_path: Path) -> list[str]:
    first_line = ""
    try:
        first_line = script_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
    except IndexError:
        first_line = ""
    lowered = first_line.lower()
    if "bash" in lowered and shutil.which("bash"):
        return ["bash", "-n", str(script_path)]
    if re.search(r"\b(?:sh|dash)\b", lowered) and shutil.which("sh"):
        return ["sh", "-n", str(script_path)]
    if "zsh" in lowered and shutil.which("zsh"):
        return ["zsh", "-n", str(script_path)]
    if shutil.which("bash"):
        return ["bash", "-n", str(script_path)]
    if shutil.which("sh"):
        return ["sh", "-n", str(script_path)]
    fail("cannot perform shell syntax check because neither bash nor sh is available")


def validate_shell_syntax(script_path: Path) -> None:
    command = shell_syntax_command(script_path)
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        fail(f"shell syntax check failed for {script_path.name}: {output}")


def line_prints_final_confirmation(line: str) -> bool:
    if not any(pattern.search(line) for pattern in SHELL_CONFIRMATION_PHRASE_PATTERNS):
        return False
    return any(pattern.search(line) for pattern in SHELL_CONFIRMATION_PRINT_PATTERNS)


def has_preceding_success_oracle(lines: list[str], index: int) -> bool:
    window = "\n".join(lines[max(0, index - 80): index + 1])
    return any(pattern.search(window) for pattern in SHELL_SUCCESS_ORACLE_PATTERNS)


def logical_shell_lines(text: str) -> list[str]:
    logical: list[str] = []
    current = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if current:
            current = f"{current} {stripped}"
        else:
            current = stripped
        if current.endswith("\\"):
            current = current[:-1].rstrip()
            continue
        logical.append(current)
        current = ""
    if current:
        logical.append(current)
    return logical


def shell_code_lines(text: str) -> list[str]:
    lines: list[str] = []
    heredoc_delimiter = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if heredoc_delimiter:
            if stripped == heredoc_delimiter:
                heredoc_delimiter = ""
            continue
        lines.append(raw)
        match = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", raw)
        if match:
            heredoc_delimiter = match.group(1)
    return lines


def collect_shell_function_definitions(text: str) -> set[str]:
    functions: set[str] = set()
    for line in shell_code_lines(text):
        for pattern in SHELL_FUNCTION_DEFINITION_PATTERNS:
            match = pattern.match(line)
            if match:
                functions.add(match.group(1))
                break
    return functions


def strip_shell_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
            continue
        if char == '"' and not in_single:
            in_double = not in_double
            continue
        if char == "#" and not in_single and not in_double:
            return line[:index]
    return line


def function_definition_remainder(line: str) -> str:
    for pattern in SHELL_FUNCTION_DEFINITION_PATTERNS:
        match = pattern.match(line)
        if match:
            return line[match.end():].strip()
    return line


def shell_command_name_from_segment(segment: str) -> str:
    text = segment.strip()
    if not text:
        return ""
    if text.startswith("("):
        text = text[1:].lstrip()
    while True:
        changed = False
        for word in SHELL_COMMAND_PREFIX_WORDS:
            if text == word or text.startswith(f"{word} "):
                text = text[len(word):].lstrip()
                changed = True
                break
        if changed:
            continue
        assignment_match = SHELL_ASSIGNMENT_PREFIX_PATTERN.match(text)
        if assignment_match:
            text = text[assignment_match.end():].lstrip()
            continue
        break
    match = SHELL_SIMPLE_COMMAND_PATTERN.match(text)
    return match.group(1) if match else ""


def shell_command_names_from_line(line: str) -> list[str]:
    stripped = strip_shell_inline_comment(line).strip()
    if not stripped or stripped.startswith("#"):
        return []
    stripped = function_definition_remainder(stripped)
    if not stripped:
        return []
    if stripped in {"}", ";;"} or stripped.endswith(")") and not stripped.startswith(("(", "$(")):
        return []
    commands: list[str] = []
    for segment in re.split(r"\s*(?:&&|\|\||[;|])\s*", stripped):
        name = shell_command_name_from_segment(segment)
        if name:
            commands.append(name)
    commands.extend(match.group(1) for match in SHELL_COMMAND_SUBSTITUTION_PATTERN.finditer(stripped))
    return commands


def is_likely_local_helper_command(name: str) -> bool:
    if not name or name in SHELL_COMMAND_ALLOWLIST:
        return False
    return bool(LOCAL_HELPER_CALL_NAME_PATTERN.match(name))


def is_root_script_proof_step_command(name: str) -> bool:
    return name in ROOT_SCRIPT_PROOF_STEP_COMMANDS or name.startswith(ROOT_SCRIPT_PROOF_STEP_PREFIXES)


def extract_shell_function_body(text: str, function_name: str) -> list[str]:
    body: list[str] = []
    collecting = False
    for line in shell_code_lines(text):
        if not collecting:
            for pattern in SHELL_FUNCTION_DEFINITION_PATTERNS:
                match = pattern.match(line)
                if match and match.group(1) == function_name:
                    collecting = True
                    remainder = line[match.end():].strip()
                    if remainder:
                        body.append(remainder)
                    break
            continue
        if line.strip() == "}":
            break
        body.append(line)
    return body


def validate_root_script_helper_closure(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    defined_helpers = collect_shell_function_definitions(text)
    missing: list[str] = []
    for line in shell_code_lines(text):
        for name in shell_command_names_from_line(line):
            if not is_likely_local_helper_command(name):
                continue
            if name in defined_helpers:
                continue
            if name not in missing:
                missing.append(name)
    if missing:
        fail(
            f"{rel} calls local helper(s) that are not defined in the same root script: "
            f"{', '.join(sorted(missing))}. Bundle-root replay scripts must be helper-closed."
        )


def line_softens_success_oracle_failure(line: str) -> bool:
    if not SHELL_FAIL_OPEN_ORACLE_COMMAND_PATTERN.search(line):
        return False
    if not SHELL_FAIL_OPEN_SOFTENER_PATTERN.search(line):
        return False
    return not SHELL_FAIL_CLOSED_SOFTENER_PATTERN.search(line)


def validate_fail_open_success_oracles(script_path: Path, text: str) -> None:
    lines = logical_shell_lines(text)
    confirmation_indexes = [
        index for index, line in enumerate(lines)
        if line_prints_final_confirmation(line)
    ]
    for confirmation_index in confirmation_indexes:
        for index, line in enumerate(lines[: confirmation_index + 1]):
            if not line_softens_success_oracle_failure(line):
                continue
            preview = line if len(line) <= 180 else line[:177] + "..."
            fail(
                f"{script_path.name} softens a success-oracle failure before final confirmation: {preview!r}. "
                "Do not use `|| echo`, `|| printf`, or `|| true` for grep/jq/curl/docker-log success checks "
                "before printing VULNERABILITY CONFIRMED, ATTACK SUCCESS, 漏洞已确认, or 攻击成功; fail closed with exit 1."
            )


def validate_shell_success_oracles(script_path: Path, text: str) -> None:
    validate_fail_open_success_oracles(script_path, text)
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line_prints_final_confirmation(line):
            continue
        if has_preceding_success_oracle(lines, index):
            continue
        fail(
            f"{script_path.relative_to(script_path.parent)} prints a final vulnerability confirmation without a "
            "nearby or preceding concrete success oracle. Add a jq -e/grep -q/test/if/case/status/JSON/content "
            "assertion before printing VULNERABILITY CONFIRMED, ATTACK SUCCESS, 漏洞已确认, or 攻击成功."
        )


def line_has_programmatic_success_marker_check(line: str) -> bool:
    if line_is_display_only_shell(line):
        return False
    return any(pattern.search(line) for pattern in ROOT_SCRIPT_PROGRAMMATIC_SUCCESS_CHECK_PATTERNS)


def function_body_has_programmatic_success_marker_check(text: str, function_name: str) -> bool:
    return any(
        line_has_programmatic_success_marker_check(line)
        for line in extract_shell_function_body(text, function_name)
    )


def shell_lines_with_function_scope(text: str) -> list[tuple[str, str]]:
    scoped: list[tuple[str, str]] = []
    current_function = ""
    for line in shell_code_lines(text):
        started_function = ""
        for pattern in SHELL_FUNCTION_DEFINITION_PATTERNS:
            match = pattern.match(line)
            if match:
                started_function = match.group(1)
                break
        if started_function:
            current_function = started_function
            scoped.append((line, current_function))
            continue
        scoped.append((line, current_function))
        if current_function and line.strip() == "}":
            current_function = ""
    return scoped


def has_preceding_static_success_marker_check(
    text: str,
    scoped_lines: list[tuple[str, str]],
    index: int,
) -> bool:
    confirmation_scope = scoped_lines[index][1]
    for line, scope in scoped_lines[: index + 1]:
        if scope != confirmation_scope:
            continue
        if line_has_programmatic_success_marker_check(line):
            return True
        if line_is_display_only_shell(line):
            continue
        for match in ROOT_SCRIPT_SUCCESS_HELPER_CALL_PATTERN.finditer(line):
            helper_name = match.group(0)
            if function_body_has_programmatic_success_marker_check(text, helper_name):
                return True
    return False


def validate_root_script_static_success_marker(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    validate_root_script_oracle_sources(script_path, bundle_dir, text)
    scoped_lines = shell_lines_with_function_scope(text)
    for index, (line, _scope) in enumerate(scoped_lines):
        if not line_prints_final_confirmation(line):
            continue
        if has_preceding_static_success_marker_check(text, scoped_lines, index):
            continue
        fail(
            f"{rel} prints final confirmation without a preceding programmatic success-marker check. "
            "Use grep -q/grep -Fq/jq -e/test/case or a closed verify_success_marker-style helper before "
            "printing VULNERABILITY CONFIRMED, ATTACK SUCCESS, 漏洞已确认, or 攻击成功."
        )


DIRECT_IMPACT_LOG_WRITE_PATTERN = re.compile(
    r"\blog_line\b"
    r"|(?:>>?|\btee\b[^\n]*)\s*['\"]?(?:\$\{?REPLAY_LOG\}?|[^\s'\"]*replay-(?:runtime-)?output\.log)"
)
REPLAY_LOG_REFERENCE_PATTERN = re.compile(
    r"\$\{?REPLAY_LOG\}?(?![A-Za-z0-9_])|replay-runtime-output\.log"
)
HISTORY_LOG_READ_OR_CHECK_PATTERN = re.compile(
    r"\b(?:grep|egrep|fgrep|rg|awk|sed|jq|cat|head|tail|cp|tee|diff|cmp|test|python3?|perl|ruby|node|sh|bash)\b"
    r"|run_logged_command|\[\s|\[\[|\bcase\b|>>?|<"
)


def _is_pure_display_shell_line(line: str) -> bool:
    stripped = strip_shell_inline_comment(line).strip()
    if not line_is_display_only_shell(stripped):
        return False
    without_stderr = re.sub(r"(?:\s+2?>&2|\s+>&2)\s*$", "", stripped)
    in_single = False
    in_double = False
    escaped = False
    for char in without_stderr:
        if escaped:
            escaped = False
            continue
        if char == "\\" and not in_single:
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
            continue
        if char == '"' and not in_single:
            in_double = not in_double
            continue
        if not in_single and not in_double and char in ";|&><":
            return False
    return True


def _function_code_lines(text: str, function_name: str) -> list[str]:
    return [
        stripped
        for line in extract_shell_function_body(text, function_name)
        for stripped in (strip_shell_inline_comment(line).strip(),)
        if stripped
    ]


def validate_root_script_oracle_sources(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    direct_code = "\n".join(_function_code_lines(text, "record_direct_impact_marker"))
    if DIRECT_IMPACT_LOG_WRITE_PATTERN.search(direct_code):
        fail(
            f"{rel}: replay success must come from observed command output, not display text or an appended impact label",
            code="REPLAY_ORACLE_SELF_ATTESTED",
        )
    metadata_log_writers = (
        "highlight_success",
        "run_logged_command",
        "print_target_identity",
        "init_replay_log",
        "show_original_input",
    )
    writes_mixed_display_log = any(
        DIRECT_IMPACT_LOG_WRITE_PATTERN.search("\n".join(_function_code_lines(text, fn)))
        for fn in metadata_log_writers
    )
    oracle_helpers = {"verify_success_marker"} | {
        fn for fn in collect_shell_function_definitions(text)
        if ROOT_SCRIPT_SUCCESS_HELPER_CALL_PATTERN.fullmatch(fn)
    }
    if writes_mixed_display_log:
        for line, scope in shell_lines_with_function_scope(text):
            stripped = strip_shell_inline_comment(line).strip()
            if _is_pure_display_shell_line(stripped) or re.match(r"^log_line\b", stripped):
                continue
            checks_output = line_has_programmatic_success_marker_check(stripped) or re.search(
                r"\b(?:grep|egrep|fgrep|rg)\b", stripped
            )
            if (scope in oracle_helpers or checks_output) and REPLAY_LOG_REFERENCE_PATTERN.search(stripped):
                fail(
                    f"{rel}: replay success must come from observed command output, not display text or an appended impact label",
                    code="REPLAY_ORACLE_SELF_ATTESTED",
                )
    history_log_vars: set[str] = set()
    code_lines = [
        stripped
        for raw in shell_code_lines(text)
        for stripped in (strip_shell_inline_comment(raw).strip(),)
        if stripped
    ]
    for stripped in code_lines:
        if "replay-output.log" not in stripped:
            continue
        assign = re.match(r"^(?:(?:local|readonly|export)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", stripped)
        if assign and "replay-output.log" in assign.group(2):
            var_name = assign.group(1)
            if var_name == "REPLAY_LOG":
                fail(f"{rel}: historical transcripts cannot satisfy a current replay oracle",
                     code="REPLAY_ORACLE_HISTORY_FORBIDDEN")
            history_log_vars.add(var_name)
        if _is_pure_display_shell_line(stripped):
            continue
        if (
            line_has_programmatic_success_marker_check(stripped)
            or HISTORY_LOG_READ_OR_CHECK_PATTERN.search(stripped)
            or re.search(r"\bREPLAY_LOG\s*=", stripped)
        ):
            fail(f"{rel}: historical transcripts cannot satisfy a current replay oracle",
                 code="REPLAY_ORACLE_HISTORY_FORBIDDEN")
    if history_log_vars:
        var_pattern = re.compile(
            r"\$\{?(?:" + "|".join(re.escape(name) for name in sorted(history_log_vars)) + r")\}?(?![A-Za-z0-9_])"
        )
        for stripped in code_lines:
            if _is_pure_display_shell_line(stripped) or not var_pattern.search(stripped):
                continue
            if line_has_programmatic_success_marker_check(stripped) or HISTORY_LOG_READ_OR_CHECK_PATTERN.search(stripped):
                fail(f"{rel}: historical transcripts cannot satisfy a current replay oracle",
                     code="REPLAY_ORACLE_HISTORY_FORBIDDEN")


def resolve_script_parent_traversal_token(script_path: Path, bundle_dir: Path, token: str) -> Path:
    cleaned = token.strip().strip("'\"`);,")
    base = script_path.parent
    suffix = cleaned
    var_bases = {
        "$SCRIPT_DIR/": script_path.parent,
        "${SCRIPT_DIR}/": script_path.parent,
        "$BUNDLE_ROOT/": bundle_dir,
        "${BUNDLE_ROOT}/": bundle_dir,
        "$ATTACH_DIR/": bundle_dir / "attachments",
        "${ATTACH_DIR}/": bundle_dir / "attachments",
        "$PWD/": script_path.parent,
        "${PWD}/": script_path.parent,
    }
    for prefix, candidate_base in var_bases.items():
        if cleaned.startswith(prefix):
            base = candidate_base
            suffix = cleaned[len(prefix):]
            break
    return (base / suffix).resolve()


def line_is_display_only_shell(line: str) -> bool:
    stripped = line.strip()
    return bool(
        re.match(r"^(?:echo|printf|highlight_success|highlight_danger|highlight_note|focus_line|print_banner)\b", stripped)
    )


def line_can_depend_on_filesystem_path(line: str) -> bool:
    stripped = line.strip()
    if re.search(r"\b(?:cd|pushd|source|mkdir|cp|mv|rsync|tar|chmod|chown|ln|test|find)\b", stripped):
        return True
    if re.search(r"\b(?:bash|sh|zsh|python3?|node|ruby|php)\s+", stripped):
        return True
    if re.search(r"\bdocker\b.*(?:-v|--volume|--mount)", stripped):
        return True
    if re.search(r"\b(?:BUNDLE_ROOT|REPO_ROOT|PROJECT_ROOT|SOURCE_ROOT|TARGET_ROOT|WORKSPACE_ROOT)\s*=", stripped):
        return True
    return False


def validate_script_bundle_portability(script_path: Path, bundle_dir: Path, text: str) -> None:
    bundle_root = bundle_dir.resolve()
    validate_no_non_standalone_paths(text, f"shell script {script_path.relative_to(bundle_dir).as_posix()}")
    for line in logical_shell_lines(text):
        if line_is_display_only_shell(line):
            continue
        if not line_can_depend_on_filesystem_path(line):
            continue
        for match in SCRIPT_PARENT_TRAVERSAL_PATTERN.finditer(line):
            token = match.group("token")
            if not token:
                continue
            resolved = resolve_script_parent_traversal_token(script_path, bundle_dir, token)
            try:
                resolved.relative_to(bundle_root)
            except ValueError:
                rel = script_path.relative_to(bundle_dir).as_posix()
                fail(
                    f"{rel} depends on a parent path outside the confirmed bundle: {token}. "
                    "Final bundle scripts must use SCRIPT_DIR, BUNDLE_ROOT, or ATTACH_DIR paths that stay within the bundle."
                )

    for line in logical_shell_lines(text):
        if line_is_display_only_shell(line):
            continue
        if not PACKAGE_MANAGER_INSTALL_PATTERN.search(line):
            continue
        if INSTALL_LIFECYCLE_SAFE_PATTERN.search(line):
            continue
        rel = script_path.relative_to(bundle_dir).as_posix()
        warn(
            f"{rel} runs a package manager install command without --ignore-scripts, offline/local fixture flags, "
            "or an obvious vendored dependency path; document why network/lifecycle-script noise is unavoidable"
        )


def validate_root_script_bundle_contract(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    if not ROOT_SCRIPT_LOCATOR_PATTERN.search(text):
        fail(
            f"{rel} must derive its bundle root from the script path with SCRIPT_DIR, BUNDLE_ROOT, "
            "or an equivalent dirname \"$0\" locator"
        )
    if re.search(r"\b(?:REPO_ROOT|PROJECT_ROOT|SOURCE_ROOT|WORKSPACE_ROOT)\s*=", text):
        fail(
            f"{rel} defines a parent/source workspace root. Reviewer replay helpers must stay inside "
            "the delivered bundle root."
        )
    validate_root_script_static_artifact_paths(script_path, bundle_dir, text)


def strip_shell_wrapping(value: str) -> str:
    text = str(value or "").strip().strip("'\"")
    if text.startswith("./"):
        text = text[2:]
    return text


def path_uses_bundle_variable(value: str) -> bool:
    return "$" in value or value.startswith(("attachments/", "./attachments/"))


def attachment_artifact_candidates(bundle_dir: Path, name: str) -> list[Path]:
    attachments_dir = bundle_dir / "attachments"
    if not attachments_dir.exists():
        return []
    return sorted(path for path in attachments_dir.rglob(name) if path.is_file())


def validate_static_artifact_reference(script_path: Path, bundle_dir: Path, raw_path: str, label: str) -> None:
    token = strip_shell_wrapping(raw_path)
    if not token or path_uses_bundle_variable(token):
        return
    if token.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", token):
        return
    path = PurePosixPath(token)
    if ".." in path.parts:
        return
    if (bundle_dir / token).exists():
        return
    candidates = attachment_artifact_candidates(bundle_dir, path.name)
    if candidates:
        rel = script_path.relative_to(bundle_dir).as_posix()
        locations = ", ".join(candidate.relative_to(bundle_dir).as_posix() for candidate in candidates[:3])
        fail(
            f"{rel} references root-relative {label} path {token!r}, but the bundled artifact lives under "
            f"attachments/ ({locations}). Use ATTACH_DIR/BUNDLE_ROOT or run in the owning attachment directory."
        )


def static_artifact_paths_from_shell_line(line: str) -> list[tuple[str, str]]:
    paths: list[tuple[str, str]] = []
    expanded_lines = [line]
    try:
        tokens = shlex.split(line, comments=False, posix=True)
    except ValueError:
        tokens = []
    for token in tokens:
        if re.search(r"\b(?:docker|python3?|node|bash|sh|php|ruby)\b", token):
            expanded_lines.append(token)
    for pattern in ROOT_ARTIFACT_REFERENCE_PATTERNS:
        for haystack in expanded_lines:
            for match in pattern.finditer(haystack):
                if "file" in match.groupdict() and match.group("file"):
                    paths.append(("PoC/helper", match.group("file")))
                else:
                    raw = match.groupdict().get("path", "")
                    if raw:
                        label = "Compose" if "compose" in pattern.pattern else "Dockerfile"
                        paths.append((label, raw))
    return paths


def validate_root_script_static_artifact_paths(script_path: Path, bundle_dir: Path, text: str) -> None:
    requires_external_replay_source = load_renderer_module().requires_external_replay_source
    for line in logical_shell_lines("\n".join(shell_code_lines(text))):
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            words = []
        if words[:1] == ["run_logged_command"] and len(words) >= 2:
            command = words[1]
            if line.strip()[len("run_logged_command"):].lstrip().startswith('"'):
                command = command.replace(r"\$", "$")
        else:
            command = line
        if requires_external_replay_source(command):
            fail("REPLAY_PROVISIONING_UNSUPPORTED: deliver the source inside the bundle instead of requiring SOURCE_DIR", code="REPLAY_PROVISIONING_UNSUPPORTED")
    for line in logical_shell_lines(text):
        if not ("docker" in line or "compose" in line or "python" in line or "node" in line or "bash" in line or "sh" in line):
            continue
        for label, raw_path in static_artifact_paths_from_shell_line(line):
            validate_static_artifact_reference(script_path, bundle_dir, raw_path, label)
        for tokens in replay_compose_commands(line):
            validate_replay_compose_inputs(bundle_dir, tokens)


def replay_compose_commands(line: str) -> list[list[str]]:
    try:
        tokens = shlex.split(line, comments=True)
    except ValueError:
        return []
    if tokens and tokens[0] == "run_logged_command" and len(tokens) in {2, 3}:
        return replay_compose_commands(tokens[1])
    if tokens[:2] == ["docker", "compose"]:
        return [tokens[2:]]
    if tokens[:1] == ["docker-compose"]:
        return [tokens[1:]]
    return []


def qualify_literal_replay_command(bundle_dir: Path, command: str, *, generated: bool = False,
                                   runtime: dict | None = None) -> int:
    # This is a positive lexical grammar, not a shell-keyword deny list. Quotes
    # may group literal words, but expansion, operators and continuations cannot.
    word = r"[A-Za-z0-9_./:@=,+% -]+"
    atom = rf"(?:[A-Za-z0-9_./:@=,+%-]+|'{word}'|\"{word}\")"
    if not re.fullmatch(rf"[ \t]*{atom}(?:[ \t]+{atom})*[ \t]*", command):
        fail("REPLAY_PROVISIONING_UNSUPPORTED: expected a single literal Compose command without shell expansion or operators", code="REPLAY_PROVISIONING_UNSUPPORTED")
        return 0
    tokens = shlex.split(command)
    if tokens[:2] == ["docker", "compose"]:
        tokens = tokens[2:]
    elif tokens[:1] == ["docker-compose"]:
        tokens = tokens[1:]
    else:
        fail("REPLAY_PROVISIONING_UNSUPPORTED: only direct literal Compose commands qualify", code="REPLAY_PROVISIONING_UNSUPPORTED")
        return 0
    if generated:
        # The byte-matched helper owns its project name and removes declared -p.
        normalized = shlex.split(load_renderer_module().replay_project_command(command))
        tokens = normalized[2:] if normalized[:2] == ["docker", "compose"] else normalized[1:]
    index = 0
    while index < len(tokens) and tokens[index].startswith("-"):
        index += 2 if tokens[index] in {"-f", "--file", "-p", "--project-name"} else 1
    verb = tokens[index] if index < len(tokens) else ""
    if verb not in {"up", "run", "build", "pull", "down", "ps", "logs", "config", "version", "exec"}:
        fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose action", code="REPLAY_PROVISIONING_UNSUPPORTED")
        return 0
    if generated and verb == "up" and any(arg in {"-d", "--detach", "--wait"} for arg in tokens[index + 1:]):
        # The byte-matched renderer inserts its own bounded readiness timeout.
        # Check its health prerequisite without allowing user-supplied expansion.
        tokens = tokens[:index + 1] + ["--wait"] + tokens[index + 1:]
    if generated and verb == "run":
        # Match the renderer's explicit rebuild, not a similarly named service argument.
        compose_run_flags = load_renderer_module().compose_run_flags
        _, _, run_flags = compose_run_flags(tokens[index + 1:])
        if "--no-build" in run_flags or any(flag.startswith("--build=") for flag in run_flags):
            fail("REPLAY_PROVISIONING_UNPINNED: build-backed startup must explicitly use --build instead of disabling build", code="REPLAY_PROVISIONING_UNPINNED")
        elif "--build" not in run_flags:
            tokens = tokens[:index + 1] + ["--build"] + tokens[index + 1:]
    validate_replay_compose_inputs(bundle_dir, tokens, require_standalone=True, runtime=runtime, owned_project=generated)
    return int(verb in {"up", "run", "build"})


def validate_standalone_replay_inputs(bundle_dir: Path) -> None:
    """Qualify a finite script/input subset; never attest execution or offline supply."""
    finding = None
    findings_path = bundle_dir / "findings.json"
    if findings_path.exists():
        replay_input_path(bundle_dir, bundle_dir, "findings.json")
        try:
            payload = json.loads(findings_path.read_text(encoding="utf-8"))
            rows = payload.get("findings") if isinstance(payload, dict) else None
            if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
                raise ValueError("expected one bundle-local finding")
            finding = rows[0]
        except (OSError, ValueError) as exc:
            fail(f"REPLAY_PROVISIONING_UNSUPPORTED: cannot reconstruct generated helper: {exc}", code="REPLAY_PROVISIONING_UNSUPPORTED")
            return
    commands = 0
    for script in sorted(bundle_dir.glob("*.sh")):
        runtime: dict = {}
        replay_input_path(bundle_dir, bundle_dir, script.name)
        try:
            text = script.read_bytes().decode("utf-8")
        except (OSError, UnicodeError) as exc:
            fail(f"REPLAY_PROVISIONING_UNSUPPORTED: unreadable helper: {exc}", code="REPLAY_PROVISIONING_UNSUPPORTED")
            continue
        artifacts = finding.get("bundle_root_artifacts", []) if finding else []
        matches = [item for item in artifacts if isinstance(item, dict) and item.get("output_name") == script.name] if isinstance(artifacts, list) else []
        artifact = matches[0] if len(matches) == 1 else None
        if artifact and (artifact.get("generator") in {"reviewer-recording-shell", "recording-shell"} or not artifact.get("path")):
            renderer = load_renderer_module()
            build_generated_recording_shell, ensure_list = renderer.build_generated_recording_shell, renderer.ensure_list
            code_items = finding.get("code_context", [])
            first_code = code_items[0] if isinstance(code_items, list) and code_items and isinstance(code_items[0], dict) else {}
            # All other dynamic display fields are shell-quoted by the renderer;
            # the code preview is its sole raw, quoted-heredoc insertion point.
            if "CODE_SNIPPET_EOF" in str(first_code.get("snippet", "")).strip().splitlines():
                fail("REPLAY_PROVISIONING_UNSUPPORTED: code preview contains its shell heredoc delimiter", code="REPLAY_PROVISIONING_UNSUPPORTED")
                continue
            expected = []
            for language in ("zh-CN", "en-US"):
                try:
                    expected.append(build_generated_recording_shell(finding, language, {}, artifact))
                except (ValueError, TypeError, KeyError, SystemExit):
                    continue
            if text not in expected:
                fail("REPLAY_PROVISIONING_UNSUPPORTED: helper differs from the current renderer and declared generation options", code="REPLAY_PROVISIONING_UNSUPPORTED")
                continue
            for step in finding.get("reproduction", []):
                if isinstance(step, dict):
                    for command in ensure_list(step.get("commands") or step.get("command")):
                        commands += qualify_literal_replay_command(bundle_dir, command, generated=True, runtime=runtime)
        else:
            for number, line in enumerate(text.split("\n"), 1):
                if not line.strip() or line.lstrip().startswith("#") or line == "set -eu":
                    if line.startswith("#!") and (number != 1 or line != "#!/bin/sh"):
                        fail("REPLAY_PROVISIONING_UNSUPPORTED: only #!/bin/sh is supported", code="REPLAY_PROVISIONING_UNSUPPORTED")
                    continue
                commands += qualify_literal_replay_command(bundle_dir, line, runtime=runtime)
    if not commands:
        fail("REPLAY_PROVISIONING_UNSUPPORTED: no supported literal Compose provisioning command", code="REPLAY_PROVISIONING_UNSUPPORTED")


def validate_declared_root_artifacts(bundle_dir: Path, finding: dict) -> None:
    """Recheck declared delivery outputs, not their original build-source paths."""
    artifacts = finding.get("bundle_root_artifacts", [])
    if not isinstance(artifacts, list):
        fail("REPLAY_INPUT_INVALID: invalid root artifact declarations", code="REPLAY_INPUT_INVALID")
        return
    for item in artifacts:
        if not isinstance(item, dict):
            fail("REPLAY_INPUT_INVALID: invalid root artifact declaration", code="REPLAY_INPUT_INVALID")
            continue
        value = item.get("output_name")
        if value is None and isinstance(item.get("path"), str):
            value = PurePosixPath(item["path"]).name
        if (not isinstance(value, str) or not value or "\\" in value or ":" in value
                or any(part in {"..", "~"} for part in PurePosixPath(value).parts)):
            fail("REPLAY_INPUT_UNSAFE: invalid declared output path", code="REPLAY_INPUT_UNSAFE")
            continue
        replay_input_path(bundle_dir, bundle_dir, value)


def replay_input_path(bundle_dir: Path, base: Path, value: str, *, directory: bool = False) -> Path:
    if not value or "$" in value or is_absolute_host_path(value):
        fail("REPLAY_INPUT_UNSAFE: replay inputs must use static bundle-local paths", code="REPLAY_INPUT_UNSAFE")
    candidate = base / value
    try:
        relative = candidate.relative_to(bundle_dir)
        if ".." in relative.parts:
            # Check containment, then reject symlink components before use.
            candidate.resolve().relative_to(bundle_dir.resolve())
        current = bundle_dir
        for part in relative.parts:
            current = current / part
            if stat.S_ISLNK(current.lstat().st_mode):
                fail("REPLAY_INPUT_UNSAFE: symlink in replay input", code="REPLAY_INPUT_UNSAFE")
        info = candidate.stat()
    except ValueError:
        fail("REPLAY_INPUT_UNSAFE: replay input escapes the bundle", code="REPLAY_INPUT_UNSAFE")
        return candidate
    except OSError:
        fail("REPLAY_INPUT_MISSING: required replay input is unavailable", code="REPLAY_INPUT_MISSING")
        return candidate
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not valid:
        fail("REPLAY_INPUT_UNSAFE: replay input has the wrong file type", code="REPLAY_INPUT_UNSAFE")
    return candidate


def load_replay_compose(compose_file: Path) -> dict:
    try:
        import yaml
        data = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
    except (ImportError, OSError, ValueError):
        fail("REPLAY_INPUT_INVALID: cannot parse Compose input (PyYAML is required)", code="REPLAY_INPUT_INVALID")
        return {}
    except yaml.YAMLError:
        fail("REPLAY_INPUT_INVALID: invalid Compose YAML", code="REPLAY_INPUT_INVALID")
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        fail("REPLAY_INPUT_INVALID: Compose services must be a mapping", code="REPLAY_INPUT_INVALID")
        return {}
    return data


def validate_replay_compose_inputs(bundle_dir: Path, tokens: list[str], *, require_standalone: bool = False,
                                   runtime: dict | None = None, owned_project: bool = False) -> None:
    if require_standalone and any(re.search(r"[;&|`<>]|\$\(", token) for token in tokens):
        fail("REPLAY_PROVISIONING_UNSUPPORTED: shell operators are outside literal Compose qualification", code="REPLAY_PROVISIONING_UNSUPPORTED")
    if tokens[:1] and tokens[0] in {"version", "help", "ls", "--help", "--version", "-h"}:
        return
    files = []
    project_name = None
    index = 0
    while index < len(tokens) and tokens[index].startswith("-"):
        option = tokens[index]
        if option in {"-f", "--file", "-p", "--project-name"} and index + 1 < len(tokens):
            if option in {"-f", "--file"}:
                files.append(tokens[index + 1])
            else:
                project_name = tokens[index + 1]
            index += 2
        elif option.startswith("--project-name=") and option.split("=", 1)[1]:
            project_name = option.split("=", 1)[1]
            index += 1
        elif option.startswith("--file="):
            files.append(option.split("=", 1)[1])
            index += 1
        else:
            fail("REPLAY_INPUT_UNSAFE: unsupported Compose context option; use explicit bundle-local -f files", code="REPLAY_INPUT_UNSAFE")
            return
    if not tokens[index:]:
        return
    if not files:
        files = [name for name in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
                 if (bundle_dir / name).exists()][:1]
        if not files:
            fail("REPLAY_INPUT_MISSING: default Compose input is not delivered at the bundle root", code="REPLAY_INPUT_MISSING")
            return
    services = {}
    compose_paths = []
    declared_name = None
    for name in files:
        compose = replay_input_path(bundle_dir, bundle_dir, name)
        compose_paths.append(compose)
        data = load_replay_compose(compose)
        if "name" in data:
            declared_name = data["name"]
        if require_standalone:
            if set(data) - {"services", "networks", "volumes", "name", "version"}:
                fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose top-level fields", code="REPLAY_PROVISIONING_UNSUPPORTED")
            for kind in ("networks", "volumes"):
                resources = data.get(kind, {})
                if not isinstance(resources, dict) or any(
                    item is not None and (not isinstance(item, dict) or bool(item))
                    for item in resources.values()
                ):
                    fail("REPLAY_PROVISIONING_UNSUPPORTED: only project-owned default networks/volumes qualify", code="REPLAY_PROVISIONING_UNSUPPORTED")
        for service, config in data.get("services", {}).items():
            if not isinstance(config, dict):
                fail("REPLAY_INPUT_INVALID: invalid Compose service", code="REPLAY_INPUT_INVALID")
                continue
            previous = services.get(service, {})
            merged = {**previous, **config}
            for field in ("build", "healthcheck"):
                before, after = previous.get(field), config.get(field)
                if field == "build":
                    before = {"context": before} if isinstance(before, str) else before
                    after = {"context": after} if isinstance(after, str) else after
                if isinstance(before, dict) and isinstance(after, dict):
                    merged[field] = {**before, **after}
            services[service] = merged
    if require_standalone:
        findings_path = bundle_dir / "findings.json"
        if findings_path.is_file():
            try:
                findings = json.loads(findings_path.read_text(encoding="utf-8")).get("findings", [])
                spec = findings[0].get("dependency_resolution") if len(findings) == 1 else None
                if spec is not None and tokens[index] in {"up", "run", "build"}:
                    from dependency_resolution import check_compose
                    if files != [spec["compose_file"]["path"]]:
                        raise ValueError("DEPENDENCY_RESOLUTION_INVALID: replay must use only the declared Compose file")
                    check_compose(spec, {"services": services})
                    args = tokens[index + 1:]
                    if tokens[index] == "build":
                        supported = args in ([spec["service"]], ["--no-cache", spec["service"]])
                    else:
                        supported = (tokens[index] == "up" and "--build" in args
                                     and args.count(spec["service"]) == 1
                                     and all(arg in {"--build", "--wait", "-d", "--detach", spec["service"]} for arg in args))
                    if not supported:
                        raise ValueError("DEPENDENCY_RESOLUTION_INVALID: replay must explicitly build the declared service without overrides")
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                fail(str(exc), code="DEPENDENCY_RESOLUTION_INVALID")
        for name, service in services.items():
            supported = {"image", "build", "command", "entrypoint", "environment", "env_file", "ports", "expose", "volumes", "networks", "depends_on", "healthcheck", "working_dir", "user", "restart", "init", "labels", "hostname", "container_name", "stop_grace_period", "pull_policy"}
            if set(service) - supported:
                fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose service fields", code="REPLAY_PROVISIONING_UNSUPPORTED")
            build = service.get("build")
            if isinstance(build, dict) and set(build) - {"context", "dockerfile", "dockerfile_inline", "args", "target"}:
                fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose build inputs", code="REPLAY_PROVISIONING_UNSUPPORTED")
            policy = service.get("pull_policy")
            if policy is not None and (not isinstance(policy, str) or policy not in {"build", "missing", "if_not_present"}):
                fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported image pull policy", code="REPLAY_PROVISIONING_UNSUPPORTED")
            if any(key in service for key in ("extends", "external_links", "volumes_from", "network_mode", "configs", "secrets")):
                fail("REPLAY_PROVISIONING_UNSUPPORTED: service references unsupported external resources", code="REPLAY_PROVISIONING_UNSUPPORTED")
            dependencies = service.get("depends_on", [])
            if not isinstance(dependencies, (dict, list)) or any(not isinstance(dep, str) or dep not in services for dep in dependencies):
                fail("REPLAY_PROVISIONING_UNSUPPORTED: dependency service is not delivered", code="REPLAY_PROVISIONING_UNSUPPORTED")
            if "build" not in service and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*(?::[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}", str(service.get("image", ""))):
                fail(f"REPLAY_PROVISIONING_UNPINNED: service {name} requires a bundled build or immutable image digest", code="REPLAY_PROVISIONING_UNPINNED")
    # Compose resolves paths in every -f file against the first file's directory.
    for compose in compose_paths:
        validate_compose_static_paths(compose, bundle_dir, project_dir=compose_paths[0].parent,
                                      services=services, require_standalone=require_standalone)
    args = tokens[index + 1:]
    if require_standalone and tokens[index] == "up":
        unsupported_compose_startup_flag_variant = load_renderer_module().unsupported_compose_startup_flag_variant
        if unsupported_compose_startup_flag_variant(args):
            fail("REPLAY_PROVISIONING_UNSUPPORTED: use exact -d, --detach or --wait startup flags, not boolean/clustered variants", code="REPLAY_PROVISIONING_UNSUPPORTED")
    if require_standalone and tokens[index] in {"up", "run"}:
        if any("build" in service and service.get("pull_policy") != "build" for service in services.values()):
            if tokens[index] == "run":
                compose_run_flags = load_renderer_module().compose_run_flags
                _, _, run_flags = compose_run_flags(args)
                has_build = "--build" in run_flags and "--no-build" not in run_flags
            else:
                has_build = "--build" in args and "--no-build" not in args
            if not has_build:
                fail("REPLAY_PROVISIONING_UNPINNED: build-backed startup must explicitly use --build instead of reusing a pre-existing image", code="REPLAY_PROVISIONING_UNPINNED")
    if tokens[index] == "up" and "--wait" in args:
        selected = []
        cursor = 0
        while cursor < len(args):
            token = args[cursor]
            if token == "--wait-timeout":
                cursor += 2
                continue
            if not token.startswith("-"):
                selected.append(token)
            cursor += 1
        for service in selected or list(services):
            health = services.get(service, {}).get("healthcheck", {})
            test = health.get("test") if isinstance(health, dict) else None
            valid_test = ((isinstance(test, str) and test.strip() not in {"", "NONE"}) or
                          (isinstance(test, list) and len(test) >= 2 and test[0] in {"CMD", "CMD-SHELL"}))
            if not valid_test or health.get("disable"):
                fail("REPLAY_HEALTHCHECK_MISSING: started services require an explicit healthcheck", code="REPLAY_HEALTHCHECK_MISSING")
    if require_standalone and runtime is not None:
        # Static ordering only: no daemon lookup and no state shared by helpers.
        context = (tuple(str(path.resolve()) for path in compose_paths),
                   "<renderer-owned>" if owned_project else str(
                       project_name if project_name is not None else declared_name or compose_paths[0].parent.name))
        running = runtime.setdefault(context, set())
        verb = tokens[index]
        if verb == "down":
            for key, started in runtime.items():
                if key[1] == context[1]:
                    started.clear()
        elif verb == "up":
            selected = []
            cursor = 0
            value_flags = {"--wait-timeout", "--timeout", "-t"}
            flags = {"--build", "--no-build", "--wait", "-d", "--detach", "--no-deps", "--force-recreate",
                     "--no-recreate", "--always-recreate-deps", "--renew-anon-volumes", "-V", "--remove-orphans",
                     "--no-start"}
            while cursor < len(args):
                arg = args[cursor]
                option = arg.split("=", 1)[0]
                if option in value_flags:
                    value = arg.split("=", 1)[1] if "=" in arg else args[cursor + 1] if cursor + 1 < len(args) else ""
                    if not value.isdigit():
                        fail("REPLAY_PROVISIONING_UNSUPPORTED: Compose startup timeout must be a literal number", code="REPLAY_PROVISIONING_UNSUPPORTED")
                        return
                    cursor += 1 if "=" in arg else 2
                elif arg in flags:
                    cursor += 1
                elif not arg.startswith("-") and arg in services:
                    selected.append(arg)
                    cursor += 1
                else:
                    fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose startup selection", code="REPLAY_PROVISIONING_UNSUPPORTED")
                    return
            started = set(selected or services)
            pending = list(started) if "--no-deps" not in args else []
            while pending:
                dependencies = services[pending.pop()].get("depends_on", [])
                for dependency in dependencies if isinstance(dependencies, (dict, list)) else []:
                    if isinstance(dependency, str) and dependency in services and dependency not in started:
                        started.add(dependency)
                        pending.append(dependency)
            if "--no-start" not in args and any(flag in args for flag in {"-d", "--detach", "--wait"}):
                running.update(started)
            else:
                running.difference_update(started)
        elif verb == "exec":
            cursor = 0
            value_flags = {"--index", "-u", "--user", "-w", "--workdir", "-e", "--env"}
            flags = {"-T", "--no-TTY", "-i", "--interactive", "-d", "--detach", "--privileged"}
            while cursor < len(args) and args[cursor].startswith("-"):
                arg = args[cursor]
                if arg.split("=", 1)[0] in value_flags:
                    cursor += 1 if "=" in arg else 2
                elif arg in flags:
                    cursor += 1
                else:
                    fail("REPLAY_PROVISIONING_UNSUPPORTED: unsupported Compose exec selection", code="REPLAY_PROVISIONING_UNSUPPORTED")
                    return
            service = args[cursor] if cursor < len(args) else ""
            if service not in running:
                fail("REPLAY_STARTUP_MISSING: Compose exec requires prior startup of the same service and context in this helper", code="REPLAY_STARTUP_MISSING")


def validate_root_script_target_identity(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    if not ROOT_SCRIPT_SOFTWARE_VERSION_COMBINED_PATTERN.search(text):
        fail(
            f"{rel} must print a reviewer-facing software/version identity line such as "
            "`软件名称和版本号` or `Software and Version` at replay start"
        )
    if not ROOT_SCRIPT_TESTED_SOFTWARE_FIELD_PATTERN.search(text):
        fail(
            f"{rel} must print tested software/package name as an independent field "
            "(`测试软件名称` / `Tested Software`) at replay start"
        )
    if not ROOT_SCRIPT_TESTED_VERSION_FIELD_PATTERN.search(text):
        fail(
            f"{rel} must print tested version, branch, commit, or date as an independent field "
            "(`测试版本/分支` / `Tested Version / Branch`) at replay start"
        )
    if not ROOT_SCRIPT_TARGET_SOFTWARE_PATTERN.search(text):
        fail(
            f"{rel} must print a highlighted target software/package name at the beginning of reviewer replay"
        )
    if not ROOT_SCRIPT_TARGET_VERSION_PATTERN.search(text):
        fail(
            f"{rel} must print a highlighted target software/package version at the beginning of reviewer replay"
        )
    if not ROOT_SCRIPT_TARGET_HIGHLIGHT_PATTERN.search(text):
        fail(
            f"{rel} must highlight the target software/package name and version in reviewer replay output"
        )
    if not ROOT_SCRIPT_TARGET_IDENTITY_CALL_PATTERN.search(text):
        fail(
            f"{rel} must call print_target_identity before proof steps so the target software/package "
            "name and version are shown at replay start"
        )
    flow_lines = extract_shell_function_body(text, "run_flow") or extract_shell_function_body(text, "main")
    if flow_lines:
        saw_identity_call = False
        identity_index = -1
        for line_index, line in enumerate(flow_lines):
            for name in shell_command_names_from_line(line):
                if name == "print_target_identity":
                    saw_identity_call = True
                    identity_index = line_index
                    continue
                if saw_identity_call:
                    continue
                if is_root_script_proof_step_command(name):
                    fail(
                        f"{rel} must emit print_target_identity before proof steps in the replay flow; "
                        f"found {name} first"
                    )
        if not saw_identity_call:
            fail(
                f"{rel} must call print_target_identity from the replay flow before proof steps"
            )
        if identity_index >= 0:
            following = "\n".join(flow_lines[identity_index + 1: identity_index + 5])
            if not re.search(r"\bpause_step\s+\"?\$PAUSE_(?:SHORT|LONG)\"?", following):
                fail(
                    f"{rel} must pause on the opening tested software/version identity screen before continuing"
                )


def validate_root_script_final_summary_pause(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    flow_lines = extract_shell_function_body(text, "run_flow") or extract_shell_function_body(text, "main")
    for index, line in enumerate(flow_lines):
        if "show_evidence_summary" not in line:
            continue
        following = "\n".join(flow_lines[index + 1: index + 5])
        if re.search(r"\bpause_step\s+\"?\$PAUSE_(?:SHORT|LONG)\"?", following):
            return
    fail(
        f"{rel} must pause on the final evidence summary/conclusion screen before exiting reviewer replay"
    )


def first_flow_call_index(flow_lines: list[str], names: set[str]) -> int:
    for index, line in enumerate(flow_lines):
        for name in shell_command_names_from_line(line):
            if name in names:
                return index
    return -1


def first_replay_proof_command_index(flow_lines: list[str]) -> int:
    context_helpers = {
        "print_target_identity",
        "show_code_hint",
        "show_vulnerability_analysis",
        "show_real_world_context",
        "show_evidence_summary",
        "pause_step",
        "announce_step",
        "focus_line",
        "highlight_note",
        "highlight_success",
        "highlight_danger",
        "print_separator",
    }
    proof_helpers = {
        "require_container_running",
        "run_logged_command",
        "verify_success_marker",
        "record_direct_impact_marker",
    }
    for index, line in enumerate(flow_lines):
        for name in shell_command_names_from_line(line):
            if name in context_helpers:
                continue
            if name in proof_helpers or name in ROOT_SCRIPT_PROOF_STEP_COMMANDS:
                return index
    return -1


def validate_root_script_reviewer_context(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    required_patterns = [
        ("code-context display", ROOT_SCRIPT_CODE_CONTEXT_SCREEN_PATTERN),
        ("code-level vulnerability analysis display", ROOT_SCRIPT_ANALYSIS_SCREEN_PATTERN),
        ("real-world exploitability / impact-boundary display", ROOT_SCRIPT_REAL_WORLD_SCREEN_PATTERN),
        ("final evidence summary display", ROOT_SCRIPT_FINAL_EVIDENCE_SCREEN_PATTERN),
    ]
    for label, pattern in required_patterns:
        if not pattern.search(text):
            fail(f"{rel} is missing reviewer-facing {label} for recording context")
    if ROOT_SCRIPT_UNAVAILABLE_CONTEXT_PATTERN.search(text):
        fail(
            f"{rel} contains unavailable fallback text in reviewer-facing context; "
            "confirmed bundles must fail closed instead of shipping analysis_unavailable or real_world_unavailable text"
        )

    defined_helpers = collect_shell_function_definitions(text)
    required_helpers = {
        "show_code_hint": "code-context display",
        "show_vulnerability_analysis": "code-level vulnerability analysis display",
        "show_real_world_context": "real-world exploitability / impact-boundary display",
        "show_evidence_summary": "final evidence summary display",
    }
    for helper, label in required_helpers.items():
        if helper not in defined_helpers:
            fail(f"{rel} must define {helper} for reviewer-facing {label}")

    flow_lines = extract_shell_function_body(text, "run_flow") or extract_shell_function_body(text, "main")
    if not flow_lines:
        fail(f"{rel} must expose a replay flow that shows reviewer context before proof commands")

    code_index = first_flow_call_index(flow_lines, {"show_code_hint"})
    analysis_index = first_flow_call_index(flow_lines, {"show_vulnerability_analysis"})
    real_world_index = first_flow_call_index(flow_lines, {"show_real_world_context"})
    summary_index = first_flow_call_index(flow_lines, {"show_evidence_summary"})
    proof_index = first_replay_proof_command_index(flow_lines)
    if code_index < 0:
        fail(f"{rel} must show a code-context screen before proof commands")
    if analysis_index < 0:
        fail(f"{rel} must show a code-level vulnerability analysis screen before proof commands")
    if real_world_index < 0:
        fail(f"{rel} must show a realistic exploitability / impact-boundary screen before proof commands")
    if proof_index >= 0:
        if code_index > proof_index:
            fail(f"{rel} must show the code-context screen before PoC/proof commands")
        if analysis_index > proof_index:
            fail(f"{rel} must show the code-level vulnerability analysis screen before PoC/proof commands")
        if real_world_index > proof_index:
            fail(f"{rel} must show the realistic exploitability / impact-boundary screen before PoC/proof commands")
        if summary_index < 0 or summary_index < proof_index:
            fail(f"{rel} must show the final evidence summary after proof commands")
    if not re.search(r"record_direct_impact_marker\s+\"?\$DIRECT_IMPACT_MARKER\"?", text):
        fail(f"{rel} must record a deterministic direct-impact marker in replay evidence")
    direct_body = "\n".join(_function_code_lines(text, "record_direct_impact_marker"))
    if DIRECT_IMPACT_LOG_WRITE_PATTERN.search(direct_body):
        fail(f"{rel} direct-impact display must not fabricate replay evidence", code="REPLAY_ORACLE_SELF_ATTESTED")
    for helper, label in (
        ("show_code_hint", "code-context screen"),
        ("show_vulnerability_analysis", "code-level vulnerability analysis screen"),
        ("show_real_world_context", "realistic exploitability / impact-boundary screen"),
    ):
        body = "\n".join(extract_shell_function_body(text, helper))
        if not re.search(r"\bpause_step\s+\"?\$PAUSE_(?:SHORT|LONG)\"?", body):
            fail(f"{rel} must pause after the {label} so reviewer recordings remain readable")


def collect_url_hosts(text: str) -> set[str]:
    hosts: set[str] = set()
    for match in URL_HOST_PATTERN.finditer(text):
        host = match.group(1).split("@")[-1].split(":")[0].strip().lower()
        if host:
            hosts.add(host)
    return hosts


def validate_root_script_readiness_relevance(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    flow_lines = extract_shell_function_body(text, "run_flow") or extract_shell_function_body(text, "main")
    proof_lines = [
        line for line in logical_shell_lines("\n".join(flow_lines))
        if "run_logged_command" in line or EXECUTED_REPLAY_COMMAND_PATTERN.search(line)
    ]
    proof_hosts = collect_url_hosts("\n".join(proof_lines))
    if not proof_hosts:
        return
    for line in logical_shell_lines(text):
        if not READINESS_CHECK_LINE_PATTERN.search(line):
            continue
        if "docker_ready" in line or "require_container_running" in line:
            continue
        readiness_hosts = collect_url_hosts(line)
        if not readiness_hosts:
            continue
        unrelated = sorted(host for host in readiness_hosts if host not in proof_hosts)
        if unrelated:
            fail(
                f"{rel} contains a readiness/health check for a host that is not used by proof commands: "
                + ", ".join(unrelated)
            )


def validate_root_script_readiness_pause_separation(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    for line, scope in shell_lines_with_function_scope(text):
        stripped = strip_shell_inline_comment(line).strip()
        if not stripped:
            continue
        has_pause_reference = bool(REVIEWER_PAUSE_VARIABLE_REFERENCE_PATTERN.search(stripped))
        if not has_pause_reference:
            continue
        in_functional_scope = bool(
            FUNCTIONAL_WAIT_SCOPE_PATTERN.search(scope)
            or FUNCTIONAL_WAIT_SCOPE_PATTERN.search(stripped)
        )
        assigns_functional_wait = bool(FUNCTIONAL_WAIT_VARIABLE_ASSIGNMENT_PATTERN.search(stripped))
        sleeps_with_pause_var = bool(SLEEP_COMMAND_PATTERN.search(stripped))
        if assigns_functional_wait or (in_functional_scope and sleeps_with_pause_var):
            fail(
                f"{rel} uses reviewer pause variables for readiness/startup/retry/backoff timing: "
                f"{stripped}. Functional waits must use independent READY_/RETRY_/BACKOFF variables.",
                code="REPLAY_HELPER_READINESS_PAUSE_SEPARATION",
                path=rel,
                fix=(
                    "Keep REVIEWER_PAUSE_SHORT/REVIEWER_PAUSE_LONG and PAUSE_SHORT/PAUSE_LONG for visual "
                    "recording holds only; use READY_WAIT_SECONDS, READY_RETRY_COUNT, or equivalent "
                    "functional wait variables for service readiness and backoff."
                ),
            )


def validate_root_script_reviewer_output_paths(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    for line in logical_shell_lines(text):
        stripped = line.strip()
        if not (
            line_is_display_only_shell(stripped)
            or re.match(r"^(?:log_line|highlight_success|highlight_note|highlight_danger|print_banner|focus_line)\b", stripped)
        ):
            continue
        message_text = re.sub(r"(?:>>?|2>>?)\s*\"?\$\{?REPLAY_LOG\}?\"?", "", stripped)
        if not REVIEWER_OUTPUT_ABSOLUTE_EVIDENCE_VAR_PATTERN.search(message_text):
            continue
        fail(
            f"{rel} prints a bundle-local evidence path through an absolute evidence path variable: "
            f"{stripped}. Use a bundle-relative replay log path in reviewer-facing output.",
            code="REPLAY_HELPER_ABSOLUTE_EVIDENCE_PATH",
            path=rel,
            fix="Print attachments/evidence/replay-output.log or another bundle-relative path instead of $REPLAY_LOG/$EVIDENCE_DIR/$ATTACH_DIR.",
        )


def normalize_replay_log_path(raw: str) -> str:
    value = str(raw or "").strip().strip("'\"")
    value = value.replace("${ATTACH_DIR}", "attachments")
    value = value.replace("$ATTACH_DIR", "attachments")
    value = value.replace("${EVIDENCE_DIR}", "attachments/evidence")
    value = value.replace("$EVIDENCE_DIR", "attachments/evidence")
    if value.startswith("./"):
        value = value[2:]
    return Path(value).as_posix()


def collect_root_script_replay_log_paths(text: str) -> set[str]:
    paths: set[str] = set()
    for pattern in ROOT_SCRIPT_REPLAY_LOG_PATH_PATTERNS:
        for match in pattern.finditer(text):
            if match.groups():
                paths.add(f"attachments/evidence/{match.group(1)}")
            else:
                paths.add(normalize_replay_log_path(match.group(0)))
    for match in REPLAY_LOG_VARIABLE_PATTERN.finditer(text):
        normalized = normalize_replay_log_path(match.group("value"))
        if normalized.endswith(".log"):
            paths.add(normalized)
    return {
        path for path in paths
        if path.startswith("attachments/") and path.endswith(".log")
    }


def root_script_captures_raw_command_output(text: str) -> bool:
    for helper_name in collect_shell_function_definitions(text):
        if not re.match(r"^(?:run|execute|replay|proof)_", helper_name):
            continue
        body = "\n".join(extract_shell_function_body(text, helper_name))
        if "REPLAY_LOG" not in body:
            continue
        if (
            re.search(r">\s*\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?\s+2>\s*\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?", body)
            and len(re.findall(r"\bcat\s+\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?\s*>>\s*\"?\$REPLAY_LOG\"?", body)) >= 2
            and "stdout" in body.lower()
            and "stderr" in body.lower()
        ):
            return True
        if "2>&1" not in body:
            continue
        if re.search(r"\bcat\s+\"?\$?[A-Za-z_][A-Za-z0-9_]*\"?\s*>>\s*\"?\$REPLAY_LOG\"?", body):
            return True
        if re.search(r"\btee\s+-a\s+\"?\$REPLAY_LOG\"?", body):
            return True
        if re.search(r">\s*\"?\$REPLAY_LOG\"?\s+2>&1|2>&1\s*>\s*\"?\$REPLAY_LOG\"?", body):
            return True
    return bool(
        re.search(r"2>&1\s*\|\s*tee\s+-a\s+\"?\$REPLAY_LOG\"?", text)
        or re.search(r">\s*\"?\$REPLAY_LOG\"?\s+2>&1|2>&1\s*>\s*\"?\$REPLAY_LOG\"?", text)
    )


def validate_root_script_replay_log_contract(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    log_paths = collect_root_script_replay_log_paths(text)
    if not log_paths:
        fail(
            f"{rel} must write a bundle-local .log replay evidence file under attachments/evidence/"
        )
    if not ROOT_SCRIPT_REPLAY_LOG_WRITE_PATTERN.search(text):
        fail(
            f"{rel} must write reviewer replay output to its bundle-local .log evidence file"
        )
    if not root_script_captures_raw_command_output(text):
        fail(
            f"{rel} must capture raw command stdout/stderr into its bundle-local replay .log, "
            "not only write explanatory replay-log headings"
        )


def line_defines_shell_function(line: str) -> bool:
    return any(pattern.match(line.strip()) for pattern in SHELL_FUNCTION_DEFINITION_PATTERNS)


def root_script_has_executed_replay_command(text: str) -> bool:
    for line in logical_shell_lines(text):
        stripped = line.strip()
        if line_is_display_only_shell(stripped) or line_defines_shell_function(stripped):
            continue
        if re.search(r"\brun_logged_command\s+['\"]", stripped):
            return True
        if EXECUTED_REPLAY_COMMAND_PATTERN.search(stripped):
            return True
    return False


def validate_root_script_displayed_command_execution(script_path: Path, bundle_dir: Path, text: str) -> None:
    displayed = [
        line.strip()
        for line in logical_shell_lines(text)
        if line_is_display_only_shell(line) and DISPLAYED_REPLAY_COMMAND_PATTERN.search(line)
    ]
    if not displayed:
        return
    if root_script_has_executed_replay_command(text):
        return
    preview = displayed[0] if len(displayed[0]) <= 160 else displayed[0][:157] + "..."
    fail(
        f"{script_path.relative_to(bundle_dir).as_posix()} displays a PoC/Docker command without an actual "
        f"bundle-local execution path: {preview!r}. Replay scripts must run the proof command, capture raw output, "
        "and fail closed when execution fails."
    )


def validate_root_script_pause_contract(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    if ("REVIEWER_PAUSE_SHORT" not in text) or ("REVIEWER_PAUSE_LONG" not in text):
        fail(
            f"{rel} must honor REVIEWER_PAUSE_SHORT and REVIEWER_PAUSE_LONG so reviewers can disable pauses"
        )

    in_quick_case = False
    for line in logical_shell_lines(text):
        stripped = line.strip()
        if QUICK_MODE_CASE_PATTERN.match(stripped):
            in_quick_case = True
            continue
        if in_quick_case and stripped == ";;":
            in_quick_case = False
            continue
        if in_quick_case and FIXED_PAUSE_ASSIGNMENT_PATTERN.match(stripped):
            fail(
                f"{rel} quick mode overwrites reviewer pause settings with a fixed value: {stripped}"
            )
        if FIXED_SLEEP_PATTERN.search(stripped) or FIXED_PAUSE_STEP_PATTERN.search(stripped):
            if stripped.startswith("sleep \"$1\"") or stripped.startswith("sleep \"${1}\""):
                continue
            fail(
                f"{rel} contains a fixed reviewer pause that cannot be disabled with REVIEWER_PAUSE_SHORT=0 "
                f"REVIEWER_PAUSE_LONG=0: {stripped}"
            )
    flow_lines = extract_shell_function_body(text, "run_flow") or extract_shell_function_body(text, "main")
    for index, line in enumerate(flow_lines):
        if "run_logged_command" not in line:
            continue
        previous_line = next((candidate.strip() for candidate in reversed(flow_lines[:index]) if candidate.strip()), "")
        following_line = next((candidate.strip() for candidate in flow_lines[index + 1:] if candidate.strip()), "")
        pause_pattern = re.compile(r"\bpause_step\s+\"?\$PAUSE_(?:SHORT|LONG)\"?")
        if not pause_pattern.search(previous_line):
            fail(f"{rel} must pause before proof command execution transitions")
        if not pause_pattern.search(following_line):
            fail(f"{rel} must pause after proof command output transitions")


def validate_root_script_no_self_recursion(script_path: Path, bundle_dir: Path, text: str) -> None:
    rel = script_path.relative_to(bundle_dir).as_posix()
    for line in logical_shell_lines(text):
        if line_is_display_only_shell(line):
            continue
        for pattern in SCRIPT_SELF_CALL_PATTERNS:
            match = pattern.search(line)
            if match:
                fail(
                    f"{rel} appears to recursively invoke itself from the proof flow: {match.group(0)}"
                )


def extract_local_helper_references(text: str) -> list[str]:
    refs: list[str] = []
    for pattern in LOCAL_HELPER_REFERENCE_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group("path")
            if not raw:
                continue
            cleaned = raw.strip().strip("'\"`),;:")
            if cleaned and cleaned not in refs:
                refs.append(cleaned)
    return refs


def validate_local_helper_references(bundle_dir: Path, material_text: str) -> None:
    for ref in extract_local_helper_references(material_text):
        candidate = (bundle_dir / ref[2:]).resolve()
        try:
            candidate.relative_to(bundle_dir.resolve())
        except ValueError:
            fail(
                f"reviewer-facing material references helper outside the confirmed bundle: {ref}. "
                "Confirmed bundles must be self-contained for replay."
            )
        if not candidate.exists():
            fail(
                f"reviewer-facing material references a missing local helper: {ref}. "
                "Include the helper in the bundle or replace the instruction with the bundle-root run-*.sh script."
            )


def validate_bundle_root_scripts(bundle_dir: Path, note_text: str) -> list[str]:
    script_paths = sorted(
        [
            path for path in bundle_dir.iterdir()
            if path.is_file() and path.suffix == ".sh" and path.name.startswith("run-")
        ]
    )
    for script_path in script_paths:
        text = script_path.read_text(encoding="utf-8")
        validate_shell_syntax(script_path)
        validate_no_absolute_paths(text)
        validate_script_bundle_portability(script_path, bundle_dir, text)
        validate_root_script_bundle_contract(script_path, bundle_dir, text)
        validate_root_script_target_identity(script_path, bundle_dir, text)
        validate_root_script_reviewer_context(script_path, bundle_dir, text)
        validate_root_script_readiness_relevance(script_path, bundle_dir, text)
        validate_root_script_readiness_pause_separation(script_path, bundle_dir, text)
        validate_root_script_reviewer_output_paths(script_path, bundle_dir, text)
        validate_root_script_final_summary_pause(script_path, bundle_dir, text)
        validate_root_script_replay_log_contract(script_path, bundle_dir, text)
        validate_root_script_displayed_command_execution(script_path, bundle_dir, text)
        validate_root_script_helper_closure(script_path, bundle_dir, text)
        validate_root_script_pause_contract(script_path, bundle_dir, text)
        validate_root_script_no_self_recursion(script_path, bundle_dir, text)
        validate_recording_step_labels(script_path, text)
        validate_shell_success_oracles(script_path, text)
        validate_root_script_static_success_marker(script_path, bundle_dir, text)
        if script_path.name not in note_text:
            fail(f"bundle root script is missing from attachment note: {script_path.name}")
        if not os.access(script_path, os.X_OK):
            fail(f"bundle root script is not executable: {script_path.name}")
        if "docker" not in text.lower():
            fail(f"bundle root script must explicitly use Docker or Docker Compose: {script_path.name}")
        for pattern in HOST_FALLBACK_PATTERNS:
            if pattern.search(text):
                fail(f"bundle root script must not include host fallback execution modes: {script_path.name}")
        if not any(pattern.search(text) for pattern in SCRIPT_PAUSE_PATTERNS):
            fail(f"bundle root script must include reviewer-friendly pauses around key checkpoints: {script_path.name}")
        pause_hits = sum(len(pattern.findall(text)) for pattern in SCRIPT_RUNTIME_PAUSE_PATTERNS)
        if pause_hits < 3:
            fail(
                f"bundle root script must include multiple short pauses at key reviewer checkpoints, not just a single pause: {script_path.name}"
            )
        if not any(pattern.search(text) for pattern in SCRIPT_COLOR_PATTERNS):
            fail(f"bundle root script must include ANSI color or terminal highlighting support: {script_path.name}")
        if not any(pattern.search(text) for pattern in SCRIPT_STEP_PATTERNS):
            fail(f"bundle root script must include visible step markers or banner helpers: {script_path.name}")
    if not script_paths:
        fail("confirmed bundle must include at least one bundle-root run-*.sh reproduction helper")
    return [path.name for path in script_paths]


def is_shell_script(path: Path) -> bool:
    if path.suffix in {".sh", ".bash"}:
        return True
    try:
        first = path.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
    except IndexError:
        return False
    return bool(re.search(r"^#!.*\b(?:sh|bash|dash|zsh)\b", first))


def validate_attachment_shell_scripts(attachments_dir: Path, bundle_dir: Path) -> None:
    for path in sorted(item for item in attachments_dir.rglob("*") if item.is_file()):
        if not is_shell_script(path):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        validate_shell_syntax(path)
        validate_no_absolute_paths(text)
        validate_script_bundle_portability(path, bundle_dir, text)
        validate_shell_success_oracles(path, text)


def yaml_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def strip_inline_yaml_comment(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    quote: str | None = None
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "#":
            if index == 0 or text[index - 1].isspace():
                return text[:index].strip()
    return text


def unquote_yaml_scalar(value: str) -> str:
    text = strip_inline_yaml_comment(value).strip()
    if not text:
        return ""
    if (text.startswith("'") and text.endswith("'")) or (text.startswith('"') and text.endswith('"')):
        return text[1:-1]
    return text


def split_inline_yaml_list(value: str) -> list[str]:
    text = strip_inline_yaml_comment(value).strip()
    if not (text.startswith("[") and text.endswith("]")):
        return []
    inner = text[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    current = ""
    quote: str | None = None
    escaped = False
    for char in inner:
        if escaped:
            current += char
            escaped = False
            continue
        if char == "\\":
            current += char
            escaped = True
            continue
        if quote:
            current += char
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            current += char
            quote = char
            continue
        if char == ",":
            items.append(unquote_yaml_scalar(current))
            current = ""
            continue
        current += char
    if current.strip():
        items.append(unquote_yaml_scalar(current))
    return [item for item in items if item]


def service_key_indent(lines: list[str]) -> tuple[int | None, int | None]:
    services_indent = None
    service_indent = None
    for raw in lines:
        stripped = strip_inline_yaml_comment(raw).strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = yaml_indent(raw)
        if stripped == "services:":
            services_indent = indent
            continue
        if services_indent is not None and indent > services_indent and re.match(r"^[A-Za-z0-9_.-]+:\s*$", stripped):
            service_indent = indent
            break
    return services_indent, service_indent


def line_is_under_service(raw: str, services_indent: int | None, service_indent: int | None) -> bool:
    if services_indent is None or service_indent is None:
        return True
    indent = yaml_indent(raw)
    return indent > service_indent


def collect_env_file_entries(lines: list[str]) -> list[tuple[int, str]]:
    services_indent, service_indent = service_key_indent(lines)
    entries: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = strip_inline_yaml_comment(raw).strip()
        indent = yaml_indent(raw)
        match = re.match(r"^env_file\s*:\s*(.*)$", stripped)
        if not match or not line_is_under_service(raw, services_indent, service_indent):
            index += 1
            continue
        value = match.group(1).strip()
        if value:
            inline_items = split_inline_yaml_list(value)
            if inline_items:
                entries.extend((index + 1, item) for item in inline_items)
            elif value.startswith("{") and "path:" in value:
                path_match = re.search(r"path\s*:\s*([^,}]+)", value)
                if path_match:
                    entries.append((index + 1, unquote_yaml_scalar(path_match.group(1))))
            else:
                entries.append((index + 1, unquote_yaml_scalar(value)))
            index += 1
            continue
        block_indent = indent
        index += 1
        while index < len(lines):
            nested_raw = lines[index]
            nested = strip_inline_yaml_comment(nested_raw).strip()
            nested_indent = yaml_indent(nested_raw)
            if nested and nested_indent <= block_indent:
                break
            list_match = re.match(r"^-\s*(.*)$", nested)
            if list_match:
                item_value = list_match.group(1).strip()
                if item_value.startswith("{") and "path:" in item_value:
                    path_match = re.search(r"path\s*:\s*([^,}]+)", item_value)
                    if path_match:
                        entries.append((index + 1, unquote_yaml_scalar(path_match.group(1))))
                elif item_value.startswith("path:"):
                    entries.append((index + 1, unquote_yaml_scalar(item_value.split(":", 1)[1])))
                elif item_value:
                    entries.append((index + 1, unquote_yaml_scalar(item_value)))
            elif nested.startswith("path:"):
                entries.append((index + 1, unquote_yaml_scalar(nested.split(":", 1)[1])))
            index += 1
    return entries


def collect_volume_entries(lines: list[str]) -> list[tuple[int, str, str]]:
    services_indent, service_indent = service_key_indent(lines)
    entries: list[tuple[int, str, str]] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = strip_inline_yaml_comment(raw).strip()
        indent = yaml_indent(raw)
        if stripped != "volumes:" or not line_is_under_service(raw, services_indent, service_indent):
            index += 1
            continue
        block_indent = indent
        index += 1
        while index < len(lines):
            nested_raw = lines[index]
            nested = strip_inline_yaml_comment(nested_raw).strip()
            nested_indent = yaml_indent(nested_raw)
            if nested and nested_indent <= block_indent:
                break
            list_match = re.match(r"^-\s*(.*)$", nested)
            if not list_match:
                index += 1
                continue
            item_start = index
            item_value = list_match.group(1).strip()
            if item_value and not re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", item_value):
                entries.append((item_start + 1, "short", unquote_yaml_scalar(item_value)))
                index += 1
                continue
            item_type = ""
            item_source = ""
            if item_value.startswith("{"):
                type_match = re.search(r"type\s*:\s*([^,}]+)", item_value)
                source_match = re.search(r"(?:source|src)\s*:\s*([^,}]+)", item_value)
                item_type = unquote_yaml_scalar(type_match.group(1)) if type_match else ""
                item_source = unquote_yaml_scalar(source_match.group(1)) if source_match else ""
            elif ":" in item_value:
                key, value = item_value.split(":", 1)
                if key.strip() == "type":
                    item_type = unquote_yaml_scalar(value)
                elif key.strip() in {"source", "src"}:
                    item_source = unquote_yaml_scalar(value)
            index += 1
            while index < len(lines):
                child_raw = lines[index]
                child = strip_inline_yaml_comment(child_raw).strip()
                child_indent = yaml_indent(child_raw)
                if child and child_indent <= nested_indent:
                    break
                if child.startswith("- "):
                    break
                if ":" in child:
                    key, value = child.split(":", 1)
                    key = key.strip()
                    if key == "type":
                        item_type = unquote_yaml_scalar(value)
                    elif key in {"source", "src"}:
                        item_source = unquote_yaml_scalar(value)
                index += 1
            if item_source:
                entries.append((item_start + 1, item_type or "long", item_source))
    return entries


def is_absolute_host_path(value: str) -> bool:
    return Path(value).is_absolute() or value.startswith("~") or bool(re.match(r"^[A-Za-z]:[\\/]", value))


def is_pathish_volume_source(value: str, kind: str) -> bool:
    if kind == "bind":
        return True
    return (
        value in {".", ".."}
        or value.startswith("./")
        or value.startswith("../")
        or value.startswith("/")
        or value.startswith("~")
        or "\\" in value
        or "/" in value
    )


def short_volume_source(spec: str) -> str:
    text = spec.strip()
    if not text or text.startswith(":"):
        return ""
    if re.match(r"^[A-Za-z]:[\\/]", text):
        second_colon = text.find(":", 2)
        return text if second_colon == -1 else text[:second_colon]
    return text.split(":", 1)[0] if ":" in text else ""


def validate_compose_local_path(compose_file: Path, bundle_dir: Path, value: str, label: str, *, must_be_file: bool = False,
                                project_dir: Path | None = None) -> None:
    token = unquote_yaml_scalar(value)
    if not token:
        return
    if "$" in token:
        fail(f"{compose_file.name} {label} must use a static bundle-local path, got variable reference: {token}")
    if is_absolute_host_path(token):
        fail(f"{compose_file.name} {label} must not use an absolute host path: {token}")
    resolved = ((project_dir or compose_file.parent) / token).resolve()
    try:
        resolved.relative_to(bundle_dir.resolve())
    except ValueError:
        fail(f"{compose_file.name} {label} escapes the confirmed bundle: {token}")
    if not resolved.exists():
        fail(f"{compose_file.name} {label} does not exist relative to the compose file: {token}")
    if must_be_file and not resolved.is_file():
        fail(f"{compose_file.name} {label} must point to a file: {token}")


def validate_dockerfile_local_inputs(bundle_dir: Path, context: Path, text: str, *, require_standalone: bool) -> None:
    """Check delivered sources and reject unsupported remote RUN acquisition."""
    def unsupported() -> None:
        if require_standalone:
            fail("REPLAY_PROVISIONING_UNSUPPORTED: Dockerfile input form is outside literal COPY/ADD qualification", code="REPLAY_PROVISIONING_UNSUPPORTED")

    if require_standalone:
        for name in (".dockerignore",):
            ignore = context / name
            if ignore.exists() or ignore.is_symlink():
                replay_input_path(bundle_dir, context, name)
                if any(line.strip() and not line.lstrip().startswith("#") for line in ignore.read_text().splitlines()):
                    unsupported()
    stages: dict[str, int] = {}
    stage_count = 0
    resolution_template = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if re.match(r"#\s*(?:syntax|escape)\s*=", line, re.I):
                unsupported()
            continue
        if line.endswith("\\"):
            unsupported()
            continue
        parsed = re.fullmatch(r"([A-Za-z]+)\s+(.*)", line)
        if not parsed:
            unsupported()
            continue
        instruction, value = parsed.group(1).upper(), parsed.group(2)
        if instruction not in {"FROM", "RUN", "WORKDIR", "COPY", "ADD", "ENV", "ARG", "CMD", "ENTRYPOINT", "LABEL", "EXPOSE", "USER", "VOLUME", "STOPSIGNAL", "HEALTHCHECK", "SHELL"}:
            unsupported()
        if instruction == "FROM":
            stage_count += 1
            parts = value.split()
            if len(parts) >= 3 and parts[-2].lower() == "as":
                stages[parts[-1]] = stage_count - 1
            continue
        if instruction == "RUN" and require_standalone:
            if value.startswith("--"):
                unsupported()
                continue
            command_start = r"(?:^|[;&|()]|\b(?:env|command|exec|sudo|busybox)\s+)\s*['\"]?(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:/[A-Za-z0-9_./-]+/)?"
            tools = r"(?:curl|wget|aria2c|fetch|ftp|sftp|scp|rsync|svn|hg)"
            acquisition = re.search(command_start + tools + r"(?:['\"]|\s|$)", value)
            acquisition = acquisition or re.search(command_start + r"git(?:['\"]|\s)[^;&|]*\b(?:clone|fetch|pull|submodule)\b", value)
            if value.startswith("["):
                try:
                    run = json.loads(value)
                    executable = PurePosixPath(run[0]).name if isinstance(run, list) and run and isinstance(run[0], str) else ""
                    acquisition = acquisition or re.fullmatch(tools, executable) or (
                        executable == "git" and any(arg in {"clone", "fetch", "pull", "submodule"} for arg in run[1:]))
                except (ValueError, TypeError):
                    unsupported()
            remote = re.search(r"[A-Za-z][A-Za-z0-9+.-]*://", value)
            if remote and resolution_template is None:
                resolution_template = False
                try:
                    from dependency_resolution import expected_dockerfile, validate_resolution_inputs
                    path = bundle_dir / "findings.json"
                    if not path.exists() and not path.is_symlink():
                        raise ValueError("no dependency-resolution declaration")
                    replay_input_path(bundle_dir, bundle_dir, "findings.json")
                    findings = json.loads(path.read_text(encoding="utf-8"))["findings"]
                    spec = findings[0]["dependency_resolution"] if len(findings) == 1 else None
                    if spec is not None and text == expected_dockerfile(spec):
                        validate_resolution_inputs(bundle_dir, spec, str(spec.get("tested_ref", "")))
                        resolution_template = True
                except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
                    pass
            if acquisition or (remote and not resolution_template):
                fail("REPLAY_PROVISIONING_UNSUPPORTED: remote Dockerfile RUN acquisition is unsupported; deliver source with literal COPY/ADD or use the checked dependency-resolution template", code="REPLAY_PROVISIONING_UNSUPPORTED")
        if instruction not in {"COPY", "ADD"}:
            continue
        stage = None
        while value.startswith("--"):
            option, separator, value = value.partition(" ")
            if not separator or not option.startswith(("--from=", "--chown=", "--chmod=")):
                unsupported()
                value = ""
                break
            if option.startswith("--from="):
                stage = option.split("=", 1)[1]
            value = value.lstrip()
        try:
            sources = json.loads(value) if value.startswith("[") else shlex.split(value)
        except (ValueError, TypeError):
            unsupported()
            continue
        if not isinstance(sources, list) or len(sources) < 2 or any(not isinstance(item, str) for item in sources):
            unsupported()
            continue
        if stage is not None:
            if not (stage in stages and stages[stage] < stage_count - 1) and not (stage.isdigit() and int(stage) < stage_count - 1):
                unsupported()
            continue
        for source in sources[:-1]:
            if not source or any(char in source for char in "$*?[]<>\\") or "://" in source:
                unsupported()
                continue
            if PurePosixPath(source).is_absolute() or ".." in PurePosixPath(source).parts:
                fail("REPLAY_INPUT_UNSAFE: Dockerfile source must stay inside the delivered build context", code="REPLAY_INPUT_UNSAFE")
                continue
            candidate = context / source
            checked = replay_input_path(bundle_dir, context, source, directory=candidate.is_dir())
            if checked.is_dir():
                for child in checked.rglob("*"):
                    replay_input_path(bundle_dir, bundle_dir, child.relative_to(bundle_dir).as_posix(), directory=child.is_dir())


def validate_compose_static_paths(compose_file: Path, bundle_dir: Path, *, project_dir: Path | None = None,
                                  services: dict | None = None, require_standalone: bool = False) -> None:
    replay_input_path(bundle_dir, compose_file.parent, compose_file.name)
    data = load_replay_compose(compose_file)
    for service in (services if services is not None else data.get("services", {})).values():
        if not isinstance(service, dict) or "build" not in service:
            continue
        build = service["build"]
        if isinstance(build, str):
            context, dockerfile = build, "Dockerfile"
        elif isinstance(build, dict):
            context, dockerfile = build.get("context", "."), build.get("dockerfile", "Dockerfile")
            if "dockerfile_inline" in build:
                if require_standalone and ("dockerfile" in build or not isinstance(build["dockerfile_inline"], str)):
                    fail("REPLAY_PROVISIONING_UNSUPPORTED: ambiguous inline Dockerfile input", code="REPLAY_PROVISIONING_UNSUPPORTED")
                dockerfile = None
        else:
            fail("REPLAY_INPUT_INVALID: invalid Compose build definition", code="REPLAY_INPUT_INVALID")
            continue
        if not isinstance(context, str) or (dockerfile is not None and not isinstance(dockerfile, str)):
            fail("REPLAY_INPUT_INVALID: build paths must be strings", code="REPLAY_INPUT_INVALID")
            continue
        directory = replay_input_path(bundle_dir, project_dir or compose_file.parent, context, directory=True)
        if dockerfile is not None:
            dockerfile_path = replay_input_path(bundle_dir, directory, dockerfile)
            ignore = dockerfile_path.with_name(dockerfile_path.name + ".dockerignore")
            if require_standalone and (ignore.exists() or ignore.is_symlink()):
                fail("REPLAY_PROVISIONING_UNSUPPORTED: Dockerfile-specific ignore files are outside qualification", code="REPLAY_PROVISIONING_UNSUPPORTED")
            if dockerfile_path.is_file():
                validate_dockerfile_local_inputs(bundle_dir, directory, dockerfile_path.read_text(encoding="utf-8"), require_standalone=require_standalone)
        elif isinstance(build.get("dockerfile_inline"), str):
            validate_dockerfile_local_inputs(bundle_dir, directory, build["dockerfile_inline"], require_standalone=require_standalone)
    lines = compose_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    env_entries = collect_env_file_entries(lines)
    for line_number, env_path in env_entries:
        validate_compose_local_path(compose_file, bundle_dir, env_path, f"env_file on line {line_number}",
                                    must_be_file=True, project_dir=project_dir)

    for line_number, kind, value in collect_volume_entries(lines):
        source = short_volume_source(value) if kind == "short" else value
        if not source:
            continue
        if kind == "short" and not is_pathish_volume_source(source, kind):
            continue
        if kind not in {"short", "bind"} and not is_pathish_volume_source(source, kind):
            continue
        validate_compose_local_path(compose_file, bundle_dir, source, f"volume source on line {line_number}",
                                    project_dir=project_dir)


def docker_compose_available() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    proc = subprocess.run([docker, "compose", "version"], capture_output=True, text=True, timeout=15)
    return proc.returncode == 0


def validate_docker_compose_config(compose_file: Path) -> None:
    if not docker_compose_available():
        warn(f"Docker Compose config check skipped for {compose_file.name} because `docker compose` is unavailable.")
        return
    proc = subprocess.run(
        ["docker", "compose", "-f", str(compose_file), "config"],
        cwd=compose_file.parent,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        fail(f"Docker Compose static config check failed for {compose_file.name}: {output}")


def validate_attachment_compose_files(attachments_dir: Path, bundle_dir: Path) -> None:
    for compose_file in sorted(path for path in attachments_dir.rglob("*") if path.is_file() and COMPOSE_FILE_PATTERN.match(path.name)):
        validate_no_absolute_paths(compose_file.read_text(encoding="utf-8", errors="ignore"))
        validate_compose_static_paths(compose_file, bundle_dir)
        validate_docker_compose_config(compose_file)


def split_markdown_paragraphs(text: str) -> list[str]:
    paragraphs: list[str] = []
    current: list[str] = []
    in_fence = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            if current:
                paragraphs.append(" ".join(current).strip())
                current = []
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not stripped:
            if current:
                paragraphs.append(" ".join(current).strip())
                current = []
            continue
        current.append(stripped)
    if current:
        paragraphs.append(" ".join(current).strip())
    return paragraphs


def looks_like_technical_fragment(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    if any(pattern.search(stripped) for pattern in TECHNICAL_TEXT_PATTERNS):
        return True
    punctuation = sum(1 for char in stripped if char in "/:_=|{}[]<>`$\\")
    if punctuation >= 4:
        return True
    return False


def looks_like_long_english_prose(text: str) -> bool:
    stripped = re.sub(r"^[#>*\-\s\d.、)）]+", "", text.strip())
    if not stripped:
        return False
    if any("\u4e00" <= ch <= "\u9fff" for ch in stripped):
        return False
    if looks_like_technical_fragment(stripped):
        return False
    words = re.findall(r"\b[A-Za-z]{2,}\b", stripped)
    if len(words) < 16:
        return False
    letters = sum(1 for ch in stripped if ch.isalpha())
    ascii_letters = sum(1 for ch in stripped if ("a" <= ch.lower() <= "z"))
    if letters and ascii_letters / letters < 0.85:
        return False
    if not re.search(r"[.!?]\s+[A-Z]", stripped) and len(words) < 24:
        return False
    natural_markers = {
        "the",
        "this",
        "that",
        "with",
        "without",
        "attacker",
        "server",
        "vulnerability",
        "endpoint",
        "request",
        "response",
        "because",
        "allows",
        "could",
        "should",
        "impact",
        "security",
    }
    hits = sum(1 for word in words if word.lower() in natural_markers)
    return hits >= 4


def validate_no_untranslated_english_text(
    lines: list[str], markdown_texts: list[tuple[str, str]], language: str, quoted_paragraphs: set[int] | None = None,
) -> None:
    if language != "zh-CN":
        return
    for index, line in enumerate(lines, start=1):
        if index - 1 in (quoted_paragraphs or set()):
            continue
        if looks_like_long_english_prose(line):
            fail(
                "zh-CN report contains a long English natural-language paragraph in DOCX "
                f"paragraph {index}; translate reviewer-facing prose and keep only technical tokens in English"
            )
    for label, text in markdown_texts:
        for para_index, paragraph in enumerate(split_markdown_paragraphs(text), start=1):
            if looks_like_long_english_prose(paragraph):
                fail(
                    f"zh-CN artifact {label} contains a long English natural-language paragraph "
                    f"near paragraph {para_index}; translate reviewer-facing prose and keep commands, URLs, "
                    "headers, JSON keys, CVSS vectors, and oracle tokens as technical text only"
                )


def explicit_structured_values(*containers: object, fields: tuple[str, ...]) -> dict[str, str]:
    values: dict[str, str] = {}
    for container in containers:
        if not isinstance(container, dict):
            continue
        for field in fields:
            value = str(container.get(field) or "").strip()
            if value:
                values[field] = value
        nested = container.get("verification_evidence")
        if isinstance(nested, dict):
            for field in fields:
                value = str(nested.get(field) or "").strip()
                if value:
                    values[field] = value
    return values


def validate_structured_material_consistency(
    bundle_dir: Path,
    finding: dict[str, object] | None,
    evidence: dict[str, object],
    docx_text_value: str,
    supplement_text: str,
    root_scripts: list[str],
) -> None:
    finding_obj = finding or {}
    target_values = explicit_structured_values(finding_obj, evidence, fields=STRUCTURED_TARGET_FIELDS)
    material_texts = [docx_text_value, supplement_text]
    for script_name in root_scripts:
        path = bundle_dir / script_name
        if path.exists():
            material_texts.append(path.read_text(encoding="utf-8", errors="ignore"))
    attachments_dir = bundle_dir / "attachments"
    if attachments_dir.exists():
        for path in sorted(attachments_dir.rglob("*")):
            if path.is_file() and is_shell_script(path):
                material_texts.append(path.read_text(encoding="utf-8", errors="ignore"))
    combined = "\n".join(material_texts)
    for field, value in target_values.items():
        if value not in combined:
            fail(
                f"structured {field} from findings/verification-evidence does not appear in reviewer-facing "
                "DOCX, supplement, PoC, or recording script material"
            )

    docker_command = str(evidence.get("docker_command") or "").strip()
    if docker_command:
        docker_material = "\n".join([docx_text_value, supplement_text] + [
            (bundle_dir / script_name).read_text(encoding="utf-8", errors="ignore")
            for script_name in root_scripts
            if (bundle_dir / script_name).exists()
        ])
        if docker_command not in docker_material:
            warn(
                "verification-evidence.json docker_command is not repeated exactly in the DOCX, "
                "supplement, or recording script; keep future generated artifacts aligned when possible"
            )


def collect_exact_narrative_values(finding: dict[str, object] | None, evidence: dict[str, object]) -> dict[str, str]:
    values: dict[str, str] = {}
    containers: list[object] = [finding or {}, evidence]
    if isinstance(finding, dict):
        containers.extend(
            item for item in (
                finding.get("impact"),
                finding.get("verification_evidence"),
                finding.get("root_cause_details"),
            )
            if isinstance(item, dict)
        )
    for container in containers:
        if not isinstance(container, dict):
            continue
        for field in STRUCTURED_NARRATIVE_FIELDS:
            value = container.get(field)
            if not isinstance(value, str):
                continue
            text = value.strip()
            if 8 <= len(text) <= 220:
                values.setdefault(field, text)
    direct_marker = str(evidence.get("direct_impact_marker") or "").strip()
    if direct_marker:
        values["direct_impact_marker"] = direct_marker
    return values


def validate_exact_narrative_synchronization(
    finding: dict[str, object] | None,
    evidence: dict[str, object],
    reviewer_story_text: str,
) -> None:
    values = collect_exact_narrative_values(finding, evidence)
    for field, value in values.items():
        if value not in reviewer_story_text:
            fail(
                f"structured narrative field {field} is not synchronized into reviewer-facing artifacts: {value}"
            )


def validate_success_evidence(text: str, language: str, *, label: str = "report") -> None:
    if language == "zh-CN":
        required_anchors = ["结果证据："] if label == "report" else ["结果证据：", "关键成功证据"]
        success_signals = ["攻击成功", "成功读取", "成功获取", "VULNERABILITY CONFIRMED", "ATTACK SUCCESS", "实际结果："]
    else:
        required_anchors = ["Evidence:"] if label == "report" else ["Evidence:", "Key Success Evidence"]
        success_signals = [
            "attack success",
            "successfully read",
            "successful read",
            "successfully retrieved",
            "successful retrieval",
            "vulnerability confirmed",
            "observed result:",
            "sensitive-file read",
            "proof",
        ]
    lowered = text.lower()
    if not any(anchor in text for anchor in required_anchors):
        fail(f"{label} must contain an explicit success-evidence block: {' / '.join(required_anchors)}")
    if not any(signal.lower() in lowered for signal in success_signals):
        fail(f"{label} is missing a clear success oracle proving reproduction or exploitation succeeded")


def extract_poc_labels(text: str) -> set[int]:
    labels: set[int] = set()
    for match in POC_LABEL_PATTERN.finditer(text or ""):
        try:
            labels.add(int(match.group(1)))
        except ValueError:
            continue
    return labels


def warn_poc_label_consistency(
    bundle_dir: Path,
    docx_text_value: str,
    note_text: str,
    supplement_text: str,
    evidence: dict[str, object],
    root_scripts: list[str],
) -> None:
    evidence_text = json.dumps(evidence, ensure_ascii=False, sort_keys=True)
    reviewer_labels = extract_poc_labels("\n".join([docx_text_value, note_text, supplement_text, evidence_text]))
    if not reviewer_labels:
        return
    script_texts = []
    for script_name in root_scripts:
        script_path = bundle_dir / script_name
        if script_path.exists():
            script_texts.append(script_path.read_text(encoding="utf-8", errors="ignore"))
    script_labels = extract_poc_labels("\n".join(script_texts))
    highest_reviewer = max(reviewer_labels)
    highest_script = max(script_labels) if script_labels else 0
    if highest_reviewer > highest_script:
        warn(
            f"root recording script appears to miss the highest PoC label: reviewer-facing materials mention "
            f"PoC-{highest_reviewer}, but root scripts only mention up to "
            f"{'PoC-' + str(highest_script) if highest_script else 'no PoC labels'}"
        )


def warn_recording_video_staleness(bundle_dir: Path, material_paths: list[Path]) -> None:
    videos = sorted(
        path for path in bundle_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in VIDEO_SUFFIXES
    )
    if not videos:
        return
    newest_material = max(
        (path.stat().st_mtime for path in material_paths if path.exists() and path.is_file()),
        default=0.0,
    )
    for video in videos:
        if newest_material > video.stat().st_mtime + 1:
            warn(
                "recording appears older than current reproduction script or report material: "
                + video.relative_to(bundle_dir).as_posix()
            )


def run_command(command: list[str]) -> tuple[int, str]:
    proc = subprocess.run(command, capture_output=True, text=True)
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, output.strip()


def optional_file_and_unzip_checks(docx_path: Path) -> None:
    if shutil.which("file"):
        code, output = run_command(["file", str(docx_path)])
        if code != 0:
            fail(f"`file` check failed: {output}")
        if "OOXML" not in output and "Microsoft Word 2007+" not in output and "Zip archive data" not in output:
            fail(f"`file` output does not look like a Word OOXML document: {output}")
    if shutil.which("unzip"):
        code, output = run_command(["unzip", "-t", str(docx_path)])
        if code != 0:
            fail(f"`unzip -t` failed: {output}")


def optional_libreoffice_check(docx_path: Path) -> None:
    soffice = shutil.which("soffice")
    if not soffice:
        print("WARN: LibreOffice check skipped because `soffice` is not installed.")
        return
    with tempfile.TemporaryDirectory(prefix="asr-soffice-") as tempdir:
        command = [
            soffice,
            "--headless",
            "--convert-to",
            "pdf",
            "--outdir",
            tempdir,
            str(docx_path),
        ]
        code, output = run_command(command)
        if code != 0:
            fail(f"LibreOffice conversion failed: {output}")
        generated = list(Path(tempdir).glob("*.pdf"))
        if not generated:
            fail("LibreOffice conversion did not produce a PDF output")


def optional_markitdown_check(docx_path: Path) -> None:
    executable = shutil.which("markitdown")
    if not executable:
        print("WARN: MarkItDown check skipped because `markitdown` is not installed.")
        return
    code, output = run_command([executable, str(docx_path)])
    if code != 0:
        fail(f"MarkItDown extraction failed: {output}")
    if not output.strip():
        fail("MarkItDown extraction returned empty output")


def display_bundle_path(bundle_dir: Path) -> str:
    try:
        return bundle_dir.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(bundle_dir)


def all_errors_payload(bundle_dir: Path, issues: list[ValidationIssue]) -> dict[str, object]:
    return {
        "schema_version": 1,
        "valid": not any(issue.severity == "error" for issue in issues),
        "bundle_dir": display_bundle_path(bundle_dir),
        "issues": [issue.as_dict() for issue in issues],
    }


def write_all_errors_payload(path: Path, payload: dict[str, object]) -> None:
    if not path.parent.exists():
        raise SystemExit(f"VALIDATION FAILED: --output-errors parent directory does not exist: {path.parent}")
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def emit_all_errors_result(
    args: argparse.Namespace,
    bundle_dir: Path,
    collector: IssueCollector,
) -> None:
    payload = all_errors_payload(bundle_dir, collector.issues)
    if args.output_errors:
        write_all_errors_payload(Path(args.output_errors).expanduser(), payload)
    if args.json and not args.output_errors:
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    elif not args.json:
        if payload["valid"]:
            print(f"OK: final bundle validation found no collected issues: {payload['bundle_dir']}")
        else:
            print(f"FAILED: final bundle validation found {len(collector.issues)} issue(s): {payload['bundle_dir']}")
            for issue in collector.issues:
                print(f"[{issue.severity}] {issue.code} at {issue.path}")
                print(f"  {issue.message}")
                print(f"  fix: {issue.fix}")


def finish_all_errors_if_needed(args: argparse.Namespace, bundle_dir: Path, collector: IssueCollector | None) -> bool:
    if collector is None:
        return False
    emit_all_errors_result(args, bundle_dir, collector)
    if any(issue.severity == "error" for issue in collector.issues):
        raise SystemExit(1)
    return True


def main() -> None:
    global ACTIVE_ISSUE_COLLECTOR
    args = parse_args()
    variant_modes = [bool(args.variant_seed_card), bool(args.variant_candidates)]
    if args.output_errors and not args.all_errors:
        fail("--output-errors requires --all-errors")
    if args.json and not args.all_errors and not any(variant_modes):
        fail("--json for confirmed bundle validation requires --all-errors")
    collector: IssueCollector | None = None
    if sum(1 for enabled in variant_modes if enabled) > 1:
        fail("use only one of --variant-seed-card or --variant-candidates")
    if args.variant_seed_draft and not args.variant_seed_card:
        fail("--variant-seed-draft is only valid with --variant-seed-card")
    if args.variant_seed_card:
        seed_card_path = Path(args.variant_seed_card).expanduser()
        workspace_dir = Path(args.workspace_dir).expanduser() if args.workspace_dir else None
        cards = load_variant_seed_cards(seed_card_path)
        for card in cards:
            validate_variant_seed_card(
                card,
                final=not args.variant_seed_draft,
                workspace_dir=workspace_dir,
                seed_card_path=seed_card_path,
            )
        print(f"VARIANT SEED VALIDATION PASSED: {args.variant_seed_card}")
        print(f"cards={len(cards)}")
        print(f"mode={'draft' if args.variant_seed_draft else 'final'}")
        return
    if args.variant_candidates:
        records = load_variant_candidate_records(Path(args.variant_candidates).expanduser())
        validate_variant_candidate_records(records)
        print(f"VARIANT CANDIDATE VALIDATION PASSED: {args.variant_candidates}")
        print(f"candidates={len(records)}")
        return
    if not args.bundle_dir:
        fail("--bundle-dir is required unless --variant-seed-card or --variant-candidates is used")
    bundle_dir = Path(args.bundle_dir).expanduser().resolve()
    if args.all_errors:
        collector = IssueCollector(all_errors=True)
        ACTIVE_ISSUE_COLLECTOR = collector
    try:
        if not bundle_dir.exists() or not bundle_dir.is_dir():
            fail(f"bundle directory does not exist: {bundle_dir}")
        if args.require_standalone_replay:
            validate_standalone_replay_inputs(bundle_dir)
        from original_input_evidence import validate_original_input
        try:
            validate_original_input(bundle_dir, required=args.require_original_input)
        except ValueError as exc:
            fail(str(exc), code="ORIGINAL_INPUT_INVALID")
        validate_bundle_cleanliness(bundle_dir)
        workspace_dir = validate_workspace_metadata(bundle_dir)

        docx_path = find_single([p for p in bundle_dir.glob("*.docx") if p.is_file()], "report docx")
        markdown_paths = [p for p in bundle_dir.glob("*.md") if p.is_file()]
        expected_note_name = f"{docx_path.stem}{'_attachment_index.md' if args.language == 'en-US' else '_附件目录说明.md'}" if args.language != "auto" else None
        if expected_note_name:
            attachment_candidates = [p for p in markdown_paths if p.name == expected_note_name]
        else:
            attachment_candidates = [p for p in markdown_paths if p.name.endswith("_附件目录说明.md") or p.name.endswith("_attachment_index.md")]
        note_path = find_single(attachment_candidates, "attachment note markdown")

        validate_docx_container(docx_path)
        optional_file_and_unzip_checks(docx_path)

        lines = docx_text(docx_path)
        if not lines:
            fail("report docx has no readable text paragraphs")

        language = detect_language(docx_path, lines, note_path) if args.language == "auto" else args.language
        validate_output_filenames(docx_path, note_path, language)
        supplement_name = expected_supplement_filename(docx_path, language)
        supplement_path = find_single([p for p in markdown_paths if p.name == supplement_name], "reproduction supplement markdown")
        validate_required_headings(lines, language)
        validate_quality_gate(lines, language)
        supplement_text = validate_reproduction_supplement(supplement_path, language)
        exploitability_text = validate_real_world_exploitability(lines, supplement_text, language)
        validate_report_depth(lines, language)
        findings_path = resolve_findings_path(bundle_dir)
        project_name = ""
        title_tokens: list[str] = []
        selected_finding: dict[str, object] | None = None
        if findings_path is not None and findings_path.exists():
            defaults, selected_finding = load_selected_finding(findings_path, bundle_dir.name, workspace_dir)
            if selected_finding is not None:
                validate_declared_root_artifacts(bundle_dir, selected_finding)
        quoted_paragraphs = verified_source_quote_paragraphs(bundle_dir, docx_path, lines, selected_finding, language)
        validate_code_context_section(lines, language, quoted_paragraphs)
        validate_bundle_identity(bundle_dir, lines, workspace_dir)
        if findings_path is not None and findings_path.exists():
            project_name, title_tokens, selected_finding = load_bundle_identity(findings_path, bundle_dir.name, workspace_dir)
            validate_finding_vulnerability_name(selected_finding)
            validate_severity_consistency(bundle_dir, docx_path, selected_finding, language)
            validate_report_body_severity_consistency(bundle_dir, docx_path, lines, selected_finding, language)
            validate_title_auth_cvss_consistency(bundle_dir, docx_path, lines, selected_finding)
        verification_evidence = validate_verification_evidence(bundle_dir, selected_finding)
        if selected_finding is not None:
            validate_runtime_scope(defaults, selected_finding, verification_evidence, workspace_dir)

        prose_lines = [line for index, line in enumerate(lines) if index not in quoted_paragraphs]
        prose_text = "\n".join(prose_lines)
        combined_text = "\n".join(lines)
        if "CVSS 2.0" in combined_text:
            fail("CVSS 2.0 is not allowed; use CVSS 4.0 by default or CVSS 3.1 when required")
        validate_no_absolute_paths(combined_text)
        validate_no_non_standalone_paths(combined_text, "report docx")
        validate_no_placeholder_text(prose_text, language, "report docx")
        validate_no_raw_structured_objects(combined_text, "report docx")
        validate_mutable_runtime_identity(combined_text, "report docx")
        validate_relative_attachment_refs(combined_text, bundle_dir)
        reviewer_addendum_text = validate_reviewer_evidence_addendum(bundle_dir, language)
        validate_attachment_note(note_path, language)
        note_text = note_path.read_text(encoding="utf-8")
        validate_no_raw_structured_objects(note_text, "attachment note")
        validate_no_raw_structured_objects(supplement_text, "reproduction supplement")
        validate_no_raw_structured_objects(reviewer_addendum_text, "reviewer evidence addendum")
        validate_mutable_runtime_identity(note_text, "attachment note")
        validate_mutable_runtime_identity(supplement_text, "reproduction supplement")
        validate_mutable_runtime_identity(reviewer_addendum_text, "reviewer evidence addendum")
        validate_no_untranslated_english_text(
            lines,
            [(path.name, path.read_text(encoding="utf-8")) for path in markdown_paths],
            language,
            quoted_paragraphs,
        )
        validate_no_placeholder_text(note_text, language, "attachment note")
        validate_no_placeholder_text(supplement_text, language, "reproduction supplement")
        validate_no_non_standalone_paths(note_text, "attachment note")
        validate_no_non_standalone_paths(supplement_text, "reproduction supplement")
        root_scripts = validate_bundle_root_scripts(bundle_dir, note_text)
        try:
            validate_original_input(bundle_dir, required=args.require_original_input or bool(selected_finding and "original_input" in selected_finding), language=language)
        except ValueError as exc:
            fail(str(exc), code="ORIGINAL_INPUT_INVALID")
        if project_name:
            validate_material_identity(supplement_text, f"reproduction supplement {supplement_path.name}", project_name, title_tokens)
            for script_name in root_scripts:
                script_text = (bundle_dir / script_name).read_text(encoding="utf-8")
                validate_material_identity(script_text, f"bundle root script {script_name}", project_name, title_tokens)
                validate_language_consistency(
                    script_text,
                    f"bundle root script {script_name}",
                    language,
                    expected_markers=ZH_REVIEW_MARKERS if language == "zh-CN" else EN_REVIEW_MARKERS,
                    opposite_markers=EN_REVIEW_MARKERS if language == "zh-CN" else ZH_REVIEW_MARKERS,
                )
        validate_success_evidence(combined_text, language, label="report")
        validate_success_evidence(supplement_text, language, label="reproduction supplement")

        attachments_dir = bundle_dir / "attachments"
        if not attachments_dir.exists():
            fail("confirmed bundle must include an attachments/ directory, even when the reproduction helper is at bundle root")
        if not attachments_dir.is_dir():
            fail("attachments exists but is not a directory")
        if not any(path.is_file() for path in attachments_dir.rglob("*")):
            fail("attachments/ must contain at least one evidence, PoC, Docker, or supporting file")
        validate_attachment_shell_scripts(attachments_dir, bundle_dir)
        validate_attachment_compose_files(attachments_dir, bundle_dir)
        attachment_script_texts = [
            path.read_text(encoding="utf-8", errors="ignore")
            for path in sorted(attachments_dir.rglob("*"))
            if path.is_file() and is_shell_script(path)
        ]
        root_script_paths = [bundle_dir / script_name for script_name in root_scripts]
        root_script_texts = [
            path.read_text(encoding="utf-8", errors="ignore")
            for path in root_script_paths
            if path.exists()
        ]
        reviewer_index_text, _reviewer_index = validate_reviewer_evidence_index(
            bundle_dir,
            verification_evidence,
            combined_text,
            note_text,
            supplement_text,
            reviewer_addendum_text,
        )
        validate_source_bound_validity_material(
            bundle_dir,
            selected_finding,
            verification_evidence,
            _reviewer_index,
            combined_text,
            prose_lines=prose_lines,
            language=language,
        )
        validate_replay_log_evidence_registration(
            bundle_dir,
            root_script_paths,
            verification_evidence,
            _reviewer_index,
        )
        reviewer_story_text = "\n".join(
            [
                combined_text,
                note_text,
                supplement_text,
                reviewer_addendum_text,
                reviewer_index_text,
                json.dumps(verification_evidence, ensure_ascii=False, sort_keys=True),
                *root_script_texts,
                *attachment_script_texts,
            ]
        )
        reviewer_summary_text = "\n".join(
            [
                combined_text,
                note_text,
                supplement_text,
                reviewer_addendum_text,
                reviewer_index_text,
                json.dumps(verification_evidence, ensure_ascii=False, sort_keys=True),
            ]
        )
        validate_no_non_standalone_paths(reviewer_story_text, "reviewer-facing bundle material")
        validate_mutable_runtime_identity(reviewer_story_text, "reviewer-facing bundle material")
        validate_reviewer_story_gates(reviewer_story_text)
        validate_direct_impact_evidence(
            "\n".join(
                [
                    reviewer_index_text,
                    json.dumps(verification_evidence, ensure_ascii=False, sort_keys=True),
                    *root_script_texts,
                    *attachment_script_texts,
                ]
            ),
            exploitability_text,
            language,
        )
        validate_ssrf_direct_impact_evidence(reviewer_story_text)
        validate_claim_oracle_consistency(reviewer_story_text)
        validate_marker_synchronization(
            bundle_dir,
            root_script_paths,
            verification_evidence,
            _reviewer_index,
            reviewer_story_text,
        )
        validate_time_based_proof_drift(reviewer_summary_text)
        validate_local_helper_references(bundle_dir, "\n".join([supplement_text, reviewer_index_text]))
        validate_poc_attacker_capability_boundary(
            "\n".join(
                [
                    combined_text,
                    note_text,
                    supplement_text,
                    reviewer_addendum_text,
                    reviewer_index_text,
                    json.dumps(verification_evidence, ensure_ascii=False, sort_keys=True),
                    *root_script_texts,
                    *attachment_script_texts,
                ]
            ),
            exploitability_text,
            language,
        )
        warn_poc_label_consistency(
            bundle_dir,
            combined_text,
            note_text,
            supplement_text,
            verification_evidence,
            root_scripts,
        )
        warn_recording_video_staleness(
            bundle_dir,
            [docx_path, note_path, supplement_path, bundle_dir / "verification-evidence.json", *root_script_paths],
        )
        validate_structured_material_consistency(
            bundle_dir,
            selected_finding,
            verification_evidence,
            combined_text,
            supplement_text,
            root_scripts,
        )
        validate_exact_narrative_synchronization(
            selected_finding,
            verification_evidence,
            reviewer_story_text,
        )
        warn_attachment_hygiene(bundle_dir, [combined_text, note_text, supplement_text], verification_evidence)

        if args.all_errors:
            if collector is None:
                collector = IssueCollector(all_errors=True)
            emit_all_errors_result(args, bundle_dir, collector)
            if any(issue.severity == "error" for issue in collector.issues):
                raise SystemExit(1)
            return

        if args.with_libreoffice:
            optional_libreoffice_check(docx_path)
        if args.with_markitdown:
            optional_markitdown_check(docx_path)

        if args.write_audit_event:
            write_bundle_validated_event(
                workspace_dir,
                bundle_dir,
                language,
                docx_path,
                note_path,
                supplement_path,
                verification_evidence,
            )

        print(f"VALIDATION PASSED: {bundle_dir}")
        print(f"language={language}")
        print(f"docx={docx_path.name}")
        print(f"attachment_note={note_path.name}")
        print(f"reproduction_supplement={supplement_path.name}")
        print(f"attachments_present={'yes' if attachments_dir.exists() else 'no'}")
        print(f"bundle_root_scripts={','.join(root_scripts) if root_scripts else 'none'}")
    except CollectedValidationFailure:
        finish_all_errors_if_needed(args, bundle_dir, collector)
        raise SystemExit(1)
    finally:
        ACTIVE_ISSUE_COLLECTOR = None


if __name__ == "__main__":
    main()
