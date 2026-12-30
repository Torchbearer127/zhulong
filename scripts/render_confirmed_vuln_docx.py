#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import sys
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    from docx import Document
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt
except ModuleNotFoundError as exc:
    raise SystemExit(
        "python-docx is required. Install it with `python3 -m pip install python-docx` and rerun."
    ) from exc


LANGUAGE_ALIASES = {
    "zh": "zh-CN",
    "zh-cn": "zh-CN",
    "zh-hans": "zh-CN",
    "cn": "zh-CN",
    "chinese": "zh-CN",
    "中文": "zh-CN",
    "en": "en-US",
    "en-us": "en-US",
    "en-gb": "en-US",
    "english": "en-US",
    "英文": "en-US",
}


REPLAY_LOG_RELATIVE_PATH = "attachments/evidence/replay-output.log"
RUNTIME_REPLAY_LOG_RELATIVE_PATH = "attachments/evidence/replay-runtime-output.log"

try:
    from recording_identity import canonical_identity_from_documents
except ImportError:  # pragma: no cover - direct package imports use the script directory.
    canonical_identity_from_documents = None  # type: ignore[assignment]


L10N = {
    "zh-CN": {
        "report_suffix": "漏洞报告.docx",
        "report_title": "{project_name} 库存在 {vuln_type} 漏洞报告",
        "attachment_notes_suffix": "_附件目录说明.md",
        "supplement_note_suffix": "_补充复现说明.md",
        "impact_versions": "影响版本",
        "vuln_description": "漏洞描述",
        "risk_assessment": "漏洞危险性评估",
        "analysis": "漏洞分析",
        "attacker_condition": "攻击者条件",
        "server_condition": "服务端条件",
        "security_impact": "安全影响",
        "real_world_exploitability": "实际场景中的危害与利用方式",
        "practical_scenario": "实际使用场景",
        "attacker_path": "攻击者路径",
        "trigger_chain": "触发调用链",
        "direct_impact": "直接危害证明",
        "verified_boundary": "影响边界",
        "reproduction": "漏洞复现",
        "final_verdict": "最终判定：",
        "code_context": "关键代码上下文",
        "env_files": "验证环境关键文件",
        "repro_pending": "复现步骤待补充。",
        "related_artifacts": "相关文件/产物：",
        "commands": "执行命令：",
        "expected": "预期结果：",
        "observed": "实际结果：",
        "notes": "补充说明：",
        "results": "结果证据：",
        "attachment_notes_title": "# 附件目录说明",
        "report_for": "对应报告：{name}",
        "directory_structure": "## 目录结构",
        "report_body": "- `{name}`：漏洞确认报告正文。",
        "attachments_dir": "- `attachments/`：复现所需附件目录。",
        "attachment_usage": "## 附件用途说明",
        "supplement_title": "# {project_name} {vuln_type} 漏洞补充复现说明",
        "supplement_goal": "## 一、补充目的",
        "supplement_env": "## 二、复现环境",
        "supplement_shortest_path": "## 三、建议的最短复现路径",
        "supplement_evidence": "## 四、关键成功证据",
        "supplement_real_world": "## 五、实际场景中的危害与利用方式",
        "supplement_bundle": "## 六、补充材料说明",
        "supplement_conclusion": "## 七、结论",
        "supplement_docker_only": "本次补充材料默认以 Docker 或 Docker Compose 方式完成验证，不应回退到宿主机直接执行攻击流量。",
        "supplement_shortest_with_script": "建议优先使用打包目录根部的最小复现脚本：`{script}`",
        "supplement_shortest_without_script": "若未提供 bundle 根复现脚本，请按报告中的 Docker 复现步骤逐条执行。",
        "supplement_bundle_scripts": "补充材料中包含可直接录屏或复核的 bundle 根脚本：",
        "supplement_bundle_attachments": "复现依赖的附件文件保存在 `attachments/` 目录内。",
        "supplement_evidence_missing": "关键成功证据待补充。建议明确写出能够证明“漏洞复现成功”或“攻击成功”的输出片段。",
        "supplement_conclusion_default": "经 Docker 隔离环境复现，报告中所述问题可以稳定验证；建议在提交时同步附上最小复现脚本、附件目录说明及录屏视频。",
        "attachment_missing": "用途待补充。",
        "original_path": "- 原始路径：`{path}`",
        "purpose": "- 用途：{purpose}",
        "purpose_inline": "用途：{purpose}",
        "note_inline": "说明：{note}",
        "analysis_pending": "漏洞分析待补充。",
        "assessment_pending": "评估依据待补充。",
        "verdict_pending": "最终判定待补充。",
        "impact_package": "影响包",
        "impact_component": "影响组件",
        "impact_versions_label": "影响版本",
        "repo_url": "仓库链接",
        "cvss4_vector": "CVSS 4.0 向量",
        "cvss31_vector": "CVSS 3.1 向量",
        "base_score": "基础评分",
        "severity": "等级判定",
    },
    "en-US": {
        "report_suffix": "_report.docx",
        "report_title": "{project_name} {vuln_type} Vulnerability Report",
        "attachment_notes_suffix": "_attachment_index.md",
        "supplement_note_suffix": "_reproduction_note.md",
        "impact_versions": "Affected Versions",
        "vuln_description": "Vulnerability Description",
        "risk_assessment": "Risk Assessment",
        "analysis": "Vulnerability Analysis",
        "attacker_condition": "Attacker Condition",
        "server_condition": "Server Condition",
        "security_impact": "Security Impact",
        "real_world_exploitability": "Real-World Exploitability",
        "practical_scenario": "Practical scenario",
        "attacker_path": "Attacker path",
        "trigger_chain": "Trigger / call chain",
        "direct_impact": "Direct impact proof",
        "verified_boundary": "Impact boundary",
        "reproduction": "Reproduction",
        "final_verdict": "Final Verdict:",
        "code_context": "Key Code Context",
        "env_files": "Key Verification Environment Files",
        "repro_pending": "Reproduction steps are not provided yet.",
        "related_artifacts": "Related Files / Artifacts:",
        "commands": "Commands:",
        "expected": "Expected Result:",
        "observed": "Observed Result:",
        "notes": "Additional Notes:",
        "results": "Evidence:",
        "attachment_notes_title": "# Attachment Index",
        "report_for": "Report: {name}",
        "directory_structure": "## Directory Structure",
        "report_body": "- `{name}`: vulnerability report document.",
        "attachments_dir": "- `attachments/`: bundled files required for reproduction.",
        "attachment_usage": "## Attachment Usage",
        "supplement_title": "# {project_name} {vuln_type} Reproduction Supplement",
        "supplement_goal": "## 1. Purpose",
        "supplement_env": "## 2. Verification Environment",
        "supplement_shortest_path": "## 3. Recommended Shortest Reproduction Path",
        "supplement_evidence": "## 4. Key Success Evidence",
        "supplement_real_world": "## 5. Practical Impact and Exploitation Path",
        "supplement_bundle": "## 6. Bundled Materials",
        "supplement_conclusion": "## 7. Conclusion",
        "supplement_docker_only": "This supplement is intended for Docker or Docker Compose based verification and must not fall back to direct host-side exploit traffic.",
        "supplement_shortest_with_script": "Prefer the bundle-root minimal reproduction helper script: `{script}`",
        "supplement_shortest_without_script": "If no bundle-root helper script is provided, follow the Docker reproduction steps in the report in the same order.",
        "supplement_bundle_scripts": "The bundle includes root-level scripts for direct screen recording or reviewer re-check:",
        "supplement_bundle_attachments": "Supporting reproduction artifacts are bundled under `attachments/`.",
        "supplement_evidence_missing": "Key success evidence is not populated yet. Add exact output lines proving successful reproduction or successful exploitation.",
        "supplement_conclusion_default": "Docker-based verification confirms that the reported issue can be reproduced reliably. Ship the minimal reproduction script, attachment index, and screen-recording proof together when submitting.",
        "attachment_missing": "Purpose is not provided yet.",
        "original_path": "- Original Path: `{path}`",
        "purpose": "- Purpose: {purpose}",
        "purpose_inline": "Purpose: {purpose}",
        "note_inline": "Note: {note}",
        "analysis_pending": "Analysis is not provided yet.",
        "assessment_pending": "Assessment rationale is not provided yet.",
        "verdict_pending": "Final verdict is not provided yet.",
        "impact_package": "Package",
        "impact_component": "Component",
        "impact_versions_label": "Affected Versions",
        "repo_url": "Repository URL",
        "cvss4_vector": "CVSS 4.0 Vector",
        "cvss31_vector": "CVSS 3.1 Vector",
        "base_score": "Base Score",
        "severity": "Severity",
    },
}


def normalize_language(value: Any, default: str = "zh-CN") -> str:
    text = str(value or "").strip()
    if not text:
        return default
    key = text.lower()
    return LANGUAGE_ALIASES.get(key, default if text not in L10N else text)


def language_field_candidates(base_key: str, language: str) -> list[str]:
    if language == "en-US":
        return [
            f"{base_key}_en_us",
            f"{base_key}_en",
            f"{base_key}_english",
        ]
    return [
        f"{base_key}_zh_cn",
        f"{base_key}_zh",
        f"{base_key}_cn",
        f"{base_key}_chinese",
    ]


def normalize_declared_language(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return normalize_language(text, "")


def should_use_generic_field(language: str, declared_language: str = "") -> bool:
    if declared_language:
        return declared_language == language
    return language == "zh-CN"


def read_localized_string(
    data: dict[str, Any],
    base_key: str,
    language: str,
    *,
    declared_language: str = "",
) -> str:
    for key in language_field_candidates(base_key, language):
        value = str(data.get(key, "")).strip()
        if value:
            return value
    if should_use_generic_field(language, declared_language):
        return str(data.get(base_key, "")).strip()
    return ""


def read_localized_list(
    data: dict[str, Any],
    base_key: str,
    language: str,
    *,
    declared_language: str = "",
) -> list[str]:
    for key in language_field_candidates(base_key, language):
        if key in data:
            return ensure_list(data.get(key))
    if should_use_generic_field(language, declared_language):
        return ensure_list(data.get(base_key))
    return []


def localized_string(data: dict[str, Any], base_key: str, language: str) -> str:
    return read_localized_string(data, base_key, language, declared_language=infer_source_language(data))


def localized_list(data: dict[str, Any], base_key: str, language: str) -> list[str]:
    return read_localized_list(data, base_key, language, declared_language=infer_source_language(data))


def tr(language: str, key: str, **kwargs: Any) -> str:
    template = L10N[language][key]
    return template.format(**kwargs) if kwargs else template


def format_kv(language: str, label: str, value: Any) -> str:
    sep = ":" if language == "en-US" else "："
    return f"{label}{sep} {value}"


def ensure_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    return [text] if text else []


def ensure_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def ensure_relpath(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith("/"):
        print(
            f"WARN: absolute path in report input was reduced to basename: {text}",
            file=sys.stderr,
        )
        return Path(text).name
    return text


def normalize_relative_to_project(value: Any, project_root: Path) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    path = Path(text).expanduser()
    if path.is_absolute():
        resolved_path = path.resolve()
        try:
            return resolved_path.relative_to(project_root.resolve()).as_posix()
        except ValueError:
            return resolved_path.name
    return Path(text).as_posix().lstrip("./")


def resolve_source_path(value: Any, project_root: Path) -> tuple[str, Path]:
    text = str(value or "").strip()
    if not text:
        return "", project_root
    source_path = Path(text).expanduser()
    if source_path.is_absolute():
        resolved = source_path.resolve()
        try:
            rel = resolved.relative_to(project_root.resolve()).as_posix()
        except ValueError:
            rel = resolved.name
        return rel, resolved
    rel = Path(text).as_posix().lstrip("./")
    return rel, (project_root / rel).resolve()


def slugify(value: str) -> str:
    value = re.sub(r'[\/:*?"<>|]+', "_", value.strip())
    value = re.sub(r"\s+", "_", value)
    return value.strip("_") or "confirmed_vulnerability"


def contains_cjk(text: str) -> bool:
    return any("\u4e00" <= char <= "\u9fff" for char in text)


def clear_document(doc: Document) -> None:
    body = doc._element.body
    for child in list(body):
        if child.tag.endswith("sectPr"):
            continue
        body.remove(child)


def choose_template(cli_path: str | None) -> Path | None:
    if cli_path:
        path = Path(cli_path).expanduser()
        if path.exists():
            return path
    script_root = Path(__file__).resolve().parent.parent
    default_paths = [
        script_root / "assets" / "confirmed-vuln-report-template.docx",
        script_root / "confirmed" / "confirmed-vuln-report-template.docx",
    ]
    return next((path for path in default_paths if path.exists()), None)


def infer_source_language(finding: dict[str, Any]) -> str:
    return normalize_declared_language(finding.get("report_language") or finding.get("output_language"))


def looks_like_short_vulnerability_name(value: Any) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if "\n" in text or "\r" in text:
        return False
    lowered = text.lower()
    if "漏洞报告" in text or "vulnerability report" in lowered:
        return False
    if len(text) > 80:
        return False
    if not contains_cjk(text) and len(text.split()) > 12:
        return False
    return True


def fail_missing_vulnerability_name(finding: dict[str, Any], language: str) -> None:
    title = (
        read_localized_string(finding, "title", language, declared_language=infer_source_language(finding))
        or str(finding.get("title") or finding.get("title_zh") or finding.get("title_en") or "").strip()
    )
    hint = (
        "Confirmed findings must include vulnerability_name/vulnerability_name_zh/vulnerability_name_en "
        "or a short vuln_type/vuln_type_zh/vuln_type_en. Do not derive the bundle identity from a long title."
    )
    if title:
        raise SystemExit(f"{hint} Problem title: {title[:140]}")
    raise SystemExit(hint)


def localized_vuln_type(finding: dict[str, Any], language: str) -> str:
    declared_language = infer_source_language(finding)
    name = read_localized_string(finding, "vulnerability_name", language, declared_language=declared_language)
    if looks_like_short_vulnerability_name(name):
        return name
    if language == "en-US":
        for key in ("vulnerability_name_en",):
            value = str(finding.get(key) or "").strip()
            if looks_like_short_vulnerability_name(value) and not contains_cjk(value):
                return value
    else:
        for key in ("vulnerability_name", "vulnerability_name_zh"):
            value = str(finding.get(key) or "").strip()
            if looks_like_short_vulnerability_name(value) and contains_cjk(value):
                return value
    localized = read_localized_string(finding, "vuln_type", language, declared_language=declared_language)
    if looks_like_short_vulnerability_name(localized):
        return localized
    fallback = str(finding.get("vuln_type", "")).strip()
    if looks_like_short_vulnerability_name(fallback) and should_use_generic_field(language, declared_language):
        return fallback
    if looks_like_short_vulnerability_name(fallback) and language == "en-US" and not contains_cjk(fallback):
        return fallback
    if looks_like_short_vulnerability_name(fallback) and language == "zh-CN" and contains_cjk(fallback):
        return fallback
    fail_missing_vulnerability_name(finding, language)


def build_title(finding: dict[str, Any], language: str) -> str:
    declared_language = infer_source_language(finding)
    title = read_localized_string(finding, "title", language, declared_language=declared_language)
    if title:
        return title
    project_name = str(finding.get("project_name", "目标项目")).strip()
    vuln_type = localized_vuln_type(finding, language)
    return tr(language, "report_title", project_name=project_name, vuln_type=vuln_type)


def default_final_verdict(finding: dict[str, Any], language: str) -> list[str]:
    status = str(finding.get("verification_status") or "").strip()
    evidence = ensure_mapping(finding.get("verification_evidence"))
    if not status:
        status = str(evidence.get("verification_status") or "").strip()
    oracle = (
        localized_string(finding, "oracle", language)
        or str(finding.get("oracle") or evidence.get("oracle_token") or evidence.get("observed_observation") or "").strip()
    )
    remediation = (
        localized_string(finding, "remediation", language)
        or str(finding.get("remediation") or finding.get("fix") or finding.get("recommendation") or "").strip()
    )
    if language == "en-US":
        verdict = (
            "Final verdict: Docker evidence confirms this finding as a real vulnerability."
            if status == "confirmed_in_docker"
            else "Final verdict: this finding has been reviewed with the available verification evidence."
        )
        lines = [verdict]
        if oracle:
            lines.append(f"Success oracle: {oracle}")
        if remediation:
            lines.append(f"Remediation: {remediation}")
        return lines
    verdict = (
        "最终判定：Docker 证据确认该问题为真实漏洞。"
        if status == "confirmed_in_docker"
        else "最终判定：该问题已结合现有验证证据完成复核。"
    )
    lines = [verdict]
    if oracle:
        lines.append(f"成功判据：{oracle}")
    if remediation:
        lines.append(f"修复建议：{remediation}")
    return lines


def severity_cn_from_any(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "中危"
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


def severity_en_from_any(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "Medium"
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


def localized_severity_for_filename(finding: dict[str, Any], language: str) -> str:
    declared_language = infer_source_language(finding)
    if language == "en-US":
        explicit = read_localized_string(finding, "severity", language, declared_language=declared_language)
        if explicit:
            return severity_en_from_any(explicit)
        if should_use_generic_field(language, declared_language):
            for key in ("severity", "severity_en", "severity_label"):
                value = str(finding.get(key, "")).strip()
                if value:
                    return severity_en_from_any(value)
        return severity_en_from_any(finding.get("severity_cn"))
    explicit = read_localized_string(finding, "severity_cn", language, declared_language=declared_language)
    if explicit:
        return severity_cn_from_any(explicit)
    for key in ("severity_cn", "severity"):
        value = str(finding.get(key, "")).strip()
        if value:
            return severity_cn_from_any(value)
    return "中危"


ANALYSIS_MARKER_TRANSLATIONS = {
    "zh-CN": {
        "Location:": "位置：",
        "Entry / controllable input:": "入口/可控输入：",
        "Dangerous operation:": "危险函数/危险操作：",
        "Trigger path:": "触发路径：",
        "Root cause:": "根因：",
        "Why existing checks fail:": "现有校验为何失效：",
    },
    "en-US": {
        "位置：": "Location:",
        "入口/可控输入：": "Entry / controllable input:",
        "危险函数/危险操作：": "Dangerous operation:",
        "触发路径：": "Trigger path:",
        "根因：": "Root cause:",
        "现有校验为何失效：": "Why existing checks fail:",
    },
}


def localize_analysis_marker(text: str, language: str) -> str:
    stripped = str(text).strip()
    for source_marker, target_marker in ANALYSIS_MARKER_TRANSLATIONS[language].items():
        if stripped.startswith(source_marker):
            return f"{target_marker} {stripped[len(source_marker):].strip()}"
    return stripped


def build_filename(finding: dict[str, Any], language: str) -> str:
    declared_language = infer_source_language(finding)
    explicit = read_localized_string(finding, "filename", language, declared_language=declared_language)
    if explicit:
        return explicit if explicit.endswith(".docx") else f"{explicit}.docx"
    project_name = str(finding.get("project_name", "project")).strip()
    vuln_type = localized_vuln_type(finding, language)
    severity_label = localized_severity_for_filename(finding, language)
    if language == "en-US":
        return f"{slugify(project_name)}_{slugify(vuln_type)}_{slugify(severity_label)}_report.docx"
    return f"{slugify(project_name)}_{slugify(vuln_type)}_{slugify(severity_label)}漏洞报告.docx"


def build_attachment_notes_filename(docx_name: str, language: str) -> str:
    stem = Path(docx_name).stem
    return f"{stem}{tr(language, 'attachment_notes_suffix')}"


def build_supplement_note_filename(docx_name: str, language: str) -> str:
    stem = Path(docx_name).stem
    return f"{stem}{tr(language, 'supplement_note_suffix')}"


def build_bundle_dirname(docx_name: str) -> str:
    return Path(docx_name).stem


def add_paragraphs(doc: Document, paragraphs: Iterable[str], style: str = "Normal") -> None:
    for text in paragraphs:
        doc.add_paragraph(text, style=style)


def add_labeled_block(doc: Document, label: str, lines: list[str], style: str = "Normal") -> None:
    if not lines:
        return
    doc.add_paragraph(label, style=style)
    for line in lines:
        doc.add_paragraph(line, style=style)


def add_compact_code_paragraph(doc: Document, text: str) -> None:
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(0)
    paragraph.paragraph_format.line_spacing = 1.0
    run = paragraph.add_run(text)
    run.font.size = Pt(8.5)


def apply_report_fonts(doc: Document) -> None:
    """Set script-specific fonts without changing text or other formatting."""
    styles = doc.styles.element
    defaults = styles.find(qn("w:docDefaults"))
    if defaults is None:
        defaults = OxmlElement("w:docDefaults")
        styles.insert(0, defaults)
    run_defaults = defaults.find(qn("w:rPrDefault"))
    if run_defaults is None:
        run_defaults = OxmlElement("w:rPrDefault")
        defaults.insert(0, run_defaults)
    if run_defaults.find(qn("w:rPr")) is None:
        run_defaults.append(OxmlElement("w:rPr"))
    for style in doc.styles:
        style.element.get_or_add_rPr()
    roots = [doc._element, styles]
    # Visit only existing header/footer parts, including their nested tables.
    roots.extend(part.element for part in doc.part.related_parts.values() if part.content_type in {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml",
    })
    for root in roots:
        for run in root.iter(qn("w:r")):
            run.get_or_add_rPr()
        for properties in root.iter(qn("w:rPr")):
            fonts = properties.get_or_add_rFonts()
            fonts.attrib.pop(qn("w:cstheme"), None)
            for slot, family in (("ascii", "Times New Roman"), ("hAnsi", "Times New Roman"),
                                 ("eastAsia", "SimSun"), ("cs", "Times New Roman")):
                fonts.attrib.pop(qn("w:" + slot + "Theme"), None)
                fonts.set(qn("w:" + slot), family)


def resolve_project_root(output_dir: Path, finding: dict[str, Any]) -> Path:
    explicit = str(finding.get("project_root_dir", "")).strip() or str(finding.get("project_root", "")).strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    config_path = locate_workspace_config(output_dir)
    if config_path and config_path.parent == output_dir.parent:
        return config_path.parent.parent.resolve()
    if output_dir.name == "confirmed" and output_dir.parent.name.startswith("security-research"):
        return output_dir.parent.parent.resolve()
    if output_dir.name == "confirmed":
        return output_dir.parent.resolve()
    return output_dir.resolve()


def locate_workspace_config(output_dir: Path) -> Path | None:
    candidates = [
        output_dir.parent / "asr-config.json",
        output_dir / "asr-config.json",
    ]
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate.resolve()
    return None


def read_workspace_output_language(output_dir: Path) -> str | None:
    config_path = locate_workspace_config(output_dir)
    if not config_path:
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    language = normalize_language(data.get("output_language"), "")
    return language or None


def resolve_bundle_attachment_source(
    item: dict[str, Any], project_root: Path, workspace_dir: Path | None
) -> tuple[str, Path, bool]:
    raw_path = item.get("path")
    rel, source_path = resolve_source_path(raw_path, project_root)
    if source_path.exists() and source_path.is_file():
        return rel, source_path, True

    if not rel.startswith("attachments/") or workspace_dir is None:
        return rel, source_path, False

    desired_rel = rel[len("attachments/"):].lstrip("/")
    desired_name = Path(desired_rel).name
    candidates: list[Path] = []

    direct_candidate = workspace_dir / desired_rel
    if direct_candidate.exists() and direct_candidate.is_file():
        candidates.append(direct_candidate.resolve())

    if desired_rel.endswith(".json"):
        candidates.extend(sorted((workspace_dir / "evidence").glob(f"**/{desired_name}")))
    elif desired_rel.endswith(".sh"):
        candidates.extend(sorted((workspace_dir / "poc").glob(f"**/{desired_rel}")))
        if not candidates:
            candidates.extend(sorted(workspace_dir.glob(f"**/{desired_rel}")))

    seen: set[str] = set()
    unique: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        key = str(resolved)
        if key in seen or not resolved.exists() or not resolved.is_file():
            continue
        seen.add(key)
        unique.append(resolved)

    if len(unique) == 1:
        return desired_rel, unique[0], True
    return desired_rel, source_path, False


def collect_bundle_metadata(finding: dict[str, Any], project_root: Path, bundle_dir: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    workspace_dir = bundle_dir.parent.parent if bundle_dir.parent.name == "confirmed" else None
    seen_targets: set[str] = set()
    source_to_bundle: dict[str, str] = {}

    def choose_target(rel: str, source_path: Path) -> str:
        normalized_rel = Path(rel).as_posix().lstrip("./")
        parts = PurePosixPath(normalized_rel).parts
        preserve_under = {"poc", "docker", "evidence", "fixture", "fixtures", "functions", "vendor"}
        if len(parts) > 1 and parts[0] in preserve_under:
            candidate = f"attachments/{normalized_rel}"
        else:
            base = Path(rel).name or source_path.name or "attachment"
            candidate = f"attachments/{base}"
        stem = Path(candidate).stem or "attachment"
        suffix = Path(candidate).suffix
        parent = Path(candidate).parent.as_posix()
        counter = 2
        while candidate in seen_targets:
            candidate = f"{parent}/{stem}-{counter}{suffix}"
            counter += 1
        return candidate

    attachment_items = finding.get("attachments") if isinstance(finding.get("attachments"), list) else []
    for item in attachment_items:
        if not isinstance(item, dict):
            continue
        rel, source_path, resolved = resolve_bundle_attachment_source(item, project_root, workspace_dir)
        if not rel:
            continue
        source_key = str(source_path.resolve()) if resolved and source_path.exists() and source_path.is_file() else ""
        if source_key and source_key in source_to_bundle:
            bundled_rel = source_to_bundle[source_key]
            mapping[rel] = bundled_rel
            mapping[f"attachments/{rel.lstrip('/')}"] = bundled_rel
            mapping[str(item.get("path") or "")] = bundled_rel
            continue
        bundled_rel = choose_target(rel, source_path) if source_key else f"attachments/{rel.lstrip('/')}"
        if resolved and source_path.exists() and source_path.is_file():
            target_path = bundle_dir / bundled_rel
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_path, target_path)
            seen_targets.add(bundled_rel)
            source_to_bundle[str(source_path.resolve())] = bundled_rel
        mapping[rel] = bundled_rel
        mapping[f"attachments/{rel.lstrip('/')}"] = bundled_rel
        mapping[str(item.get("path") or "")] = bundled_rel

    env_items = finding.get("environment_files") if isinstance(finding.get("environment_files"), list) else []
    for item in env_items:
        if not isinstance(item, dict):
            continue
        rel, source_path = resolve_source_path(item.get("path"), project_root)
        if not rel or not source_path.exists() or not source_path.is_file():
            continue
        source_key = str(source_path.resolve())
        existing = source_to_bundle.get(source_key)
        if existing:
            mapping[rel] = existing
            mapping[source_key] = existing
            mapping[str(item.get("path") or "")] = existing
            continue
        bundled_rel = choose_target(rel, source_path)
        target_path = bundle_dir / bundled_rel
        target_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_path, target_path)
        mapping[rel] = bundled_rel
        mapping[f"attachments/{rel.lstrip('/')}"] = bundled_rel
        mapping[source_key] = bundled_rel
        mapping[str(item.get("path") or "")] = bundled_rel
        source_to_bundle[source_key] = bundled_rel
    return mapping


def collect_bundle_root_artifacts(
    finding: dict[str, Any], project_root: Path, bundle_dir: Path, language: str, path_map: dict[str, str]
) -> list[dict[str, str]]:
    collected: list[dict[str, str]] = []
    seen_targets: set[str] = set()
    value = finding.get("bundle_root_artifacts")
    if not isinstance(value, list):
        return collected

    for item in value:
        if not isinstance(item, dict):
            continue
        generator_name = str(item.get("generator") or "").strip()
        input_path = str(item.get("path") or "").strip()
        rel = ""
        source_path = project_root
        if input_path:
            rel, source_path = resolve_source_path(input_path, project_root)
        output_name = str(item.get("output_name") or (Path(rel).name if rel else "")).strip()
        if not output_name:
            continue
        output_name = Path(output_name).as_posix().lstrip("./")
        if output_name == ".." or output_name.startswith("../"):
            continue
        if output_name in seen_targets:
            continue
        seen_targets.add(output_name)
        target_path = bundle_dir / output_name
        target_path.parent.mkdir(parents=True, exist_ok=True)
        should_generate = (
            generator_name in {"reviewer-recording-shell", "recording-shell"}
            or (not input_path and output_name.endswith(".sh") and output_name.startswith("run-"))
        )
        if should_generate:
            script_text = build_generated_recording_shell(finding, language, path_map, item)
            target_path.write_text(script_text, encoding="utf-8")
            target_path.chmod(0o755)
            original_path = (
                "generated:reviewer-recording-shell"
                if language == "en-US"
                else "生成产物：reviewer-recording-shell"
            )
        else:
            if not rel or not source_path.exists() or not source_path.is_file():
                continue
            shutil.copy2(source_path, target_path)
            original_path = rel
        collected.append(
            {
                "bundle_path": output_name,
                "original_path": original_path,
                "purpose": str(item.get("purpose") or "").strip(),
                "purpose_en": str(item.get("purpose_en") or "").strip(),
            }
        )
    return collected


def shell_quote(text: str) -> str:
    return "'" + str(text).replace("'", "'\"'\"'") + "'"


def shell_block(text: str, marker: str) -> list[str]:
    lines = [f"cat <<'{marker}'"]
    lines.extend(str(text).splitlines() or [""])
    lines.append(marker)
    return lines


def localized_script_step(step: dict[str, Any], index: int, language: str) -> str:
    title = read_localized_string(step, "title", language)
    if title:
        return title
    return f"Step {index}" if language == "en-US" else f"步骤 {index}"


def normalize_reviewer_detail(detail: str, language: str) -> str:
    text = str(detail)
    if language == "zh-CN":
        text = text.replace(
            "使用本地缓存的 node:20-alpine 镜像（无需网络拉取）",
            "优先使用本地已有的 node:20-alpine 镜像；如本地不存在，再按脚本提示拉取",
        )
        if "PoC 脚本位于 " in text and "/poc/ 目录下" in text:
            text = "PoC 脚本已随当前 bundle 打包在 `attachments/` 目录下"
    else:
        text = text.replace(
            "Use the locally cached node:20-alpine image (no network pull required)",
            "Prefer a locally available node:20-alpine image; pull it only if it is not already present",
        )
        if "PoC scripts are located under " in text and "/poc/" in text:
            text = "The PoC scripts are bundled under `attachments/` in this bundle"
    return text


def localized_script_details(step: dict[str, Any], language: str, path_map: dict[str, str]) -> list[str]:
    raw = localized_list(step, "details", language) or localized_list(step, "detail", language)
    return [normalize_reviewer_detail(replace_paths_in_text(item, path_map), language) for item in raw]


def localized_script_evidence(step: dict[str, Any], language: str) -> list[str]:
    return (
        localized_list(step, "results", language)
        or localized_list(step, "result", language)
        or localized_list(step, "observed", language)
    )


def rewrite_command_for_bundle(command: str, path_map: dict[str, str]) -> str:
    result = str(command)
    for original in sorted(path_map, key=len, reverse=True):
        bundled = path_map[original]
        if not original:
            continue
        if original.startswith("/"):
            result = result.replace(original, bundled)
            continue
        pattern = re.compile(rf"(?<!attachments/){re.escape(original)}")
        result = pattern.sub(bundled, result)
    return result


def unsupported_compose_startup_flag_variant(args: list[str]) -> bool:
    return any(token.startswith(("--detach=", "--wait=", "-d="))
               or (re.fullmatch(r"-[A-Za-z0-9]+", token) is not None and token != "-d" and "d" in token[1:])
               for token in args)


COMPOSE_RUN_VALUE_OPTIONS = {
    "-e", "--env", "--env-from-file", "-l", "--label", "--name",
    "-p", "--publish", "-u", "--user", "-v", "--volume", "-w", "--workdir",
    "--entrypoint", "--cap-add", "--cap-drop", "--pull", "--scale",
}


def compose_run_flags(args: list[str]) -> tuple[list[str], list[str], set[str]]:
    """Split Compose `run` options before SERVICE from SERVICE + container args."""
    cursor = 0
    flags: set[str] = set()
    while cursor < len(args):
        token = args[cursor]
        if token == "--":
            return args[:cursor], args[cursor:], flags
        if not token.startswith("-") or token == "-":
            break
        flags.add(token)
        cursor += 2 if token in COMPOSE_RUN_VALUE_OPTIONS else 1
    return args[:cursor], args[cursor:], flags


def has_shell_operator_or_expansion(command: str) -> bool:
    """Detect host-level shell operators or expansion outside literal quotes."""
    in_single = False
    in_double = False
    escaped = False
    for char in command:
        if char == "\n":
            return True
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
        if in_single:
            continue
        if in_double:
            if char in "$`":
                return True
            continue
        if char in ";|&`$<>()":
            return True
    return False


def requires_external_replay_source(command: str) -> bool:
    return bool(re.match(
        r'^\s*(?:(?:export\s+)?(?:ZHULONG_)?SOURCE_DIR\s*=\s*"?|:\s*"?)'
        r'\$\{(?:ZHULONG_)?SOURCE_DIR:\?', command
    ))


def replay_project_command(command: str) -> str:
    if requires_external_replay_source(command):
        raise SystemExit("REPLAY_PROVISIONING_UNSUPPORTED: deliver the source inside the bundle instead of requiring SOURCE_DIR")
    if re.match(r"^\s*(?:(?:env|export)\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*COMPOSE_PROJECT_NAME=", command):
        raise SystemExit("REPLAY_PROVISIONING_UNSUPPORTED: generated replay owns its Compose project name")
    if not re.match(r"^\s*docker(?:\s+compose|-compose)\s", command):
        return command
    if has_shell_operator_or_expansion(command):
        raise SystemExit("REPLAY_STARTUP_INVALID: use a separate literal Compose command")
    try:
        tokens = shlex.split(command)
    except ValueError:
        raise SystemExit("REPLAY_STARTUP_INVALID: malformed Compose command") from None
    cursor = 2 if tokens[:2] == ["docker", "compose"] else 1
    scoped = tokens[:cursor]
    while cursor < len(tokens) and tokens[cursor].startswith("-"):
        option = tokens[cursor]
        if option in {"-p", "--project-name", "-f", "--file"}:
            if cursor + 1 >= len(tokens) or tokens[cursor + 1].startswith("-"):
                raise SystemExit("REPLAY_STARTUP_INVALID: missing Compose context option value")
            if option in {"-f", "--file"}:
                scoped.extend(tokens[cursor:cursor + 2])
            cursor += 2
        elif option.startswith("--project-name="):
            if not option.split("=", 1)[1]:
                raise SystemExit("REPLAY_STARTUP_INVALID: missing Compose context option value")
            cursor += 1
        elif option.startswith("--file="):
            scoped.append(option)
            cursor += 1
        else:
            raise SystemExit("REPLAY_PROVISIONING_UNSUPPORTED: use explicit -f files and a direct Compose action")
    return shlex.join(scoped + tokens[cursor:])


def replay_startup_command(command: str) -> str:
    """Use Compose's bounded readiness wait for generated detached startup."""
    if re.match(r"^\s*docker\s+(?:container\s+)?run\s", command):
        try:
            direct = shlex.split(command)
        except ValueError:
            raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: malformed Docker startup") from None
        index = 3 if direct[:3] == ["docker", "container", "run"] else 2
        value_options = {"--name", "--network", "--net", "--label", "-l", "--env", "-e", "--env-file",
                         "--volume", "-v", "--mount", "--publish", "-p", "--workdir", "-w", "--user", "-u",
                         "--entrypoint", "--hostname", "-h", "--memory", "-m", "--cpus", "--cpu-shares", "-c",
                         "--cap-add", "--cap-drop", "--security-opt", "--tmpfs", "--restart", "--health-cmd",
                         "--health-interval", "--health-timeout", "--health-retries", "--health-start-period",
                         "--health-start-interval",
                         "--add-host", "--dns", "--device", "--ulimit", "--log-driver", "--log-opt", "--platform"}
        boolean_options = {"--rm", "--interactive", "-i", "--tty", "-t", "--init", "--read-only",
                           "--privileged", "--publish-all", "-P", "--no-healthcheck", "--oom-kill-disable"}
        while index < len(direct) and direct[index].startswith("-"):
            option = direct[index]
            if option == "--":
                index += 1
                break
            base, equals, value = option.partition("=")
            if option in {"-d", "--detach"} or (base == "--detach" and value.lower() not in {"false", "0", "f"}) or (re.fullmatch(r"-[dit]+", option) and "d" in option):
                raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: generated detached docker run has no supported bounded readiness; use the supported Compose healthcheck route")
            if base in value_options:
                if not equals and index + 1 >= len(direct):
                    raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: missing generated Docker option value")
                index += 1 if equals else 2
            elif base in boolean_options or (base == "--detach" and equals) or re.fullmatch(r"-[it]+", option):
                index += 1
            else:
                raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: generated direct Docker option is outside the supported literal grammar")
        if index >= len(direct) or any(char in direct[index] for char in "$`;&|<>"):
            raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: generated Docker image must be an explicit literal")
    # Only rewrite a direct command, never a compound shell expression.
    if not re.match(r"^\s*docker(?:\s+compose|-compose)\s", command):
        return command
    try:
        tokens = shlex.split(command)
    except ValueError:
        raise SystemExit("REPLAY_STARTUP_INVALID: malformed Compose command") from None
    index = 2 if tokens[:2] == ["docker", "compose"] else 1
    while index < len(tokens) and tokens[index].startswith("-"):
        index += 2 if tokens[index] in {"-f", "--file", "-p", "--project-name"} else 1
    if index < len(tokens) and tokens[index] == "run":
        if has_shell_operator_or_expansion(command):
            raise SystemExit("REPLAY_STARTUP_INVALID: use a separate direct Compose run command")
        args = tokens[index + 1:]
        _, _, run_flags = compose_run_flags(args)
        if "--no-build" in run_flags or any(flag.startswith("--build=") for flag in run_flags):
            raise SystemExit("REPLAY_STARTUP_INVALID: generated Compose run cannot disable --build")
        if "--build" not in run_flags:
            return shlex.join(tokens[:index + 1] + ["--build"] + args)
        return command
    if index >= len(tokens) or tokens[index] != "up":
        return command
    if unsupported_compose_startup_flag_variant(tokens[index + 1:]):
        raise SystemExit("REPLAY_STARTUP_UNSUPPORTED: use exact -d, --detach or --wait startup flags, not boolean/clustered variants")
    if not any(token in {"-d", "--detach", "--wait"} for token in tokens[index + 1:]):
        return command
    if re.search(r"[;&|`\n]", command) or "$" in command:
        raise SystemExit("REPLAY_STARTUP_INVALID: use a separate direct Compose startup command")
    args = tokens[index + 1:]
    if any(token.startswith("--wait-timeout") for token in args):
        raise SystemExit("REPLAY_STARTUP_INVALID: readiness timeout is controlled by ZHULONG_READY_TIMEOUT_SECONDS")
    args = [token for token in args if token != "--wait"]
    return (shlex.join(tokens[:index + 1] + ["--wait"]) +
            ' --wait-timeout "$READY_TIMEOUT_SECONDS" ' + shlex.join(args))


def replay_startup_diagnostics(command: str) -> str:
    if replay_startup_command(command) == command:
        return ""
    tokens = shlex.split(command)
    index = 2 if tokens[:2] == ["docker", "compose"] else 1
    while index < len(tokens) and tokens[index].startswith("-"):
        index += 2 if tokens[index] in {"-f", "--file", "-p", "--project-name"} else 1
    if index >= len(tokens) or tokens[index] != "up":
        return ""
    return shlex.join(tokens[:index] + ["logs", "--no-color", "--tail", "40"])


def reviewer_output_filter_source() -> str:
    # This filter applies only to newly collected reviewer output, never to
    # historical attachments or quoted source bytes.
    return r'''import re, sys
text = sys.stdin.buffer.read().decode("utf-8", "replace").replace(sys.argv[1], "<bundle-root>")
pattern = r"(?<![A-Za-z0-9:/])(?:file:[/]{2})?(?:/(?:Users|home|private|tmp|var/tmp)/[^\s\x22\x27<>]+|[A-Za-z]:[\\/][^\s\x22\x27<>]+|\\\\[^\s\x22\x27<>]+)"
sys.stdout.write(re.sub(pattern, "<host-path>", text))
'''


def generator_modes_for_artifact(item: dict[str, Any]) -> list[str]:
    options = ensure_mapping(item.get("generator_options"))
    requested = ensure_list(options.get("modes"))
    allowed = {"record", "quick", "record-dos", "quick-dos"}
    modes: list[str] = []
    for mode in requested:
        normalized = str(mode).strip()
        if normalized in allowed and normalized not in modes:
            modes.append(normalized)
    return modes or ["record", "quick"]


def localized_target_version_for_script(finding: dict[str, Any], language: str) -> str:
    impact = ensure_mapping(finding.get("impact"))
    candidates = [
        finding.get("version_affected"),
        finding.get("affected_version"),
        localized_string(finding, "affected_versions", language),
        localized_string(impact, "affected_versions", language),
        impact.get("version"),
        finding.get("version"),
    ]
    for value in candidates:
        text = str(value or "").strip()
        if text:
            return text
    return (
        "not specified in source finding; see report Affected Versions"
        if language == "en-US"
        else "源 finding 未指定；请查看报告影响版本"
    )


def canonical_recording_identity_for_script(finding: dict[str, Any]) -> dict[str, str]:
    """Return the source-bound values embedded in the generated helper.

    Rendering is allowed to proceed for legacy findings that predate the
    recording gate, so the fallback keeps normal report generation compatible.
    Recording mode itself is fail-closed in the public validator when the bundle
    does not contain the complete source-bound identity.
    """

    if canonical_identity_from_documents is not None:
        try:
            return canonical_identity_from_documents([{"findings": [finding]}])
        except Exception:
            pass
    verification = ensure_mapping(finding.get("verification_evidence"))
    source_binding = ensure_mapping(finding.get("source_binding"))
    code_items = finding.get("code_context") if isinstance(finding.get("code_context"), list) else []
    first_code = ensure_mapping(code_items[0]) if code_items else {}
    location = first_nonempty(first_code.get("location"), first_code.get("path"), "code-context")
    source = first_nonempty(first_code.get("source"), first_code.get("attacker_input"), first_code.get("summary"), "attacker-controlled input")
    sink = first_nonempty(first_code.get("sink"), first_code.get("dangerous_operation"), first_code.get("explanation"), "dangerous operation")
    trigger = first_nonempty(
        finding.get("trigger_context"),
        finding.get("trigger_path"),
        finding.get("entrypoint"),
        finding.get("attacker_condition"),
        source_binding.get("entrypoint"),
        "recorded trigger context",
    )
    ref = first_nonempty(
        source_binding.get("tested_ref"),
        source_binding.get("source_bound_ref"),
        source_binding.get("tested_version"),
        finding.get("version_affected"),
    )
    return {
        "software_name": first_nonempty(finding.get("project_name"), finding.get("software_name"), "target-project"),
        "tested_ref": ref or localized_target_version_for_script(finding, "en-US"),
        "tested_ref_kind": "version",
        "finding_slug": first_nonempty(verification.get("finding_slug"), finding.get("slug"), "finding"),
        "direct_impact_marker": first_nonempty(finding.get("direct_impact_marker"), verification.get("direct_impact_marker"), "DIRECT_IMPACT_CONFIRMED"),
        "oracle_marker": first_nonempty(verification.get("oracle_token"), finding.get("oracle_token"), "ORACLE_CONFIRMED"),
        "code_context_identity": f"location={location};source={source};sink={sink}",
        "trigger_context_identity": trigger,
    }


def localized_component_for_script(finding: dict[str, Any], language: str) -> str:
    impact = ensure_mapping(finding.get("impact"))
    return first_nonempty(
        localized_string(finding, "component", language),
        localized_string(impact, "component", language),
        finding.get("component"),
        impact.get("component"),
    )


def localized_repo_url_for_script(finding: dict[str, Any]) -> str:
    impact = ensure_mapping(finding.get("impact"))
    return first_nonempty(
        finding.get("repo_url"),
        finding.get("repository_url"),
        impact.get("repo_url"),
        impact.get("repository_url"),
    )


def success_marker_for_script(finding: dict[str, Any], language: str, evidence_lines: list[str]) -> str:
    verification = ensure_mapping(finding.get("verification_evidence"))
    candidates = [
        verification.get("oracle_token"),
        finding.get("oracle_token"),
        localized_string(finding, "oracle", language),
        verification.get("observed_observation"),
        finding.get("observed_observation"),
        evidence_lines[0] if evidence_lines else "",
    ]
    for value in candidates:
        text = str(value or "").strip()
        if text:
            return text
    return (
        "reviewer success marker from generated evidence"
        if language == "en-US"
        else "生成证据中的审核成功标记"
    )


def direct_impact_marker_for_script(finding: dict[str, Any], evidence_lines: list[str]) -> str:
    material = " ".join(
        str(value or "")
        for value in (
            finding.get("title"),
            finding.get("title_zh"),
            finding.get("title_en"),
            finding.get("vuln_type"),
            finding.get("vuln_type_zh"),
            finding.get("vuln_type_en"),
            finding.get("security_impact"),
            finding.get("security_impact_zh"),
            finding.get("security_impact_en"),
            " ".join(evidence_lines),
        )
    ).lower()
    if re.search(r"\b(?:dos|denial of service|availability|timeout|crash|oom)\b|拒绝服务|不可用|超时|崩溃", material):
        return "DIRECT_AVAILABILITY_IMPACT_CONFIRMED"
    return "DIRECT_IMPACT_CONFIRMED"


def generated_mode_profile(mode: str, language: str) -> dict[str, str]:
    profiles = {
        "zh-CN": {
            "record": {
                "intro": "录屏模式即将开始，如尚未开始录屏请先手动开启。",
                "done": "录屏流程结束，现在可以停止录屏。",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "quick": {
                "intro": "快速模式会保留简短停顿与高亮提示，方便审核查看。",
                "done": "快速复现流程结束。",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "record-dos": {
                "intro": "DoS 录屏模式即将开始，如尚未开始录屏请先手动开启。",
                "done": "DoS 录屏流程结束，现在可以停止录屏。",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "quick-dos": {
                "intro": "快速 DoS 模式会保留简短停顿与高亮提示，方便审核查看。",
                "done": "快速 DoS 复现流程结束。",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
        },
        "en-US": {
            "record": {
                "intro": "Recording mode starts now. Start screen recording first if needed.",
                "done": "Recording flow completed. You can stop screen recording now.",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "quick": {
                "intro": "Quick mode still keeps short pauses and highlighting around key evidence.",
                "done": "Quick reproduction flow completed.",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "record-dos": {
                "intro": "DoS recording mode starts now. Start screen recording first if needed.",
                "done": "DoS recording flow completed. You can stop screen recording now.",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
            "quick-dos": {
                "intro": "Quick DoS mode still keeps short pauses and highlighting around the final proof lines.",
                "done": "Quick DoS reproduction flow completed.",
                "usage": "[record|quick|record-dos|quick-dos]",
            },
        },
    }
    return profiles[language][mode]


def build_generated_recording_shell(
    finding: dict[str, Any], language: str, path_map: dict[str, str], artifact: dict[str, Any]
) -> str:
    project_name = str(finding.get("project_name", "target-project")).strip() or "target-project"
    recording_identity = canonical_recording_identity_for_script(finding)
    project_name = recording_identity.get("software_name") or project_name
    target_version = recording_identity.get("tested_ref") or localized_target_version_for_script(finding, language)
    target_component = localized_component_for_script(finding, language)
    target_repo_url = localized_repo_url_for_script(finding)
    vuln_type = localized_vuln_type(finding, language)
    title = build_title(finding, language)
    raw_steps = finding.get("reproduction")
    steps = [step for step in raw_steps if isinstance(step, dict)] if isinstance(raw_steps, list) else []
    evidence_lines = collect_balanced_reproduction_evidence_lines(finding, language, limit=4)
    success_marker = success_marker_for_script(finding, language, evidence_lines)
    direct_impact_marker = direct_impact_marker_for_script(finding, evidence_lines)
    recording_identity["direct_impact_marker"] = direct_impact_marker
    supported_modes = generator_modes_for_artifact(artifact)
    usage_modes = "|".join(supported_modes)
    code_items = finding.get("code_context")
    first_code = code_items[0] if isinstance(code_items, list) and code_items and isinstance(code_items[0], dict) else {}
    code_location = ensure_relpath(first_code.get("location")) or (
        "Key code path is not provided yet." if language == "en-US" else "关键代码位置待补充。"
    )
    code_summary = localized_string(first_code, "summary", language)
    code_snippet = str(first_code.get("snippet") or "").strip()
    code_explanation = localized_string(first_code, "explanation", language)
    analysis_items = [localize_analysis_marker(item, language) for item in localized_list(finding, "analysis", language)]
    real_world_items = real_world_exploitability_lines(finding, language)

    recording_stage_markers = {
        "identity": f"{project_name} {target_version}",
        "code_or_trigger_context": recording_identity["code_context_identity"],
        "final_impact": direct_impact_marker,
    }

    strings = {
        "zh-CN": {
            "banner": f"{project_name} {vuln_type} 复现录屏辅助脚本",
            "mode": "模式：",
            "runtime": "运行环境：",
            "docker_only": "该审核脚本仅支持 Docker，不提供宿主机回退执行。",
            "docker_unavailable": "Docker daemon 未启动，请先启动 Docker/OrbStack。",
            "code_hint_step": "展示关键代码提示",
            "code_hint_label": "代码",
            "code_context_screen_title": "代码上下文屏",
            "analysis_screen_label": "分析",
            "analysis_screen_title": "代码级漏洞分析屏",
            "real_world_screen_label": "场景",
            "real_world_screen_title": "真实利用与影响边界屏",
            "code_hint_title": "关键代码位置：",
            "code_hint_summary": "代码摘要：",
            "code_hint_explanation": "代码解释：",
            "analysis_input": "攻击者可控输入/前提",
            "analysis_path": "传播/触发路径",
            "analysis_sink": "危险点/sink",
            "analysis_guard": "缺失 guard / validation",
            "analysis_adjacent": "相邻校验为何不足",
            "analysis_boundary": "已验证影响边界",
            "analysis_unavailable": "结构化代码级分析不足，请以 DOCX 报告中的关键代码上下文为准；bundle 校验会拒绝过薄报告。",
            "real_world_unavailable": "真实场景说明不足，请以报告中的实际场景危害与利用方式为准；bundle 校验会拒绝过薄材料。",
            "step": "步骤",
            "details": "步骤说明：",
            "run_command": "执行命令：",
            "evidence_hint": "关键证据提示：",
            "final_focus": "请在录屏中让最终关键证据停留几秒。",
            "final_focus_label": "证据",
            "code_unavailable": "未提供可展示的代码片段，将直接进入复现步骤。",
            "review_title": title,
            "focus_location": "关键代码位置",
            "focus_risk": "风险路径",
            "focus_oracle": "观察点",
            "focus_risk_default": "请让审核人员看到外部可控输入如何进入危险操作或脆弱解析路径。",
            "focus_oracle_default": "请重点展示最终成功判据、崩溃判据或攻击效果判据。",
            "snippet_focus": "请重点看下方关键片段：外部输入、危险点、关键判据。",
            "snippet_truncated": "代码片段较长，当前仅展示前 24 行关键内容。",
            "evidence_summary_title": "证据汇总",
            "evidence_summary_result": "[结论] 请结合以上证据给出审核结论。",
            "container_missing": "必需的 Docker 容器未运行：",
            "compose_prereq": "请先启动 bundle-local 复现环境：",
            "compose_missing": "未在 attachments/ 下找到 bundle-local Compose 文件。请先启动补充说明中记录的 Docker 环境。",
            "target_identity_label": "软件名称和版本号",
            "target_software_label": "测试软件名称",
            "target_version_label": "测试版本/分支",
            "target_component_label": "影响组件",
            "target_repo_label": "仓库链接",
            "success_marker_missing": "未在 replay log 中检测到确定性成功标记：",
            "success_marker_seen": "确定性成功标记已验证：",
            "command_failed": "命令执行失败，详见 replay log：",
            "final_confirmed": "漏洞已确认：本次成功命令的实际输出包含确定性成功标记。",
        },
        "en-US": {
            "banner": f"{project_name} {vuln_type} recording helper",
            "mode": "Mode:",
            "runtime": "Runtime:",
            "docker_only": "This reviewer-facing helper only supports Docker and must not fall back to host execution.",
            "docker_unavailable": "Docker daemon is not running. Please start Docker first.",
            "code_hint_step": "Show key code hint",
            "code_hint_label": "Code",
            "code_context_screen_title": "Code Context Screen",
            "analysis_screen_label": "Analysis",
            "analysis_screen_title": "Code-Level Vulnerability Analysis Screen",
            "real_world_screen_label": "Scenario",
            "real_world_screen_title": "Real-World Exploitability and Impact Boundary Screen",
            "code_hint_title": "Key code location:",
            "code_hint_summary": "Code summary:",
            "code_hint_explanation": "Code explanation:",
            "analysis_input": "Attacker-controlled input / precondition",
            "analysis_path": "Propagation / trigger path",
            "analysis_sink": "Dangerous sink / operation",
            "analysis_guard": "Missing guard / validation",
            "analysis_adjacent": "Why adjacent checks are insufficient",
            "analysis_boundary": "Verified impact boundary",
            "analysis_unavailable": "Structured code-level analysis is incomplete; use the Key Code Context in the DOCX report. Bundle validation rejects thin reports.",
            "real_world_unavailable": "Real-world exploitation context is incomplete; use the report's Real-World Exploitability section. Bundle validation rejects thin materials.",
            "step": "Step",
            "details": "Step details:",
            "run_command": "Run command:",
            "evidence_hint": "Key evidence hint:",
            "final_focus": "Keep the final proof lines on screen for a few seconds.",
            "final_focus_label": "Evidence",
            "code_unavailable": "No code snippet is available yet; continuing directly to the reproduction steps.",
            "review_title": title,
            "focus_location": "Key path",
            "focus_risk": "Risk flow",
            "focus_oracle": "Watch for",
            "focus_risk_default": "Show how attacker-controlled input reaches the dangerous sink or fragile parsing path.",
            "focus_oracle_default": "Keep the final success oracle, crash oracle, or attack-effect oracle clearly visible.",
            "snippet_focus": "Focus on the snippet below: external input, dangerous operation, and final oracle.",
            "snippet_truncated": "The snippet is longer; only the first 24 key lines are shown here.",
            "evidence_summary_title": "Evidence Summary",
            "evidence_summary_result": "[Conclusion] Keep this evidence summary on screen before stopping the recording.",
            "container_missing": "Required Docker container is not running:",
            "compose_prereq": "Start the bundle-local environment first:",
            "compose_missing": "No bundle-local Compose file was found under attachments/. Start the documented Docker environment first.",
            "target_identity_label": "Software and Version",
            "target_software_label": "Tested Software",
            "target_version_label": "Tested Version / Branch",
            "target_component_label": "Affected Component",
            "target_repo_label": "Repository URL",
            "success_marker_missing": "Deterministic success marker was not found in replay log:",
            "success_marker_seen": "Deterministic success marker verified:",
            "command_failed": "Command failed; see replay log:",
            "final_confirmed": "VULNERABILITY CONFIRMED: deterministic success marker observed in this run's successful command output.",
        },
    }[language]

    snippet_lines = code_snippet.splitlines() if code_snippet else []
    snippet_preview = snippet_lines[:24]
    snippet_truncated = len(snippet_lines) > 24
    focus_risk_text = code_summary or strings["focus_risk_default"]
    focus_oracle_text = (
        evidence_lines[0]
        if evidence_lines
        else strings["focus_oracle_default"]
    )

    def concise_lines(values: Iterable[str], *, limit: int = 5, max_chars: int = 180) -> list[str]:
        lines: list[str] = []
        for value in values:
            for raw_line in str(value).splitlines():
                text = raw_line.strip()
                if not text:
                    continue
                if len(text) > max_chars:
                    text = text[: max_chars - 3].rstrip() + "..."
                lines.append(text)
                if len(lines) >= limit:
                    return lines
        return lines

    analysis_lookup = {
        "input": quality_condition_text(finding, "attacker", language),
        "path": first_analysis_value(finding, language, ("触发路径：", "Trigger path:")),
        "sink": first_analysis_value(finding, language, ("危险函数/危险操作：", "Dangerous operation:")),
        "guard": first_analysis_value(finding, language, ("根因：", "Root cause:")),
        "adjacent": first_analysis_value(finding, language, ("现有校验为何失效：", "Why existing checks fail:")),
        "boundary": quality_condition_text(finding, "impact", language),
    }
    if code_explanation and not analysis_lookup["boundary"]:
        analysis_lookup["boundary"] = code_explanation
    analysis_detail_lines = concise_lines(analysis_items + ([code_explanation] if code_explanation else []), limit=4)
    real_world_lines = concise_lines(real_world_items, limit=5)

    generated_commands: list[str] = []
    for step in steps:
        generated_commands.extend(
            replay_project_command(rewrite_command_for_bundle(command, path_map))
            for command in ensure_list(step.get("commands") or step.get("command"))
        )
    if any("replay-output.log" in command for command in generated_commands):
        raise SystemExit("REPLAY_ORACLE_HISTORY_FORBIDDEN: historical transcripts are not replay commands")
    required_containers: list[str] = []
    for command in generated_commands:
        for match in re.finditer(r"\bdocker\s+exec\s+(?:-[A-Za-z0-9_=:-]+\s+)*([A-Za-z0-9_.-]+)", command):
            container = match.group(1)
            if container and container not in required_containers:
                required_containers.append(container)

    input_check_lines: list[str] = []
    if "dependency_resolution" in finding:
        from dependency_resolution import FILES, check_declaration
        spec = finding["dependency_resolution"]
        tested_ref = ensure_mapping(finding.get("source_binding")).get("tested_ref")
        try:
            check_declaration(spec, tested_ref or ensure_mapping(spec).get("tested_ref", ""))
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        checks = [(spec[role]["path"], spec[role]["sha256"]) for role in FILES]
        input_check_lines = [
            '    python3 - "$SCRIPT_DIR" ' + shell_quote(json.dumps(checks)) + " <<'REPLAY_INPUT_CHECK_EOF'",
            "import hashlib, json, stat, sys",
            "from pathlib import Path",
            "try:",
            "    for relative, expected in json.loads(sys.argv[2]):",
            "        path = Path(sys.argv[1])",
            "        for component in relative.split('/'):",
            "            path = path / component",
            "            if stat.S_ISLNK(path.lstat().st_mode):",
            "                raise ValueError()",
            "        info = path.stat()",
            "        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:",
            "            raise ValueError()",
            "        digest = hashlib.sha256()",
            "        with path.open('rb') as handle:",
            "            for chunk in iter(lambda: handle.read(1024 * 1024), b''):",
            "                digest.update(chunk)",
            "        if digest.hexdigest() != expected:",
            "            raise ValueError()",
            "except (OSError, ValueError):",
            "    raise SystemExit('REPLAY_INPUT_HASH_MISMATCH') from None",
            "REPLAY_INPUT_CHECK_EOF",
        ]

    script_lines: list[str] = [
        "#!/bin/sh",
        "",
        "set -eu",
        "",
        'MODE="${1:-record}"',
        'RUNTIME="${2:-docker}"',
        'REVIEWER_PAUSE_SHORT="${REVIEWER_PAUSE_SHORT:-2}"',
        'REVIEWER_PAUSE_LONG="${REVIEWER_PAUSE_LONG:-4}"',
        'PAUSE_SHORT="$REVIEWER_PAUSE_SHORT"',
        'PAUSE_LONG="$REVIEWER_PAUSE_LONG"',
        'READY_WAIT_SECONDS="${ZHULONG_READY_WAIT_SECONDS:-1}"',
        'READY_RETRY_COUNT="${ZHULONG_READY_RETRY_COUNT:-30}"',
        'READY_TIMEOUT_SECONDS="${ZHULONG_READY_TIMEOUT_SECONDS:-30}"',
        'ZHULONG_RECORDING_ROOT="${ZHULONG_RECORDING_ROOT:-}"',
        'ZHULONG_RECORDING_STAGE_DIR="${ZHULONG_RECORDING_STAGE_DIR:-}"',
        'ZHULONG_RECORDING_STAGE_ACK_DIR="${ZHULONG_RECORDING_STAGE_ACK_DIR:-}"',
        'ZHULONG_RECORDING_OWNER_MARKER="${ZHULONG_RECORDING_OWNER_MARKER:-}"',
        'ZHULONG_RECORDING_ACK_TIMEOUT_SECONDS="${ZHULONG_RECORDING_ACK_TIMEOUT_SECONDS:-20}"',
        'ZHULONG_RECORDING_ACK_POLL_SECONDS="${ZHULONG_RECORDING_ACK_POLL_SECONDS:-0.1}"',
        'RECORDING_SEQUENCE=0',
        'SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"',
        'ATTACH_DIR="$SCRIPT_DIR/attachments"',
        'EVIDENCE_DIR="$ATTACH_DIR/evidence"',
        'REPLAY_LOG_REL="attachments/evidence/replay-runtime-output.log"',
        'REPLAY_LOG="$EVIDENCE_DIR/replay-runtime-output.log"',
        'OBSERVED_SUCCESS=0',
        f"SUCCESS_MARKER={shell_quote(success_marker)}",
        f"DIRECT_IMPACT_MARKER={shell_quote(direct_impact_marker)}",
        'cd "$SCRIPT_DIR"',
        'case "$READY_TIMEOUT_SECONDS" in ""|*[!0-9]*) echo "REPLAY_STARTUP_INVALID" >&2; exit 1 ;; esac',
        '[ "$READY_TIMEOUT_SECONDS" -ge 1 ] && [ "$READY_TIMEOUT_SECONDS" -le 600 ] || { echo "REPLAY_STARTUP_INVALID" >&2; exit 1; }',
        'export READY_TIMEOUT_SECONDS',
        "",
        "if [ -t 1 ]; then",
        "    C_RESET=\"$(printf '\\033[0m')\"",
        "    C_BOLD=\"$(printf '\\033[1m')\"",
        "    C_BLUE=\"$(printf '\\033[34m')\"",
        "    C_MAGENTA=\"$(printf '\\033[35m')\"",
        "    C_RED=\"$(printf '\\033[31m')\"",
        "    C_GREEN=\"$(printf '\\033[32m')\"",
        "    C_YELLOW=\"$(printf '\\033[33m')\"",
        "    C_CYAN=\"$(printf '\\033[36m')\"",
        "    C_WHITE_ON_RED=\"$(printf '\\033[1;37;41m')\"",
        "    C_WHITE_ON_BLUE=\"$(printf '\\033[1;37;44m')\"",
        "    C_WHITE_ON_MAGENTA=\"$(printf '\\033[1;37;45m')\"",
        "    C_BLACK_ON_YELLOW=\"$(printf '\\033[1;30;43m')\"",
        "else",
        "    C_RESET=\"\"",
        "    C_BOLD=\"\"",
        "    C_BLUE=\"\"",
        "    C_MAGENTA=\"\"",
        "    C_RED=\"\"",
        "    C_GREEN=\"\"",
        "    C_YELLOW=\"\"",
        "    C_CYAN=\"\"",
        "    C_WHITE_ON_RED=\"\"",
        "    C_WHITE_ON_BLUE=\"\"",
        "    C_WHITE_ON_MAGENTA=\"\"",
        "    C_BLACK_ON_YELLOW=\"\"",
        "fi",
        "",
        "pause_step() {",
        "    sleep \"$1\"",
        "}",
        "",
        "ready_sleep() {",
        "    sleep \"$READY_WAIT_SECONDS\"",
        "}",
        "",
        "bundle_relative_path() {",
        "    path=\"$1\"",
        "    case \"$path\" in",
        "        \"$SCRIPT_DIR\"/*) printf '%s\\n' \"${path#$SCRIPT_DIR/}\" ;;",
        "        *) printf '%s\\n' \"$path\" ;;",
        "    esac",
        "}",
        "",
        "init_replay_log() {",
        "    OBSERVED_SUCCESS=0",
        "    mkdir -p \"$EVIDENCE_DIR\"",
        "    printf '%s\\n' \"Zhulong reviewer runtime replay log (normalized display)\" > \"$REPLAY_LOG\"",
        "    printf '%s\\n' \"Generated at: $(date -u '+%Y-%m-%dT%H:%M:%SZ')\" >> \"$REPLAY_LOG\"",
        '    log_line "[compose-project] $COMPOSE_PROJECT_NAME"',
        "    printf '[compose-project] %s\\n' \"$COMPOSE_PROJECT_NAME\" >&2",
        "}",
        "",
        "log_line() {",
        "    printf '%s\\n' \"$1\" >> \"$REPLAY_LOG\"",
        "}",
        "",
        "portable_reviewer_output() {",
        "    python3 -c " + shell_quote(reviewer_output_filter_source()) + ' "$SCRIPT_DIR"',
        "}",
        "",
        "run_logged_command() {",
        "    command_text=\"$1\"",
        '    diagnostic_command="${2:-}"',
        '    public_command="$(printf \'%s\\n\' "$command_text" | portable_reviewer_output)"',
        "    command_stdout=\"$EVIDENCE_DIR/replay-command-stdout.$$\"",
        "    command_stderr=\"$EVIDENCE_DIR/replay-command-stderr.$$\"",
        '    public_stdout="$command_stdout.public"',
        '    public_stderr="$command_stderr.public"',
        f"    printf '%s%s %s%s\\n' \"$C_CYAN\" {shell_quote(strings['run_command'])} \"$public_command\" \"$C_RESET\"",
        "    log_line \"\"",
        "    log_line \"[command] $public_command\"",
        "    if sh -c \"$command_text\" > \"$command_stdout\" 2> \"$command_stderr\"; then",
        "        status=0",
        "    else",
        "        status=\"$?\"",
        "    fi",
        '    if [ "$status" -ne 0 ] && [ -n "$diagnostic_command" ]; then',
        '        printf \'\\n[startup diagnostic]\\n\' >> "$command_stderr"',
        '        sh -c "$diagnostic_command" >> "$command_stderr" 2>&1 || true',
        "    fi",
        '    portable_reviewer_output < "$command_stdout" > "$public_stdout"',
        '    portable_reviewer_output < "$command_stderr" > "$public_stderr"',
        '    if [ "$status" -eq 0 ] && grep -Fq -- "$SUCCESS_MARKER" "$command_stdout" "$command_stderr"; then',
        '        OBSERVED_SUCCESS=1',
        '    fi',
        "    log_line \"stdout:\"",
        "    cat \"$public_stdout\" || true",
        "    cat \"$public_stdout\" >> \"$REPLAY_LOG\" || true",
        "    log_line \"stderr:\"",
        "    cat \"$public_stderr\" >&2 || true",
        "    cat \"$public_stderr\" >> \"$REPLAY_LOG\" || true",
        "    log_line \"exit status: $status\"",
        "    rm -f \"$command_stdout\" \"$command_stderr\" \"$public_stdout\" \"$public_stderr\"",
        "    if [ \"$status\" -eq 0 ]; then",
        "        return 0",
        "    fi",
        f"    printf '%s %s\\n' {shell_quote(strings['command_failed'])} \"$REPLAY_LOG_REL\" >&2",
        "    exit \"$status\"",
        "}",
        "",
        "verify_success_marker() {",
        "    marker=\"$1\"",
        '    if [ "$marker" = "$SUCCESS_MARKER" ] && [ "$OBSERVED_SUCCESS" -eq 1 ]; then',
        f"        highlight_success {shell_quote(strings['success_marker_seen'])}' '\"$marker\"",
        "        return 0",
        "    fi",
        f"    printf '%s %s\\n' {shell_quote(strings['success_marker_missing'])} \"$marker\" >&2",
        "    log_line \"[missing-success-marker] $marker\"",
        "    exit 1",
        "}",
        "",
        "record_direct_impact_marker() {",
        "    marker=\"$1\"",
        "    # Compatibility display label, never an observation or a log oracle.",
        '    printf \'%s%s%s\\n\' "$C_GREEN" "$marker" "$C_RESET"',
        "}",
        "",
        "recording_paths_owned() {",
        "    [ -n \"$ZHULONG_RECORDING_ROOT\" ] || return 1",
        "    [ -n \"$ZHULONG_RECORDING_STAGE_DIR\" ] || return 1",
        "    [ -n \"$ZHULONG_RECORDING_STAGE_ACK_DIR\" ] || return 1",
        "    [ -n \"$ZHULONG_RECORDING_OWNER_MARKER\" ] || return 1",
        "    case \"$ZHULONG_RECORDING_ROOT\" in /*) ;; *) return 1 ;; esac",
        "    case \"$ZHULONG_RECORDING_STAGE_DIR\" in \"$ZHULONG_RECORDING_ROOT\"/*) ;; *) return 1 ;; esac",
        "    case \"$ZHULONG_RECORDING_STAGE_ACK_DIR\" in \"$ZHULONG_RECORDING_ROOT\"/*) ;; *) return 1 ;; esac",
        "    case \"$ZHULONG_RECORDING_OWNER_MARKER\" in \"$ZHULONG_RECORDING_ROOT\"/*) ;; *) return 1 ;; esac",
        "    [ -d \"$ZHULONG_RECORDING_STAGE_DIR\" ] && [ ! -L \"$ZHULONG_RECORDING_STAGE_DIR\" ] || return 1",
        "    [ -d \"$ZHULONG_RECORDING_STAGE_ACK_DIR\" ] && [ ! -L \"$ZHULONG_RECORDING_STAGE_ACK_DIR\" ] || return 1",
        "    [ -f \"$ZHULONG_RECORDING_OWNER_MARKER\" ] && [ ! -L \"$ZHULONG_RECORDING_OWNER_MARKER\" ] || return 1",
        "    return 0",
        "}",
        "",
        "recording_checkpoint() {",
        "    stage=\"$1\"",
        "    expected_marker=\"$2\"",
        "    if [ -z \"$ZHULONG_RECORDING_ROOT$ZHULONG_RECORDING_STAGE_DIR$ZHULONG_RECORDING_STAGE_ACK_DIR$ZHULONG_RECORDING_OWNER_MARKER\" ]; then",
        "        return 0",
        "    fi",
        "    if ! recording_paths_owned; then",
        "        printf '%s\\n' 'Recording checkpoint paths are not recorder-owned; refusing to continue.' >&2",
        "        return 1",
        "    fi",
        "    case \"$stage\" in identity|code_or_trigger_context|final_impact) ;; *) return 1 ;; esac",
        "    RECORDING_SEQUENCE=$((RECORDING_SEQUENCE + 1))",
        "    RECORDING_EVENT_EPOCH=\"$(date +%s)\"",
        "    event_path=\"$ZHULONG_RECORDING_STAGE_DIR/${RECORDING_SEQUENCE}-${stage}.event.json\"",
        "    ack_path=\"$ZHULONG_RECORDING_STAGE_ACK_DIR/${RECORDING_SEQUENCE}-${stage}.ack.json\"",
        "    if ! python3 - \"$event_path\" \"$stage\" \"$RECORDING_SEQUENCE\" \"$RECORDING_EVENT_EPOCH\" \"$expected_marker\" "
        + ""
        + shell_quote(recording_identity["software_name"])
        + " "
        + shell_quote(recording_identity["tested_ref"])
        + " "
        + shell_quote(recording_identity["finding_slug"])
        + " "
        + shell_quote(recording_identity["direct_impact_marker"])
        + " "
        + shell_quote(recording_identity["oracle_marker"])
        + " "
        + shell_quote(recording_identity["code_context_identity"])
        + " "
        + shell_quote(recording_identity["trigger_context_identity"])
        + " <<'PY'",
        "import json",
        "import os",
        "import sys",
        "path, stage, sequence, event_timestamp, marker, software, tested_ref, slug, direct_marker, oracle, code_context, trigger_context = sys.argv[1:]",
        "payload = {",
        "    'protocol_version': 1,",
        "    'stage': stage,",
        "    'sequence': int(sequence),",
        "    'event_timestamp': int(event_timestamp),",
        "    'expected_marker': marker,",
        "    'canonical_identity': {",
        "        'software_name': software, 'tested_ref': tested_ref, 'finding_slug': slug,",
        "        'direct_impact_marker': direct_marker, 'oracle_marker': oracle,",
        "        'code_context_identity': code_context, 'trigger_context_identity': trigger_context,",
        "    },",
        "}",
        "temporary = path + '.tmp'",
        "with open(temporary, 'x', encoding='utf-8') as handle:",
        "    json.dump(payload, handle, ensure_ascii=False, separators=(',', ':'))",
        "    handle.write('\\n')",
        "os.replace(temporary, path)",
        "PY",
        "    then",
        "        printf '%s\\n' 'Recording checkpoint event generation failed.' >&2",
        "        return 1",
        "    fi",
        "    deadline=$(( $(date +%s) + ZHULONG_RECORDING_ACK_TIMEOUT_SECONDS ))",
        "    while :; do",
        "        if python3 - \"$ack_path\" \"$ZHULONG_RECORDING_STAGE_ACK_DIR\" \"$stage\" \"$RECORDING_SEQUENCE\" \"$expected_marker\" <<'PY'",
        "import json",
        "import os",
        "import stat",
        "import sys",
        "",
        "ack_path, ack_dir, stage, sequence_text, expected_marker = sys.argv[1:]",
        "",
        "def reject_duplicate_keys(pairs):",
        "    value = {}",
        "    for key, item in pairs:",
        "        if key in value:",
        "            raise ValueError('duplicate JSON key')",
        "        value[key] = item",
        "    return value",
        "",
        "try:",
        "    ack_dir_real = os.path.realpath(ack_dir)",
        "    ack_path_real = os.path.realpath(ack_path)",
        "    if os.path.dirname(ack_path_real) != ack_dir_real:",
        "        raise ValueError('ack path escapes recorder-owned directory')",
        "    metadata = os.lstat(ack_path)",
        "    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):",
        "        raise ValueError('ack is not an ordinary file')",
        "    descriptor = os.open(ack_path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))",
        "    try:",
        "        if not stat.S_ISREG(os.fstat(descriptor).st_mode):",
        "            raise ValueError('ack is not an ordinary file')",
        "        with os.fdopen(descriptor, 'r', encoding='utf-8') as handle:",
        "            descriptor = -1",
        "            payload = json.load(handle, object_pairs_hook=reject_duplicate_keys)",
        "    finally:",
        "        if descriptor >= 0:",
        "            os.close(descriptor)",
        "except (OSError, UnicodeError, ValueError, json.JSONDecodeError):",
        "    raise SystemExit(1)",
        "",
        "if not isinstance(payload, dict):",
        "    raise SystemExit(1)",
        "if not (",
        "    type(payload.get('protocol_version')) is int and payload['protocol_version'] == 1",
        "    and payload.get('status') == 'ack'",
        "    and payload.get('stage') == stage",
        "    and type(payload.get('sequence')) is int and payload['sequence'] == int(sequence_text)",
        "    and payload.get('expected_marker') == expected_marker",
        "):",
        "    raise SystemExit(1)",
        "PY",
        "        then",
        "            return 0",
        "        fi",
        "        if [ \"$(date +%s)\" -ge \"$deadline\" ]; then",
        "            printf '%s\\n' \"Recording checkpoint acknowledgement timed out: $stage\" >&2",
        "            return 1",
        "        fi",
        "        sleep \"$ZHULONG_RECORDING_ACK_POLL_SECONDS\"",
        "    done",
        "}",
        "",
        "print_banner() {",
        "    printf '\\n%s%s============================================================%s\\n' \"$C_CYAN\" \"$C_BOLD\" \"$C_RESET\"",
        "    printf '%s%s%s\\n' \"$C_CYAN\" \"$1\" \"$C_RESET\"",
        "    printf '%s%s============================================================%s\\n' \"$C_CYAN\" \"$C_BOLD\" \"$C_RESET\"",
        "}",
        "",
        "announce_step() {",
        "    printf '\\n%s%s[%s]%s %s\\n' \"$C_YELLOW\" \"$C_BOLD\" \"$1\" \"$C_RESET\" \"$2\"",
        "}",
        "",
        "focus_line() {",
        "    printf '%s%s %s %s\\n' \"$1\" \"$2\" \"$3\" \"$C_RESET\"",
        "}",
        "",
        "print_separator() {",
        "    printf '%s%s------------------------------------------------------------%s\\n' \"$C_MAGENTA\" \"$C_BOLD\" \"$C_RESET\"",
        "}",
        "",
        "highlight_success() {",
        "    printf '%s%s%s\\n' \"$C_GREEN\" \"$1\" \"$C_RESET\"",
        "    log_line \"$1\"",
        "}",
        "",
        "highlight_danger() {",
        "    printf '%s%s%s\\n' \"$C_RED\" \"$1\" \"$C_RESET\"",
        "}",
        "",
        "highlight_note() {",
        "    printf '%s%s%s\\n' \"$C_CYAN\" \"$1\" \"$C_RESET\"",
        "}",
        "",
        "print_target_identity() {",
        f"    focus_line \"$C_WHITE_ON_MAGENTA\" {shell_quote(' ' + strings['target_identity_label'] + ' ')} {shell_quote(' ' + project_name + '; ' + strings['target_version_label'] + ': ' + target_version + ' ')}",
        f"    focus_line \"$C_WHITE_ON_BLUE\" {shell_quote(' ' + strings['target_software_label'] + ' ')} {shell_quote(' ' + project_name + ' ')}",
        f"    focus_line \"$C_BLACK_ON_YELLOW\" {shell_quote(' ' + strings['target_version_label'] + ' ')} {shell_quote(' ' + target_version + ' ')}",
        *(
            [f"    focus_line \"$C_WHITE_ON_BLUE\" {shell_quote(' ' + strings['target_component_label'] + ' ')} {shell_quote(' ' + target_component + ' ')}"]
            if target_component
            else []
        ),
        *(
            [f"    focus_line \"$C_CYAN\" {shell_quote(' ' + strings['target_repo_label'] + ' ')} {shell_quote(' ' + target_repo_url + ' ')}"]
            if target_repo_url
            else []
        ),
        f"    log_line {shell_quote(strings['target_identity_label'] + ': ' + project_name + '; ' + strings['target_version_label'] + ': ' + target_version)}",
        f"    log_line {shell_quote(strings['target_software_label'] + ': ' + project_name)}",
        f"    log_line {shell_quote(strings['target_version_label'] + ': ' + target_version)}",
        *(
            [f"    log_line {shell_quote(strings['target_component_label'] + ': ' + target_component)}"]
            if target_component
            else []
        ),
        *(
            [f"    log_line {shell_quote(strings['target_repo_label'] + ': ' + target_repo_url)}"]
            if target_repo_url
            else []
        ),
        "}",
        "",
        "docker_ready() {",
        "    docker info >/dev/null 2>&1",
        "}",
        "",
        "first_bundle_compose_file() {",
        "    if [ -d \"$ATTACH_DIR\" ]; then",
        "        find \"$ATTACH_DIR\" -maxdepth 4 -type f \\( -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose*.yml' -o -name 'compose*.yaml' \\) -print -quit",
        "    fi",
        "}",
        "",
        "require_container_running() {",
        "    name=\"$1\"",
        "    if docker ps --format '{{.Names}}' | grep -Fx \"$name\" >/dev/null; then",
        "        return 0",
        "    fi",
        "    compose_file=\"$(first_bundle_compose_file)\"",
        f"    printf '%s %s\\n' {shell_quote(strings['container_missing'])} \"$name\" >&2",
        "    if [ -n \"$compose_file\" ]; then",
        "        compose_rel=\"$(bundle_relative_path \"$compose_file\")\"",
        f"        printf '%s\\n' {shell_quote(strings['compose_prereq'])} >&2",
        "        printf '  docker compose -f %s up -d\\n' \"$compose_rel\" >&2",
        "    else",
        f"        printf '%s\\n' {shell_quote(strings['compose_missing'])} >&2",
        "    fi",
        "    exit 1",
        "}",
        "",
        "show_code_hint() {",
        f"    announce_step {shell_quote(strings['code_hint_label'])} {shell_quote(strings['code_hint_step'])}",
        f"    printf '%s%s%s%s\\n' \"$C_WHITE_ON_BLUE\" \"$C_BOLD\" {shell_quote(strings['code_context_screen_title'])} \"$C_RESET\"",
    ]
    if code_snippet:
        script_lines.append(
            f"    focus_line \"$C_WHITE_ON_BLUE\" {shell_quote(' ' + strings['focus_location'] + ' ')} {shell_quote(' ' + code_location + ' ')}"
        )
        script_lines.append(
            f"    focus_line \"$C_BLACK_ON_YELLOW\" {shell_quote(' ' + strings['focus_risk'] + ' ')} {shell_quote(' ' + focus_risk_text + ' ')}"
        )
        script_lines.append(
            f"    focus_line \"$C_WHITE_ON_MAGENTA\" {shell_quote(' ' + strings['focus_oracle'] + ' ')} {shell_quote(' ' + focus_oracle_text + ' ')}"
        )
        script_lines.append("    pause_step \"$PAUSE_SHORT\"")
        script_lines.append(f"    printf '%s%s %s%s\\n' \"$C_GREEN\" {shell_quote(strings['code_hint_title'])} {shell_quote(code_location)} \"$C_RESET\"")
        if code_summary:
            script_lines.append(f"    printf '%s%s %s%s\\n' \"$C_GREEN\" {shell_quote(strings['code_hint_summary'])} {shell_quote(code_summary)} \"$C_RESET\"")
        if code_explanation:
            script_lines.append(f"    printf '%s%s %s%s\\n' \"$C_GREEN\" {shell_quote(strings['code_hint_explanation'])} {shell_quote(code_explanation)} \"$C_RESET\"")
        script_lines.append(f"    printf '%s%s%s%s\\n' \"$C_BLACK_ON_YELLOW\" \"$C_BOLD\" {shell_quote(strings['snippet_focus'])} \"$C_RESET\"")
        script_lines.append("    print_separator")
        script_lines.append("    cat <<'CODE_SNIPPET_EOF' | nl -ba | sed -n '1,24p'")
        script_lines.extend(snippet_preview or [""])
        script_lines.append("CODE_SNIPPET_EOF")
        script_lines.append("    print_separator")
        if snippet_truncated:
            script_lines.append(f"    highlight_note {shell_quote(strings['snippet_truncated'])}")
    else:
        script_lines.append(f"    printf '%s\\n' {shell_quote(strings['code_unavailable'])}")
    script_lines.extend([
        "    pause_step \"$PAUSE_LONG\"",
        "}",
        "",
        "show_vulnerability_analysis() {",
        f"    announce_step {shell_quote(strings['analysis_screen_label'])} {shell_quote(strings['analysis_screen_title'])}",
    ])
    analysis_rows = [
        (strings["analysis_input"], analysis_lookup["input"]),
        (strings["analysis_path"], analysis_lookup["path"]),
        (strings["analysis_sink"], analysis_lookup["sink"]),
        (strings["analysis_guard"], analysis_lookup["guard"]),
        (strings["analysis_adjacent"], analysis_lookup["adjacent"]),
        (strings["analysis_boundary"], analysis_lookup["boundary"]),
    ]
    if any(value for _label, value in analysis_rows):
        for label, value in analysis_rows:
            if value:
                script_lines.append(f"    focus_line \"$C_WHITE_ON_BLUE\" {shell_quote(' ' + label + ' ')} {shell_quote(' ' + value + ' ')}")
    else:
        script_lines.append(f"    printf '%s\\n' {shell_quote(strings['analysis_unavailable'])}")
    for line in analysis_detail_lines:
        script_lines.append(f"    highlight_note {shell_quote(line)}")
    script_lines.extend([
        "    pause_step \"$PAUSE_LONG\"",
        "}",
        "",
        "show_real_world_context() {",
        f"    announce_step {shell_quote(strings['real_world_screen_label'])} {shell_quote(strings['real_world_screen_title'])}",
    ])
    if real_world_lines:
        for line in real_world_lines:
            script_lines.append(f"    highlight_note {shell_quote(line)}")
    else:
        script_lines.append(f"    printf '%s\\n' {shell_quote(strings['real_world_unavailable'])}")
    script_lines.extend([
        "    pause_step \"$PAUSE_LONG\"",
        "}",
        "",
        "show_evidence_summary() {",
        f"    printf '\\n%s%s==================== {strings['evidence_summary_title']} ====================%s\\n' \"$C_GREEN\" \"$C_BOLD\" \"$C_RESET\"",
    ])
    palette_vars = ["$C_WHITE_ON_BLUE", "$C_WHITE_ON_MAGENTA", "$C_WHITE_ON_RED", "$C_BLACK_ON_YELLOW"]
    for idx, line in enumerate(evidence_lines, start=1):
        color_var = palette_vars[(idx - 1) % len(palette_vars)]
        label = f"{strings['evidence_hint']} {idx}"
        script_lines.append(f"    focus_line \"{color_var}\" {shell_quote(' ' + label + ' ')} {shell_quote(' ' + line + ' ')}")
        script_lines.append("    pause_step \"$PAUSE_SHORT\"")
    script_lines.extend([
        f"    printf '%s%s%s%s\\n' \"$C_GREEN\" \"$C_BOLD\" {shell_quote(strings['evidence_summary_result'])} \"$C_RESET\"",
        "    printf '%s%s====================================================%s\\n' \"$C_GREEN\" \"$C_BOLD\" \"$C_RESET\"",
        "}",
        "",
        "run_flow() {",
        "    init_replay_log",
        "    print_target_identity",
        "    pause_step \"$PAUSE_SHORT\"",
        f"    recording_checkpoint identity {shell_quote(recording_stage_markers['identity'])}",
        "    show_code_hint",
        "    show_vulnerability_analysis",
        "    show_real_world_context",
        f"    recording_checkpoint code_or_trigger_context {shell_quote(recording_stage_markers['code_or_trigger_context'])}",
    ])
    for container in required_containers:
        script_lines.append(f"    require_container_running {shell_quote(container)}")

    total_steps = len(steps)
    for idx, step in enumerate(steps, start=1):
        step_title = localized_script_step(step, idx, language)
        step_details = localized_script_details(step, language, path_map)
        commands = [replay_project_command(rewrite_command_for_bundle(command, path_map)) for command in ensure_list(step.get("commands") or step.get("command"))]
        evidence = localized_script_evidence(step, language)
        script_lines.append(f"    announce_step {shell_quote(f'{idx}/{max(total_steps, 1)}')} {shell_quote(step_title)}")
        for detail in step_details:
            script_lines.append(f"    printf '%s %s\\n' {shell_quote('-')} {shell_quote(detail)}")
        if step_details:
            script_lines.append("    pause_step \"$PAUSE_SHORT\"")
        for command in commands:
            diagnostics = replay_startup_diagnostics(command)
            command = replay_startup_command(command)
            script_lines.append("    pause_step \"$PAUSE_SHORT\"")
            suffix = " " + shell_quote(diagnostics) if diagnostics else ""
            script_lines.append(f"    run_logged_command {shell_quote(command)}{suffix}")
            script_lines.append("    pause_step \"$PAUSE_SHORT\"")
        for line in evidence:
            script_lines.append(f"    highlight_success {shell_quote(strings['evidence_hint'] + ' ' + line)}")
        if evidence:
            script_lines.append("    pause_step \"$PAUSE_LONG\"")

    if evidence_lines:
        script_lines.append(f"    announce_step {shell_quote(strings['final_focus_label'])} {shell_quote(strings['final_focus'])}")
        for line in evidence_lines:
            script_lines.append(f"    highlight_danger {shell_quote(line)}")
        script_lines.append("    pause_step \"$PAUSE_SHORT\"")
        script_lines.append("    verify_success_marker \"$SUCCESS_MARKER\"")
        script_lines.append("    record_direct_impact_marker \"$DIRECT_IMPACT_MARKER\"")
        script_lines.append(f"    recording_checkpoint final_impact {shell_quote(recording_stage_markers['final_impact'])}")
        script_lines.append(f"    highlight_success {shell_quote(strings['final_confirmed'])}")
        script_lines.append("    show_evidence_summary")
        script_lines.append("    pause_step \"$PAUSE_LONG\"")
    else:
        script_lines.append("    verify_success_marker \"$SUCCESS_MARKER\"")
        script_lines.append("    record_direct_impact_marker \"$DIRECT_IMPACT_MARKER\"")
        script_lines.append(f"    recording_checkpoint final_impact {shell_quote(recording_stage_markers['final_impact'])}")
        script_lines.append(f"    highlight_success {shell_quote(strings['final_confirmed'])}")
        script_lines.append("    show_evidence_summary")
        script_lines.append("    pause_step \"$PAUSE_LONG\"")
    script_lines.extend([
        "}",
        "",
        "main() {",
        "    if [ \"$RUNTIME\" != \"docker\" ]; then",
        f"        echo \"Usage: $0 [{usage_modes}] [docker]\" >&2",
        f"        echo {shell_quote(strings['docker_only'])} >&2",
        "        exit 1",
        "    fi",
        "",
        "    if ! command -v python3 >/dev/null 2>&1; then",
        "        echo 'REPLAY_TOOL_UNAVAILABLE: Python 3 is required for portable reviewer output; install it before replay.' >&2",
        "        exit 1",
        "    fi",
        *input_check_lines,
        "",
        '    COMPOSE_PROJECT_NAME="zhulong-replay-$(python3 -c \'import secrets; print(secrets.token_hex(16))\')"',
        "    export COMPOSE_PROJECT_NAME",
        "",
        "    if ! docker_ready; then",
        f"        echo {shell_quote(strings['docker_unavailable'])} >&2",
        "        exit 1",
        "    fi",
        "",
        "    case \"$MODE\" in",
    ])
    for mode in supported_modes:
        profile = generated_mode_profile(mode, language)
        script_lines.append(f"        {mode})")
        if mode.startswith("quick"):
            script_lines.append("            REVIEWER_PAUSE_SHORT=\"${REVIEWER_PAUSE_SHORT:-1}\"")
            script_lines.append("            REVIEWER_PAUSE_LONG=\"${REVIEWER_PAUSE_LONG:-2}\"")
            script_lines.append("            PAUSE_SHORT=\"$REVIEWER_PAUSE_SHORT\"")
            script_lines.append("            PAUSE_LONG=\"$REVIEWER_PAUSE_LONG\"")
        script_lines.append(f"            print_banner {shell_quote(strings['banner'])}")
        script_lines.append(f"            printf '%s %s\\n' {shell_quote(strings['mode'])} \"$MODE\"")
        script_lines.append(f"            printf '%s docker\\n' {shell_quote(strings['runtime'])}")
        if mode.startswith("record"):
            script_lines.append(f"            printf '%s\\n' {shell_quote(strings['review_title'])}")
        script_lines.append(f"            printf '%s\\n' {shell_quote(profile['intro'])}")
        if mode.startswith("record"):
            script_lines.append("            pause_step \"$PAUSE_LONG\"")
        else:
            script_lines.append("            pause_step \"$PAUSE_SHORT\"")
        script_lines.append("            run_flow")
        script_lines.append(f"            printf '%s\\n' {shell_quote(profile['done'])}")
        script_lines.append("            ;;")
    script_lines.extend([
        "        *)",
        f"            echo \"Usage: $0 [{usage_modes}] [docker]\" >&2",
        "            exit 1",
        "            ;;",
        "    esac",
        "}",
        "",
        "main \"$@\"",
        "",
    ])
    if "original_input" in finding:
        original = finding["original_input"]
        if not isinstance(original, dict) or not isinstance(original.get("text_path"), str):
            raise SystemExit("ORIGINAL_INPUT_INVALID: missing original text path")
        path = original["text_path"]
        if not path.startswith("attachments/") or ".." in PurePosixPath(path).parts:
            raise SystemExit("ORIGINAL_INPUT_INVALID: original text must be bundle-local")
        insertion = script_lines.index("run_flow() {")
        script_lines[insertion:insertion] = [
            "show_original_input() {",
            "    printf '\\n%s\\n' " + shell_quote("PoC 原始输入" if language == "zh-CN" else "PoC Original Input"),
            "    cat -- " + shell_quote(path),
            "    cat -- " + shell_quote(path) + ' >> "$REPLAY_LOG"',
            '    pause_step "$PAUSE_LONG"',
            "}", "",
        ]
        insertion = script_lines.index(f"    recording_checkpoint code_or_trigger_context {shell_quote(recording_stage_markers['code_or_trigger_context'])}")
        script_lines.insert(insertion, "    show_original_input")
    return "\n".join(script_lines)


def replace_paths_in_text(text: str, path_map: dict[str, str]) -> str:
    result = str(text)
    for original in sorted(path_map, key=len, reverse=True):
        bundled = path_map[original]
        if not original:
            continue
        if original.startswith("/"):
            result = result.replace(original, bundled)
            continue
        pattern = re.compile(rf"(?<!attachments/){re.escape(original)}")
        result = pattern.sub(bundled, result)
    result = result.replace("attachments/attachments/", "attachments/")
    return result


def bundled_path_for_value(value: Any, path_map: dict[str, str]) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    normalized = Path(text).as_posix().lstrip("./")
    if normalized.startswith("attachments/"):
        return path_map.get(normalized, path_map.get(text, normalized))
    return path_map.get(normalized, path_map.get(text, normalized))


def first_nonempty(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def first_docker_command(finding: dict[str, Any], fallback: str = "") -> str:
    raw_steps = finding.get("reproduction")
    if isinstance(raw_steps, list):
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            for command in ensure_list(step.get("commands") or step.get("command")):
                if "docker" in command.lower():
                    return command
    return fallback


def first_localized_step_value(finding: dict[str, Any], keys: tuple[str, ...], language: str) -> str:
    raw_steps = finding.get("reproduction")
    if not isinstance(raw_steps, list):
        return ""
    for step in reversed(raw_steps):
        if not isinstance(step, dict):
            continue
        for key in keys:
            values = localized_list(step, key, language)
            if values:
                return values[0]
    return ""


def bundle_relative_existing_file(bundle_dir: Path, rel: str, *, label: str) -> Path:
    text = str(rel or "").strip()
    rel_path = PurePosixPath(text)
    if (
        not text
        or rel_path.is_absolute()
        or ".." in rel_path.parts
        or any(part == "" for part in rel_path.parts)
    ):
        raise SystemExit(f"{label} must be a bundle-relative file path: {text or '<empty>'}")
    target = bundle_dir / Path(text)
    try:
        target.resolve().relative_to(bundle_dir.resolve())
    except ValueError as exc:
        raise SystemExit(f"{label} escapes the confirmed bundle: {text}") from exc
    if target.is_symlink():
        raise SystemExit(f"{label} must not be a symlink: {text}")
    if not target.is_file():
        raise SystemExit(f"{label} is missing from confirmed bundle: {text}")
    return target


def collect_bundled_attachment_paths(path_map: dict[str, str], bundle_dir: Path) -> list[str]:
    paths = sorted(
        {
            value
            for value in path_map.values()
            if value.startswith("attachments/")
            and not (bundle_dir / Path(value)).is_symlink()
            and (bundle_dir / Path(value)).is_file()
        }
    )
    return paths


def infer_poc_path(finding: dict[str, Any], path_map: dict[str, str], bundle_dir: Path) -> str:
    explicit = ensure_mapping(finding.get("verification_evidence")).get("poc_path")
    rel = bundled_path_for_value(explicit, path_map)
    if rel:
        return rel
    for value in collect_bundled_attachment_paths(path_map, bundle_dir):
        lowered = value.lower()
        if "/poc/" in lowered or lowered.endswith(".py") or lowered.endswith(".js") or lowered.endswith(".sh"):
            return value
    attachments = collect_bundled_attachment_paths(path_map, bundle_dir)
    return attachments[0] if attachments else ""


def write_verification_evidence(
    output_path: Path,
    finding: dict[str, Any],
    bundle_finding: dict[str, Any],
    path_map: dict[str, str],
    language: str,
    bundle_root_artifacts: list[dict[str, str]] | None = None,
) -> None:
    provided = ensure_mapping(finding.get("verification_evidence"))
    evidence_lines_for_marker = collect_reproduction_evidence_lines(finding, language)
    direct_impact_marker = direct_impact_marker_for_script(finding, evidence_lines_for_marker)
    slug = first_nonempty(provided.get("finding_slug"), finding.get("slug"), bundle_finding.get("slug"), output_path.parent.name)
    status = first_nonempty(provided.get("verification_status"), finding.get("verification_status"), "confirmed_in_docker")
    if status != "confirmed_in_docker":
        raise SystemExit(
            "Refusing to render a confirmed bundle unless verification_status is confirmed_in_docker: "
            f"{status}"
        )

    evidence_files = []
    raw_evidence_files = provided.get("evidence_files")
    if isinstance(raw_evidence_files, list):
        for item in raw_evidence_files:
            rel = bundled_path_for_value(item, path_map)
            if not rel:
                continue
            bundle_relative_existing_file(
                output_path.parent,
                rel,
                label=f"declared evidence file is missing ({item})",
            )
            if rel not in evidence_files:
                evidence_files.append(rel)
    for rel in collect_bundled_attachment_paths(path_map, output_path.parent):
        if rel not in evidence_files:
            evidence_files.append(rel)
    has_generated_replay_script = any(
        str(item.get("bundle_path") or "").startswith("run-")
        and str(item.get("bundle_path") or "").endswith(".sh")
        and str(item.get("original_path") or "").startswith(("generated:", "生成产物："))
        for item in (bundle_root_artifacts or [])
    )
    if has_generated_replay_script:
        replay_log_path = output_path.parent / REPLAY_LOG_RELATIVE_PATH
        if not replay_log_path.exists():
            raise SystemExit(
                "historical replay transcript is required at "
                f"{REPLAY_LOG_RELATIVE_PATH}; do not create a placeholder replay log."
            )
        bundle_relative_existing_file(
            output_path.parent,
            REPLAY_LOG_RELATIVE_PATH,
            label="historical replay transcript",
        )
        if REPLAY_LOG_RELATIVE_PATH not in evidence_files:
            evidence_files.append(REPLAY_LOG_RELATIVE_PATH)

    poc_path = bundled_path_for_value(provided.get("poc_path"), path_map) or infer_poc_path(finding, path_map, output_path.parent)
    if not poc_path:
        raise SystemExit(
            "verification_evidence.poc_path is required for confirmed bundles. "
            "Set findings[].verification_evidence.poc_path to a PoC file that is "
            "bundled under attachments/, or include a PoC attachment that the renderer can copy."
        )
    bundle_relative_existing_file(
        output_path.parent,
        poc_path,
        label="verification_evidence.poc_path",
    )
    if poc_path and poc_path not in evidence_files:
        evidence_files.insert(0, poc_path)

    docker_command = first_nonempty(
        provided.get("docker_command"),
        finding.get("docker_command"),
        first_docker_command(bundle_finding),
    )
    docker_image = first_nonempty(
        provided.get("docker_image"),
        finding.get("docker_image"),
    )
    if not docker_image:
        raise SystemExit(
            "verification_evidence.docker_image is required for confirmed bundles. "
            "Use the concrete Docker image tag or Docker Compose service used during verification."
        )
    if docker_image == "project-specific Docker image or Docker Compose service":
        raise SystemExit(
            "verification_evidence.docker_image must name the concrete Docker image or Compose service, "
            "not the placeholder text."
        )
    expected = first_nonempty(
        provided.get("expected_observation"),
        finding.get("expected_observation"),
        first_localized_step_value(bundle_finding, ("expected",), language),
    )
    observed = first_nonempty(
        provided.get("observed_observation"),
        finding.get("observed_observation"),
        first_localized_step_value(bundle_finding, ("observed", "results", "result"), language),
    )
    oracle_token = first_nonempty(
        provided.get("oracle_token"),
        finding.get("oracle_token"),
        observed,
    )
    severity_result = first_nonempty(
        provided.get("severity_escalation_result"),
        finding.get("severity_escalation_result"),
        localized_list(ensure_mapping(bundle_finding.get("cvss")), "rationale", language)[0]
        if localized_list(ensure_mapping(bundle_finding.get("cvss")), "rationale", language)
        else "",
        "Severity escalation was attempted; the final severity reflects the strongest Docker-verified oracle.",
    )

    evidence = {
        "schema_version": 1,
        "finding_slug": slug,
        "verification_status": status,
        "docker_required": True,
        "docker_image": docker_image,
        "docker_command": docker_command,
        "poc_path": poc_path,
        "expected_observation": expected,
        "observed_observation": observed,
        "oracle_token": oracle_token,
        "direct_impact_marker": direct_impact_marker,
        "evidence_files": evidence_files,
        "severity_escalation_attempted": bool(
            provided.get("severity_escalation_attempted", finding.get("severity_escalation_attempted", True))
        ),
        "severity_escalation_result": severity_result,
    }
    for field in (
        "source_binding",
        "fixture_provenance",
        "impact_claims",
        "deployment_prerequisites",
        "validity_review",
    ):
        if field in finding:
            evidence[field] = finding[field]
    (output_path.parent / "verification-evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def render_validity_review(doc: Document, finding: dict[str, Any], language: str) -> None:
    review = ensure_mapping(finding.get("validity_review"))
    if not review:
        return
    claims = [item for item in finding.get("impact_claims", []) if isinstance(item, dict)] if isinstance(finding.get("impact_claims"), list) else []
    prerequisites = [item for item in finding.get("deployment_prerequisites", []) if isinstance(item, dict)] if isinstance(finding.get("deployment_prerequisites"), list) else []
    if language == "zh-CN":
        doc.add_heading("源码绑定有效性与分类结论", level=1)
        labels = (
            ("有效性结论", review.get("validity_verdict")),
            ("分类决定", review.get("classification_decision")),
            ("最终漏洞类型", review.get("final_bug_class")),
            ("最终严重性", review.get("final_severity")),
            ("最终 CWE", review.get("final_cwe") or "不适用"),
            ("审查依据", review.get("rationale")),
        )
        condition_heading = "经源码绑定的部署条件"
        claim_heading = "已支持的影响声明"
        nonclaim_heading = "不声称的更强影响"
    else:
        doc.add_heading("Source-Bound Validity and Classification Decision", level=1)
        labels = (
            ("Validity Verdict", review.get("validity_verdict")),
            ("Classification Decision", review.get("classification_decision")),
            ("Final Bug Class", review.get("final_bug_class")),
            ("Final Severity", review.get("final_severity")),
            ("Final CWE", review.get("final_cwe") or "Not applicable"),
            ("Rationale", review.get("rationale")),
        )
        condition_heading = "Source-Bound Deployment Prerequisites"
        claim_heading = "Supported Impact Claims"
        nonclaim_heading = "Unsupported Stronger Impacts / Non-Claims"
    for label, value in labels:
        if str(value or "").strip():
            doc.add_paragraph(f"{label}: {value}")
    supported = {str(item) for item in review.get("supported_impact_claim_ids", [])} if isinstance(review.get("supported_impact_claim_ids"), list) else set()
    doc.add_heading(claim_heading, level=2)
    for claim in claims:
        if str(claim.get("id") or "") in supported:
            doc.add_paragraph(f"{claim.get('id')}: {claim.get('statement')}", style="List Bullet")
    prerequisite_ids = {str(item) for item in review.get("deployment_prerequisite_ids", [])} if isinstance(review.get("deployment_prerequisite_ids"), list) else set()
    doc.add_heading(condition_heading, level=2)
    if prerequisite_ids:
        for prerequisite in prerequisites:
            if str(prerequisite.get("id") or "") in prerequisite_ids:
                doc.add_paragraph(f"{prerequisite.get('id')}: {prerequisite.get('description')}", style="List Bullet")
    else:
        doc.add_paragraph("无额外部署条件。" if language == "zh-CN" else "No additional deployment prerequisites.")
    doc.add_heading(nonclaim_heading, level=2)
    for item in review.get("stronger_impacts_not_claimed", []) if isinstance(review.get("stronger_impacts_not_claimed"), list) else []:
        doc.add_paragraph(str(item), style="List Bullet")


def write_source_bound_materials(bundle_dir: Path, bundle_finding: dict[str, Any]) -> None:
    required_fields = (
        "source_binding",
        "fixture_provenance",
        "impact_claims",
        "deployment_prerequisites",
        "validity_review",
    )
    if not all(field in bundle_finding for field in required_fields):
        return
    portable_finding = dict(bundle_finding)
    portable_finding.pop("project_root", None)
    portable_finding.pop("project_root_dir", None)
    (bundle_dir / "findings.json").write_text(
        json.dumps({"findings": [portable_finding]}, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    review_payload = {
        "schema_version": 1,
        **{field: portable_finding[field] for field in required_fields},
    }
    (bundle_dir / "validity-review.json").write_text(
        json.dumps(review_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    reviewer_index_path = bundle_dir / "attachments/reviewer-evidence-index.json"
    if not reviewer_index_path.is_file():
        root_scripts = sorted(path.name for path in bundle_dir.glob("run-*.sh") if path.is_file())
        if not root_scripts and isinstance(portable_finding.get("bundle_root_artifacts"), list):
            root_scripts = [
                str(item.get("output_name") or "").strip()
                for item in portable_finding["bundle_root_artifacts"]
                if isinstance(item, dict) and str(item.get("output_name") or "").startswith("run-")
            ]
        claims = portable_finding.get("impact_claims") if isinstance(portable_finding.get("impact_claims"), list) else []
        evidence_paths = []
        oracle_tokens = []
        for claim in claims:
            if not isinstance(claim, dict):
                continue
            oracle = claim.get("deterministic_oracle")
            if isinstance(oracle, dict):
                if str(oracle.get("evidence_path") or "").strip():
                    evidence_paths.append(str(oracle["evidence_path"]))
                if str(oracle.get("token") or "").strip():
                    oracle_tokens.append(str(oracle["token"]))
        reviewer_index_path.parent.mkdir(parents=True, exist_ok=True)
        reviewer_index_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "replay_command": (
                        f"REVIEWER_PAUSE_SHORT=0 REVIEWER_PAUSE_LONG=0 ./{root_scripts[0]} quick docker"
                        if root_scripts else ""
                    ),
                    "evidence_artifacts": [{"path": item} for item in evidence_paths],
                    "oracle_tokens": oracle_tokens,
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    if reviewer_index_path.is_file():
        try:
            reviewer_index = json.loads(reviewer_index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"reviewer evidence index is invalid JSON: {exc}") from exc
        if not isinstance(reviewer_index, dict):
            raise SystemExit("reviewer evidence index must contain a JSON object")
        reviewer_index["source_binding"] = portable_finding["source_binding"]
        reviewer_index["fixture_provenance"] = portable_finding["fixture_provenance"]
        reviewer_index["impact_claims"] = portable_finding["impact_claims"]
        reviewer_index["deployment_prerequisites"] = portable_finding["deployment_prerequisites"]
        reviewer_index["validity_review"] = portable_finding["validity_review"]
        reviewer_index["validity_review_path"] = "validity-review.json"
        reviewer_index_path.write_text(
            json.dumps(reviewer_index, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


def rewrite_value(value: Any, path_map: dict[str, str], project_root: Path) -> Any:
    if isinstance(value, str):
        return replace_paths_in_text(value, path_map)
    if isinstance(value, list):
        return [rewrite_value(item, path_map, project_root) for item in value]
    if isinstance(value, dict):
        rewritten = {}
        for key, item in value.items():
            if key == "location":
                rewritten[key] = normalize_relative_to_project(item, project_root)
            elif key == "path":
                rel = normalize_relative_to_project(item, project_root)
                rewritten[key] = path_map.get(rel, rel)
            else:
                rewritten[key] = rewrite_value(item, path_map, project_root)
        return rewritten
    return value


def prepare_finding_for_bundle(
    finding: dict[str, Any], path_map: dict[str, str], project_root: Path
) -> dict[str, Any]:
    rewritten = rewrite_value(finding, path_map, project_root)
    if isinstance(rewritten, dict):
        # Repository identities and quoted bytes are not delivery-path prose.
        if "source_binding" in finding:
            rewritten["source_binding"] = finding["source_binding"]
        originals = finding.get("code_context")
        rewritten_items = rewritten.get("code_context")
        pairs = zip(originals, rewritten_items) if isinstance(originals, list) and isinstance(rewritten_items, list) else []
        for original, item in pairs:
            if not isinstance(original, dict) or not isinstance(item, dict):
                continue
            item["snippet"] = original.get("snippet", "")
            item.pop("source_attachment", None)
            location = re.fullmatch(r"(.+):([1-9][0-9]*)(?:-([1-9][0-9]*))?", str(item.get("location", "")))
            refs = ensure_mapping(finding.get("source_binding")).get("source_references", [])
            bound = location and isinstance(refs, list) and any(
                isinstance(ref, dict) and ref.get("path") == location.group(1)
                and ref.get("start_line") == int(location.group(2))
                and ref.get("end_line") == int(location.group(3) or location.group(2)) for ref in refs
            )
            if bound and location.group(1) in path_map:
                item["source_attachment"] = path_map[location.group(1)]
        return rewritten
    return dict(finding)


def render_impact_paragraph(impact: dict[str, Any], language: str) -> str:
    lines = []
    affected_versions = localized_string(impact, "affected_versions", language)
    mapping = [
        (tr(language, "impact_package"), impact.get("package") or impact.get("project")),
        (tr(language, "impact_component"), ensure_relpath(impact.get("component"))),
        (tr(language, "impact_versions_label"), affected_versions or impact.get("version")),
        (tr(language, "repo_url"), impact.get("repo_url") or impact.get("repository")),
    ]
    for label, value in mapping:
        if value:
            lines.append(format_kv(language, label, value))
    lines.extend(localized_list(impact, "extra", language))
    return "\n".join(lines) if lines else ("Impact details are not provided yet." if language == "en-US" else "影响信息待补充。")


def render_cvss_paragraph(cvss: dict[str, Any], language: str) -> str:
    lines = []
    vector = str(cvss.get("vector") or "").strip()
    if vector.startswith("CVSS:3.1/"):
        vector_label = tr(language, "cvss31_vector")
    else:
        vector_label = tr(language, "cvss4_vector")
    mapping = [
        (vector_label, vector),
        (tr(language, "base_score"), cvss.get("score")),
        (
            tr(language, "severity"),
            severity_en_from_any(cvss.get("severity")) if language == "en-US" else severity_cn_from_any(cvss.get("severity")),
        ),
    ]
    for label, value in mapping:
        if value is not None and value != "":
            lines.append(format_kv(language, label, value))
    return "\n".join(lines) if lines else ("CVSS details are not provided yet." if language == "en-US" else "CVSS 信息待补充。")


def validate_generated_docx(output_path: Path) -> None:
    if not output_path.exists():
        raise RuntimeError(f"DOCX was not created: {output_path}")
    if not zipfile.is_zipfile(output_path):
        raise RuntimeError(
            f"Generated file is not a valid DOCX/ZIP container: {output_path}. "
            "Do not save plain text or model replies with a .docx extension."
        )
    with zipfile.ZipFile(output_path) as zf:
        names = set(zf.namelist())
    required = {"[Content_Types].xml", "word/document.xml", "_rels/.rels"}
    missing = sorted(required - names)
    if missing:
        raise RuntimeError(
            f"Generated DOCX is missing required OOXML members {missing}: {output_path}"
        )


def render_code_context(doc: Document, finding: dict[str, Any], language: str) -> None:
    items = finding.get("code_context")
    if not isinstance(items, list) or not items:
        return
    renderable_items = [item for item in items if isinstance(item, dict)]
    if not renderable_items:
        return
    doc.add_heading(tr(language, "code_context"), level=2)
    for idx, item in enumerate(renderable_items, start=1):
        location = ensure_relpath(item.get("location"))
        summary = localized_string(item, "summary", language)
        snippet = str(item.get("snippet", "")).rstrip("\r\n")
        explanation = localized_string(item, "explanation", language)
        if location:
            doc.add_paragraph(f"{idx}. {location}", style="List Bullet")
        if summary:
            doc.add_paragraph(summary)
        if snippet:
            for line in snippet.splitlines():
                add_compact_code_paragraph(doc, line)
        if explanation:
            doc.add_paragraph(explanation)


def collect_quality_values(finding: dict[str, Any], keys: tuple[str, ...], language: str) -> list[str]:
    for key in keys:
        values = localized_list(finding, key, language)
        if values:
            return values
        value = localized_string(finding, key, language)
        if value:
            return [value]
    for key in keys:
        raw = finding.get(key)
        values = ensure_list(raw)
        if values:
            return values
    return []


def strip_known_analysis_marker(text: str, language: str) -> str:
    localized = localize_analysis_marker(text, language).strip()
    markers = (
        ["入口/可控输入：", "实际影响/边界：", "前置条件："]
        if language == "zh-CN"
        else ["Entry / controllable input:", "Practical impact / boundary:", "Preconditions:"]
    )
    for marker in markers:
        if localized.startswith(marker):
            return localized[len(marker):].strip()
    return localized


def first_analysis_value(finding: dict[str, Any], language: str, markers: tuple[str, ...]) -> str:
    for item in localized_list(finding, "analysis", language):
        localized = localize_analysis_marker(item, language)
        for marker in markers:
            if localized.startswith(marker):
                return strip_known_analysis_marker(localized, language)
    return ""


def impact_extra_text(finding: dict[str, Any], language: str) -> str:
    impact = ensure_mapping(finding.get("impact"))
    extras = localized_list(impact, "extra", language)
    if not extras:
        return ""
    skip_markers = (
        ("路径", "验证环境", "执行位置", "poc")
        if language == "zh-CN"
        else ("path", "verification environment", "execution location", "poc")
    )
    impact_markers = (
        ("影响", "读取", "泄露", "暴露", "未授权", "拒绝服务", "ssrf", "内网", "敏感")
        if language == "zh-CN"
        else ("impact", "read", "leak", "disclos", "exposure", "unauthorized", "denial of service", "ssrf", "sensitive")
    )
    focused = [
        item for item in extras
        if any(marker in item.lower() for marker in impact_markers)
        and not any(marker in item.lower() for marker in skip_markers)
    ]
    return "；".join(focused)


def cvss_rationale_text(finding: dict[str, Any], language: str) -> str:
    cvss = ensure_mapping(finding.get("cvss"))
    rationale = localized_list(cvss, "rationale", language)
    return "；".join(rationale)


def quality_condition_text(finding: dict[str, Any], kind: str, language: str) -> str:
    if kind == "attacker":
        explicit = collect_quality_values(
            finding,
            ("attacker_condition", "attacker_conditions", "attacker_precondition", "attack_preconditions"),
            language,
        )
        if explicit:
            return "；".join(explicit)
        entry = first_analysis_value(
            finding,
            language,
            ("入口/可控输入：", "Entry / controllable input:"),
        )
        if entry:
            return entry
        preconditions = collect_quality_values(finding, ("preconditions", "precondition"), language)
        if language == "zh-CN":
            attacker_preconditions = [item for item in preconditions if "攻击者" in item or "可控" in item]
        else:
            attacker_preconditions = [
                item for item in preconditions
                if "attacker" in item.lower() or "control" in item.lower()
            ]
        if attacker_preconditions:
            return "；".join(attacker_preconditions)
        return (
            "攻击者需要能够访问已确认的漏洞入口，并控制复现步骤中使用的输入；具体权限以 Docker 复现命令和成功证据为准。"
            if language == "zh-CN"
            else "The attacker must be able to reach the confirmed vulnerable entry point and control the input used by the Docker PoC; required privilege is bounded by the reproduction steps and success evidence."
        )

    if kind == "server":
        explicit = collect_quality_values(
            finding,
            ("server_condition", "server_conditions", "server_precondition", "server_preconditions"),
            language,
        )
        if explicit:
            return "；".join(explicit)
        preconditions = collect_quality_values(finding, ("preconditions", "precondition"), language)
        if preconditions:
            return "；".join(preconditions)
        impact = ensure_mapping(finding.get("impact"))
        affected = localized_string(impact, "affected_versions", language) or str(impact.get("affected_versions") or "").strip()
        component = ensure_relpath(impact.get("component"))
        pieces = []
        if affected:
            pieces.append(affected)
        if component:
            pieces.append(component)
        if pieces:
            return (
                "服务端运行报告影响范围中的组件/版本：" + "；".join(pieces)
                if language == "zh-CN"
                else "The server runs the affected component/version described in the report: " + "; ".join(pieces)
            )
        return (
            "服务端运行受影响版本，并启用报告复现步骤中使用的组件路径；Docker 证据未依赖宿主机回退。"
            if language == "zh-CN"
            else "The server runs the affected version and component path exercised by the report reproduction steps; the Docker evidence does not rely on a host fallback."
        )

    explicit = collect_quality_values(
        finding,
        ("security_impact", "security_impacts", "impact_statement", "confirmed_impact"),
        language,
    )
    if explicit:
        return "；".join(explicit)
    text = impact_extra_text(finding, language) or cvss_rationale_text(finding, language)
    if text:
        return text
    return (
        "安全影响限定为 Docker 证据确认的机密性、完整性或可用性影响；不得扩大到未验证的更强效果。"
        if language == "zh-CN"
        else "Security impact is limited to the confidentiality, integrity, or availability effect confirmed by Docker evidence; stronger unverified effects must not be claimed."
    )


def render_quality_gate_sections(doc: Document, finding: dict[str, Any], language: str) -> None:
    for kind, key in (
        ("attacker", "attacker_condition"),
        ("server", "server_condition"),
        ("impact", "security_impact"),
    ):
        doc.add_paragraph(
            format_kv(language, tr(language, key), quality_condition_text(finding, kind, language)),
            style="List Bullet",
        )


def real_world_exploitability_lines(finding: dict[str, Any], language: str) -> list[str]:
    explicit = (
        localized_list(finding, "real_world_exploitability", language)
        or localized_list(finding, "practical_exploitation_path", language)
        or localized_list(finding, "exploitability_boundary", language)
    )
    if explicit:
        return explicit

    attacker = quality_condition_text(finding, "attacker", language)
    server = quality_condition_text(finding, "server", language)
    impact = quality_condition_text(finding, "impact", language)
    project_name = str(finding.get("project_name", "target project")).strip() or "target project"
    component = (
        localized_string(finding, "component", language)
        or localized_string(finding, "package", language)
        or localized_vuln_type(finding, language)
    )
    code_items = finding.get("code_context")
    first_code = code_items[0] if isinstance(code_items, list) and code_items and isinstance(code_items[0], dict) else {}
    code_location = ensure_relpath(first_code.get("location"))
    evidence = collect_balanced_reproduction_evidence_lines(finding, language, limit=2)
    direct_impact_marker = direct_impact_marker_for_script(finding, evidence)
    observable = evidence[0] if evidence else (
        "报告中的成功判据应通过响应、日志、错误输出、存储记录或操作员可见证据外显。"
        if language == "zh-CN"
        else "The success oracle should become visible through a response, log, error output, stored record, or operator-visible artifact."
    )
    if language == "zh-CN":
        scenario = (
            f"在真实部署中，{project_name} 的 {component} 处理来自用户、客户端、集成服务或上游系统的数据；"
            f"当服务端满足以下条件时，问题具备可触发场景：{server}"
        )
        trigger_chain = (
            f"攻击者可控输入进入受影响功能后到达 {code_location or component}，"
            "并触发 Docker 复现中记录的脆弱路径。"
        )
        direct_impact = f"{impact}；直接危害由 replay log 中的 {direct_impact_marker} 标记和以下成功判据支撑：{observable}"
        boundary = (
            "Docker PoC 已验证的影响边界为上述成功判据能够证明的效果；"
            "报告不声称未由 Docker 输出、响应、日志或证据文件证明的更强影响。"
        )
    else:
        scenario = (
            f"In a real deployment, {project_name}'s {component} processes data from users, clients, "
            f"integrations, or upstream systems; the issue is reachable when the server-side condition holds: {server}"
        )
        trigger_chain = (
            f"Attacker-controlled input reaches {code_location or component} and triggers the fragile path "
            "recorded by the Docker reproduction."
        )
        direct_impact = (
            f"{impact}; the direct impact is supported by the {direct_impact_marker} marker "
            f"in the replay log and by this success oracle: {observable}"
        )
        boundary = (
            "The verified impact boundary is limited to the effect proven by the Docker PoC success oracle; "
            "the report does not claim stronger impact that is not proven by Docker output, responses, logs, or evidence files."
        )
    return [
        format_kv(language, tr(language, "practical_scenario"), scenario),
        format_kv(language, tr(language, "attacker_path"), attacker),
        format_kv(language, tr(language, "trigger_chain"), trigger_chain),
        format_kv(language, tr(language, "direct_impact"), direct_impact),
        format_kv(language, tr(language, "verified_boundary"), boundary),
    ]


def render_real_world_exploitability(doc: Document, finding: dict[str, Any], language: str) -> None:
    doc.add_heading(tr(language, "real_world_exploitability"), level=2)
    for line in real_world_exploitability_lines(finding, language):
        doc.add_paragraph(line, style="List Bullet")


def render_environment_files(doc: Document, finding: dict[str, Any], language: str) -> None:
    items = finding.get("environment_files")
    if not isinstance(items, list) or not items:
        return
    doc.add_heading(tr(language, "env_files"), level=1)
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        path = ensure_relpath(item.get("path"))
        purpose = localized_string(item, "purpose", language)
        snippet = str(item.get("snippet", "")).strip()
        note = localized_string(item, "note", language)
        doc.add_paragraph(f"{idx}. {path}", style="List Bullet")
        if purpose:
            doc.add_paragraph(tr(language, "purpose_inline", purpose=purpose))
        if note:
            doc.add_paragraph(tr(language, "note_inline", note=note))
        if snippet:
            for line in snippet.splitlines():
                doc.add_paragraph(line, style="Intense Quote")


def render_reproduction(doc: Document, reproduction_steps: list[dict[str, Any]], language: str) -> None:
    doc.add_heading(tr(language, "reproduction"), level=1)
    if not reproduction_steps:
        doc.add_paragraph(tr(language, "repro_pending"))
        return
    for index, step in enumerate(reproduction_steps, start=1):
        title = read_localized_string(step, "title", language)
        if not title:
            title = f"{index}. Reproduction Step" if language == "en-US" else f"{index}. 复现步骤"
        doc.add_heading(title, level=2)
        details = localized_list(step, "details", language) or localized_list(step, "detail", language)
        add_paragraphs(doc, details)
        add_labeled_block(doc, tr(language, "related_artifacts"), [ensure_relpath(x) for x in ensure_list(step.get("artifacts") or step.get("artifact"))])
        add_labeled_block(doc, tr(language, "commands"), ensure_list(step.get("commands") or step.get("command")), style="Intense Quote")
        add_labeled_block(doc, tr(language, "expected"), localized_list(step, "expected", language))
        add_labeled_block(doc, tr(language, "observed"), localized_list(step, "observed", language))
        add_labeled_block(doc, tr(language, "notes"), localized_list(step, "notes", language) or localized_list(step, "note", language))
        add_labeled_block(doc, tr(language, "results"), localized_list(step, "results", language) or localized_list(step, "result", language))


def collect_reproduction_evidence_lines(finding: dict[str, Any], language: str) -> list[str]:
    lines: list[str] = []
    for step_lines in collect_reproduction_evidence_groups(finding, language):
        lines.extend(step_lines)
    return lines


def collect_reproduction_evidence_groups(finding: dict[str, Any], language: str) -> list[list[str]]:
    grouped_lines: list[list[str]] = []
    raw_steps = finding.get("reproduction")
    if not isinstance(raw_steps, list):
        return grouped_lines
    for index, step in enumerate(raw_steps, start=1):
        if not isinstance(step, dict):
            continue
        title = read_localized_string(step, "title", language) or (
            f"{index}. Reproduction Step" if language == "en-US" else f"{index}. 复现步骤"
        )
        step_lines: list[str] = []
        seen_step_lines: set[str] = set()
        result_groups = localized_list(step, "results", language) or localized_list(step, "result", language)
        observed_group = localized_list(step, "observed", language)
        for group_name, group in (("result", result_groups), ("observed", observed_group)):
            for item in group:
                text = str(item).strip()
                if not text or text in seen_step_lines:
                    continue
                seen_step_lines.add(text)
                if group_name == "observed":
                    prefix = "Observed result: " if language == "en-US" else "实际结果："
                    if not text.startswith(prefix):
                        text = f"{prefix}{text}"
                step_lines.append(text)
        formatted_lines: list[str] = []
        for item in step_lines:
            text = str(item).strip()
            if text:
                formatted_lines.append(f"{title}: {text}")
        if formatted_lines:
            grouped_lines.append(formatted_lines)
    return grouped_lines


def collect_balanced_reproduction_evidence_lines(
    finding: dict[str, Any], language: str, limit: int = 4
) -> list[str]:
    if limit <= 0:
        return []
    groups = [prioritize_reviewer_evidence_group(group, language) for group in collect_reproduction_evidence_groups(finding, language) if group]
    if not groups:
        return []

    selected: list[str] = []
    for group in groups:
        if len(selected) >= limit:
            break
        selected.append(group.pop(0))

    while len(selected) < limit:
        made_progress = False
        for group in groups:
            if len(selected) >= limit:
                break
            if not group:
                continue
            selected.append(group.pop(0))
            made_progress = True
        if not made_progress:
            break

    return selected


def prioritize_reviewer_evidence_group(group: list[str], language: str) -> list[str]:
    generic_markers = (
        ["实际结果：已完成", "结果证据：已完成"]
        if language == "zh-CN"
        else ["Observed result: completed", "Observed result: done", "Evidence: completed"]
    )

    def score(text: str) -> tuple[int, int]:
        normalized = str(text).strip()
        is_generic = any(marker in normalized for marker in generic_markers)
        return (1 if is_generic else 0, len(normalized))

    return sorted(group, key=score)


def write_reproduction_supplement(
    output_path: Path,
    finding: dict[str, Any],
    language: str,
    path_map: dict[str, str],
    bundle_root_artifacts: list[dict[str, str]] | None = None,
) -> None:
    bundle_root_artifacts = bundle_root_artifacts or []
    project_name = str(finding.get("project_name", "target-project")).strip() or "target-project"
    vuln_type = localized_vuln_type(finding, language)
    lines = [
        tr(language, "supplement_title", project_name=project_name, vuln_type=vuln_type),
        "",
        tr(language, "supplement_goal"),
        "",
    ]
    description = localized_list(finding, "description", language)
    if description:
        lines.extend(description[:2])
    else:
        lines.append(
            "This supplement provides the shortest reproducible path and reviewer-facing success evidence for the confirmed vulnerability."
            if language == "en-US"
            else "本补充说明用于提供已确认漏洞的最短复现路径与面向审核人员的成功证据。"
        )
    lines.extend(["", tr(language, "supplement_env"), "", tr(language, "supplement_docker_only"), ""])
    lines.extend([tr(language, "supplement_shortest_path"), ""])
    scripts = [str(item.get("bundle_path") or "").strip() for item in bundle_root_artifacts if str(item.get("bundle_path") or "").strip()]
    if scripts:
        lines.append(tr(language, "supplement_shortest_with_script", script=scripts[0]))
    else:
        lines.append(tr(language, "supplement_shortest_without_script"))

    raw_steps = finding.get("reproduction")
    if isinstance(raw_steps, list):
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            title = read_localized_string(step, "title", language)
            details = [
                normalize_reviewer_detail(replace_paths_in_text(item, path_map), language)
                for item in (localized_list(step, "details", language) or localized_list(step, "detail", language))
            ]
            commands = [rewrite_command_for_bundle(command, path_map) for command in ensure_list(step.get("commands") or step.get("command"))]
            if title:
                lines.extend(["", title])
            for item in details:
                lines.append(item)
            for command in commands:
                lines.append(f"`{command}`")

    lines.extend(["", tr(language, "supplement_evidence"), ""])
    evidence_lines = collect_reproduction_evidence_lines(finding, language)
    if evidence_lines:
        lines.extend(f"- {line}" for line in evidence_lines)
    else:
        lines.append(tr(language, "supplement_evidence_missing"))

    lines.extend(["", tr(language, "supplement_real_world"), ""])
    lines.extend(f"- {line}" for line in real_world_exploitability_lines(finding, language))

    lines.extend(["", tr(language, "supplement_bundle"), ""])
    if scripts:
        lines.append(tr(language, "supplement_bundle_scripts"))
        lines.extend(f"- `{script}`" for script in scripts)
    lines.append(tr(language, "supplement_bundle_attachments"))

    lines.extend(["", tr(language, "supplement_conclusion"), ""])
    final_verdict = localized_list(finding, "final_verdict", language)
    if final_verdict:
        lines.extend(final_verdict)
    else:
        lines.append(tr(language, "supplement_conclusion_default"))

    supplement_path = output_path.with_name(build_supplement_note_filename(output_path.name, language))
    supplement_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_attachment_notes(
    output_path: Path,
    finding: dict[str, Any],
    path_map: dict[str, str],
    project_root: Path,
    language: str,
    bundle_root_artifacts: list[dict[str, str]] | None = None,
) -> None:
    lines = [tr(language, "attachment_notes_title"), "", tr(language, "report_for", name=output_path.name), "", tr(language, "directory_structure"), ""]
    lines.append(tr(language, "report_body", name=output_path.name))
    if bundle_root_artifacts:
        for item in bundle_root_artifacts:
            bundled_path = str(item.get("bundle_path") or "").strip()
            if bundled_path:
                lines.append(
                    f"- `{bundled_path}`：{'最小复现脚本或辅助验证产物。' if language == 'zh-CN' else 'minimal reproduction helper or supporting verification artifact.'}"
                )
    if path_map:
        lines.append(tr(language, "attachments_dir"))
    lines.append("")
    lines.append(tr(language, "attachment_usage"))
    lines.append("")

    entries = []
    for key in ("attachments", "environment_files"):
        value = finding.get(key)
        if isinstance(value, list):
            entries.extend(value)

    seen: set[str] = set()
    index = 1
    for item in bundle_root_artifacts or []:
        bundled = str(item.get("bundle_path") or "").strip()
        original = str(item.get("original_path") or "").strip()
        if not bundled or not original or bundled in seen:
            continue
        seen.add(bundled)
        purpose = str(item.get("purpose_en") if language == "en-US" else item.get("purpose") or "").strip() or tr(language, "attachment_missing")
        lines.append(f"### {index}. `{bundled}`")
        lines.append(tr(language, "original_path", path=original))
        lines.append(tr(language, "purpose", purpose=purpose))
        lines.append("")
        index += 1

    for item in entries:
        if not isinstance(item, dict):
            continue
        original = normalize_relative_to_project(item.get("path"), project_root)
        bundled = path_map.get(original, original)
        if not original or bundled in seen:
            continue
        seen.add(bundled)
        purpose = localized_string(item, "purpose", language) or tr(language, "attachment_missing")
        lines.append(f"### {index}. `{bundled}`")
        lines.append(tr(language, "original_path", path=original))
        lines.append(tr(language, "purpose", purpose=purpose))
        lines.append("")
        index += 1

    notes_path = output_path.with_name(build_attachment_notes_filename(output_path.name, language))
    notes_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_analysis(doc: Document, finding: dict[str, Any], language: str) -> None:
    doc.add_heading(tr(language, "analysis"), level=1)
    render_quality_gate_sections(doc, finding, language)
    render_real_world_exploitability(doc, finding, language)
    analysis_items = localized_list(finding, "analysis", language)
    if analysis_items:
        for item in analysis_items:
            doc.add_paragraph(localize_analysis_marker(item, language), style="List Bullet")
    else:
        doc.add_paragraph(tr(language, "analysis_pending"), style="List Bullet")
    render_code_context(doc, finding, language)


def cvss4_vector_from_legacy(finding: dict[str, Any]) -> str:
    av_map = {"network": "N", "adjacent": "A", "local": "L", "physical": "P"}
    simple_map = {"none": "N", "low": "L", "high": "H", "required": "P"}
    attack_vector = av_map.get(str(finding.get("attack_vector", "")).strip().lower(), "L")
    attack_complexity = simple_map.get(str(finding.get("attack_complexity", "")).strip().lower(), "L")
    privileges_required = simple_map.get(str(finding.get("privileges_required", "")).strip().lower(), "N")
    user_interaction = simple_map.get(str(finding.get("user_interaction", "")).strip().lower(), "N")
    confidentiality = simple_map.get(str(finding.get("confidentiality_impact", "")).strip().lower(), "L")
    integrity = simple_map.get(str(finding.get("integrity_impact", "")).strip().lower(), "N")
    availability = simple_map.get(str(finding.get("availability_impact", "")).strip().lower(), "N")
    return (
        "CVSS:4.0/"
        f"AV:{attack_vector}/AC:{attack_complexity}/AT:N/PR:{privileges_required}/UI:{user_interaction}/"
        f"VC:{confidentiality}/VI:{integrity}/VA:{availability}/SC:N/SI:N/SA:N"
    )


def severity_cn_from_legacy(value: Any) -> str:
    return severity_cn_from_any(value)


def severity_label_from_score(score_text: str, language: str = "zh-CN") -> str:
    try:
        score = float(score_text)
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


def transform_legacy_finding(finding: dict[str, Any], defaults: dict[str, Any] | None = None) -> dict[str, Any]:
    defaults = defaults or {}
    language = normalize_language(
        finding.get("report_language")
        or finding.get("output_language")
        or defaults.get("report_language")
        or defaults.get("output_language"),
        "zh-CN",
    )
    project_name = (
        str(
            finding.get("project_name")
            or finding.get("project")
            or finding.get("package_name")
            or defaults.get("project_name")
            or defaults.get("project")
            or defaults.get("package_name")
            or "target-project"
        ).strip().split("/")[-1]
        or "target-project"
    )
    raw_title = localized_string(finding, "title", language) or str(finding.get("title") or "").strip()
    vuln_type = (
        str(
            localized_string(finding, "vuln_type", language)
            or finding.get("vulnerability_type")
            or finding.get("type")
            or raw_title
            or "安全漏洞"
        ).strip()
        or "安全漏洞"
    )
    severity_cn = severity_cn_from_legacy(finding.get("severity") or defaults.get("severity"))
    location = str(finding.get("affected_component") or finding.get("vulnerable_file") or finding.get("file_path") or "").strip()
    vulnerable_code = str(finding.get("vulnerable_code") or "").strip()
    description = localized_list(finding, "description", language) or ensure_list(finding.get("description")) or [
        raw_title or (
            "This issue was verified in Docker, but the legacy findings.json entry does not provide a complete vulnerability description."
            if language == "en-US"
            else "该问题已通过 Docker 验证，但旧版 findings.json 未提供完整漏洞描述。"
        )
    ]
    impact_text = localized_string(finding, "impact", language) or str(finding.get("impact") or "").strip()
    remediation = localized_string(finding, "remediation", language) or str(finding.get("remediation") or "").strip()
    reproduction_steps = ensure_list(finding.get("reproduction_steps"))
    report_file = str(finding.get("report_file") or "").strip()
    filename = f"{Path(report_file).stem}.docx" if report_file else build_filename({
        "project_name": project_name,
        "vuln_type": vuln_type,
        "severity_cn": severity_cn,
    }, language)
    score = finding.get("cvss4_score")
    if score is None or score == "":
        score = finding.get("cvss_score")
    cvss_score = (str(score).strip() if score is not None else "") or ("TBD" if language == "en-US" else "待补充")
    raw_vector = str(finding.get("cvss4_vector") or finding.get("cvss_vector") or "").strip()
    if raw_vector.startswith("CVSS:4.0/") or raw_vector.startswith("CVSS:3.1/"):
        cvss_vector = raw_vector
    elif raw_vector:
        cvss_vector = f"CVSS:3.1/{raw_vector}"
    else:
        cvss_vector = cvss4_vector_from_legacy(finding)

    attachments = []
    for item in finding.get("attachments", []):
        if isinstance(item, str) and item.strip():
            attachments.append({
                "path": item.strip(),
                "purpose": "Reproduction or evidence attachment" if language == "en-US" else "复现或证据附件",
            })
        elif isinstance(item, dict):
            attachments.append(item)

    proof = finding.get("proof_of_concept")
    proof_items = proof if isinstance(proof, dict) else {}
    proof_titles = [
        localized_string(item, "title", language) or str(key)
        for key, item in proof_items.items()
        if isinstance(item, dict)
    ]
    preconditions = localized_list(finding, "preconditions", language) or ensure_list(finding.get("preconditions"))

    analysis = []
    if location:
        analysis.append(format_kv(language, "Location" if language == "en-US" else "位置", location))
    else:
        analysis.append("Location: the legacy findings.json entry does not provide an exact file location." if language == "en-US" else "位置：旧版 findings.json 未提供精确文件位置，需补充。")
    if language == "en-US":
        analysis.append(
            "Entry / controllable input: attacker-controlled input reaches the parser or vulnerable component through the confirmed PoC vectors"
            + (f" ({'; '.join(proof_titles)})." if proof_titles else ".")
        )
    else:
        analysis.append(
            "入口/可控输入：攻击者可控输入会通过已确认 PoC 向量进入解析器或漏洞组件"
            + (f"（{'; '.join(proof_titles)}）。" if proof_titles else "。")
        )
    if vulnerable_code:
        analysis.append(format_kv(language, "Dangerous operation" if language == "en-US" else "危险函数/危险操作", vulnerable_code))
    elif location:
        analysis.append(format_kv(language, "Dangerous operation" if language == "en-US" else "危险函数/危险操作", location))
    else:
        analysis.append("Dangerous operation: the legacy findings.json entry does not provide a complete sink description." if language == "en-US" else "危险函数/危险操作：旧版 findings.json 未提供完整危险操作描述，需结合源码补充。")
    analysis.append(
        "Trigger path: attacker-controlled input is parsed, normalized or transformed by the target library, then written into the result object or vulnerable sink without rejecting dangerous keys."
        if language == "en-US"
        else "触发路径：攻击者可控输入经目标库解析、规范化或转换后，在未拒绝危险键名/危险路径的情况下写入结果对象或危险操作点。"
    )
    analysis.append(
        (f"Root cause: {description[0]}" if language == "en-US" else f"根因：{description[0]}")
        if description else
        ("Root cause: the legacy findings.json entry does not provide a complete root-cause explanation." if language == "en-US" else "根因：旧版 findings.json 未提供完整根因说明，需结合源码补充。")
    )
    analysis.append(
        "Why existing checks fail: the confirmed PoC shows the current parsing and assignment path does not block the dangerous keys or values before they reach the sink."
        if language == "en-US"
        else "现有校验为何失效：已确认 PoC 表明，当前解析与赋值路径在危险键名或危险值到达 sink 前没有完成有效拦截。"
    )
    if impact_text:
        analysis.append(format_kv(language, "Practical impact / boundary" if language == "en-US" else "实际影响/边界", impact_text))
    if preconditions:
        analysis.append(
            ("Preconditions: " if language == "en-US" else "前置条件：") + "；".join(str(item) for item in preconditions)
        )

    code_context = []
    if location or vulnerable_code:
        code_context.append(
            {
                "location": location,
                "summary": raw_title or vuln_type,
                "snippet": vulnerable_code,
            }
        )

    reproduction = []
    if reproduction_steps:
        details = [
            (f"Step {idx}: {step}" if language == "en-US" else f"步骤 {idx}：{step}") for idx, step in enumerate(reproduction_steps, start=1)
        ]
        reproduction.append(
            {
                "title": "1. Reproduction Steps" if language == "en-US" else "1. 复现步骤",
                "details": details,
                "artifacts": [item["path"] for item in attachments if item.get("path")],
                "expected": ["Expected result: the issue can be reproduced in the Docker verification environment." if language == "en-US" else "预期结果：按上述步骤可在 Docker 验证环境中复现该问题。"],
                "observed": ["Observed result: this finding is marked as docker_verified=true." if language == "en-US" else "实际结果：该 finding 被标记为 docker_verified=true。"],
            }
        )
    elif proof_items:
        reproduction.append(
            {
                "title": "1. Environment Preparation" if language == "en-US" else "1. 环境准备",
                "details": [
                    "Use the Docker verification workspace and install the affected package version before running the PoC."
                    if language == "en-US"
                    else "使用 Docker 验证工作区，并在容器内安装受影响版本后执行 PoC。",
                    f"Package/version: {project_name} {finding.get('version_affected') or defaults.get('version_affected') or ''}".strip(),
                ],
                "expected": [
                    "Expected result: the Docker environment can execute the parser PoC."
                    if language == "en-US"
                    else "预期结果：Docker 环境能够执行解析器 PoC。"
                ],
                "observed": [
                    "Observed result: docker_verified=true in the structured finding."
                    if language == "en-US"
                    else "实际结果：结构化 finding 中记录 docker_verified=true。"
                ],
                "results": [
                    "Evidence: Docker verification completed for the confirmed finding."
                    if language == "en-US"
                    else "结果证据：该确认漏洞已完成 Docker 验证。"
                ],
            }
        )
        for idx, (key, item) in enumerate(proof_items.items(), start=2):
            if not isinstance(item, dict):
                continue
            title = localized_string(item, "title", language) or str(key)
            xml = str(item.get("xml") or "").strip()
            options = item.get("options")
            impact = localized_string(item, "impact", language) or str(item.get("impact") or item.get("note") or "").strip()
            details = [f"PoC vector: {title}" if language == "en-US" else f"PoC 向量：{title}"]
            if options:
                details.append(f"Options: {json.dumps(options, ensure_ascii=False)}" if language == "en-US" else f"解析选项：{json.dumps(options, ensure_ascii=False)}")
            if xml:
                details.append(f"Input XML: {xml}" if language == "en-US" else f"输入 XML：{xml}")
            reproduction.append(
                {
                    "title": f"{idx}. Verify {title}" if language == "en-US" else f"{idx}. 验证 {title}",
                    "details": details,
                    "expected": [
                        "Expected result: the dangerous property or behavior is observable in the parsed result."
                        if language == "en-US"
                        else "预期结果：解析结果中可观察到危险属性或危险行为。"
                    ],
                    "observed": [
                        f"Observed result: {impact}" if language == "en-US" else f"实际结果：{impact or title}"
                    ],
                    "results": [
                        f"Evidence: {title} was confirmed in Docker."
                        if language == "en-US"
                        else f"结果证据：{title} 已在 Docker 中确认。"
                    ],
                }
            )

    repo_url = str(defaults.get("repo_url") or defaults.get("repository") or defaults.get("repository_url") or finding.get("repository_url") or "").strip()
    affected_versions = str(
        finding.get("version_affected")
        or defaults.get("version_affected")
        or defaults.get("version")
        or finding.get("affected_versions")
        or ""
    ).strip()
    rationale = [
        (f"Assessment rationale: {impact_text}" if language == "en-US" else f"评估依据：{impact_text}") if impact_text else ("Assessment rationale is not provided yet." if language == "en-US" else "评估依据：请根据实际验证到的影响范围补充评分依据。")
    ]
    attacker_condition = (
        "attacker-controlled input reaches the parser or vulnerable component through the confirmed PoC vectors"
        + (f" ({'; '.join(proof_titles)})." if proof_titles else ".")
        if language == "en-US"
        else "攻击者可控输入会通过已确认 PoC 向量进入解析器或漏洞组件"
        + (f"（{'; '.join(proof_titles)}）。" if proof_titles else "。")
    )
    server_condition = (
        f"The server runs the affected component/version: {location or project_name} {affected_versions}".strip()
        if language == "en-US"
        else f"服务端运行受影响组件/版本：{location or project_name} {affected_versions}".strip()
    )
    security_impact = impact_text or (
        "Security impact is limited to the confidentiality, integrity, or availability effect confirmed by Docker evidence."
        if language == "en-US"
        else "安全影响限定为 Docker 证据确认的机密性、完整性或可用性影响。"
    )

    return {
        "project_name": project_name,
        "report_language": language,
        "project_root_dir": str(finding.get("project_root_dir", "")).strip() or str(finding.get("project_root", "")).strip(),
        "vuln_type": vuln_type,
        "severity_cn": severity_cn,
        "filename": filename,
        "title": raw_title or build_title({"project_name": project_name, "vuln_type": vuln_type}, language),
        "description": description,
        "attacker_condition": attacker_condition,
        "server_condition": server_condition,
        "security_impact": security_impact,
        "impact": {
            "package": project_name,
            "component": location,
            "affected_versions": affected_versions,
            "repo_url": repo_url,
            "extra": [impact_text] if impact_text else [],
        },
        "cvss": {
            "vector": cvss_vector,
            "score": cvss_score,
            "severity": severity_label_from_score(cvss_score, language),
            "rationale": rationale,
        },
        "analysis": analysis,
        "code_context": code_context,
        "reproduction": reproduction,
        "final_verdict": [
            "Verified in Docker; this issue is confirmed as a real vulnerability." if language == "en-US" else "经 Docker 验证，该问题已被标记为确认漏洞。",
            remediation or ("Remediation: provide the minimal secure code fix based on the actual implementation." if language == "en-US" else "修复建议：请结合具体源码实现补充最小安全修复方案。"),
        ],
        "attachments": attachments,
        "docker_verified": bool(finding.get("docker_verified")),
    }


def load_findings(input_path: Path, cli_language: str | None = None) -> list[dict[str, Any]]:
    data = json.loads(input_path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        raw_findings = [item for item in data["findings"] if isinstance(item, dict)]
        defaults = {k: v for k, v in data.items() if k != "findings"}
        if cli_language:
            defaults["report_language"] = cli_language
            defaults["output_language"] = cli_language
        converted = []
        for item in raw_findings:
            has_standard_shape = (
                isinstance(item.get("cvss"), dict)
                and isinstance(item.get("impact"), dict)
                and isinstance(item.get("analysis"), list)
                and isinstance(item.get("reproduction"), list)
            )
            has_legacy_shape = any(
                key in item
                for key in (
                    "title_zh",
                    "description_zh",
                    "impact_zh",
                    "cvss_score",
                    "cvss_vector",
                    "affected_component",
                    "proof_of_concept",
                )
            )
            converted.append(transform_legacy_finding(item, defaults) if has_legacy_shape and not has_standard_shape else item)
        return converted
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    raise ValueError("Input JSON must be an object or an array of objects.")


def validate_output_dir(output_dir: Path) -> None:
    if output_dir.name != "confirmed":
        raise SystemExit(
            "Confirmed vulnerability reports must be rendered into <repo>/<audit-workspace>/confirmed, "
            f"but got: {output_dir}"
        )


def resolve_finding_language(finding: dict[str, Any], cli_language: str | None) -> str:
    if cli_language:
        return cli_language
    return normalize_language(
        finding.get("report_language") or finding.get("output_language"),
        "zh-CN",
    )


def render_finding(
    finding: dict[str, Any],
    output_path: Path,
    template_path: Path | None,
    project_root: Path,
    language: str,
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if finding.get("docker_verified") is False:
        raise SystemExit(
            f"Refusing to render unverified finding '{build_title(finding, language)}': docker_verified is false."
        )
    attachments_dir = output_path.parent / "attachments"
    if attachments_dir.exists():
        shutil.rmtree(attachments_dir)
    for stale in output_path.parent.iterdir():
        if not stale.is_file():
            continue
        if (
            stale.suffix in {".docx", ".md"}
            or (stale.suffix == ".sh" and stale.name.startswith("run-"))
            or stale.name == "verification-evidence.json"
        ):
            stale.unlink()
    path_map = collect_bundle_metadata(finding, project_root, output_path.parent)
    bundle_finding = prepare_finding_for_bundle(finding, path_map, project_root)
    original_input = None
    if "original_input" in bundle_finding:
        from original_input_evidence import prepare_original_input
        original_input = prepare_original_input(output_path.parent, bundle_finding["original_input"], language)
    bundle_root_artifacts = collect_bundle_root_artifacts(bundle_finding, project_root, output_path.parent, language, path_map)

    doc = Document(template_path) if template_path else Document()
    clear_document(doc)
    doc.add_paragraph(build_title(bundle_finding, language), style="Title")
    doc.add_heading(tr(language, "vuln_description"), level=1)
    add_paragraphs(doc, localized_list(bundle_finding, "description", language))
    doc.add_heading(tr(language, "impact_versions"), level=1)
    doc.add_paragraph(render_impact_paragraph(ensure_mapping(bundle_finding.get("impact")), language))
    doc.add_heading(tr(language, "risk_assessment"), level=1)
    cvss = ensure_mapping(bundle_finding.get("cvss"))
    doc.add_paragraph(render_cvss_paragraph(cvss, language))
    add_paragraphs(doc, localized_list(cvss, "rationale", language) or [tr(language, "assessment_pending")])
    render_analysis(doc, bundle_finding, language)
    render_environment_files(doc, bundle_finding, language)
    raw_steps = bundle_finding.get("reproduction")
    reproduction_steps = [step for step in raw_steps if isinstance(step, dict)] if isinstance(raw_steps, list) else []
    render_reproduction(doc, reproduction_steps, language)
    if original_input is not None:
        from original_input_evidence import render_original_input
        render_original_input(doc, output_path.parent, original_input)
    render_validity_review(doc, bundle_finding, language)
    doc.add_heading(tr(language, "final_verdict"), level=2)
    add_paragraphs(doc, localized_list(bundle_finding, "final_verdict", language) or default_final_verdict(bundle_finding, language))
    apply_report_fonts(doc)
    doc.save(output_path)
    validate_generated_docx(output_path)
    write_attachment_notes(output_path, finding, path_map, project_root, language, bundle_root_artifacts)
    write_reproduction_supplement(output_path, bundle_finding, language, path_map, bundle_root_artifacts)
    write_verification_evidence(output_path, finding, bundle_finding, path_map, language, bundle_root_artifacts)
    write_source_bound_materials(output_path.parent, bundle_finding)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Render confirmed vulnerability DOCX reports from JSON.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--template-docx")
    parser.add_argument("--language")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    input_path = Path(args.input).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    validate_output_dir(output_dir)
    template_path = choose_template(args.template_docx)
    cli_language = normalize_language(args.language, "zh-CN") if args.language else None
    effective_language = cli_language or read_workspace_output_language(output_dir) or "zh-CN"
    findings = load_findings(input_path, effective_language)
    if not findings:
        raise SystemExit("No findings found in input JSON.")
    project_root = resolve_project_root(output_dir, findings[0])
    for finding in findings:
        language = resolve_finding_language(finding, effective_language)
        docx_name = build_filename(finding, language)
        bundle_dir = output_dir / build_bundle_dirname(docx_name)
        render_finding(finding, bundle_dir / docx_name, template_path, project_root, language)
    print(f"Generated {len(findings)} report(s) in {output_dir}")


if __name__ == "__main__":
    main()
