"""报告生成：汇总统计、评分，以及文本 / JSON / Markdown 输出。"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

import requests

from weblens import __version__
from weblens.models import Finding, Severity

SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
SEVERITY_DEDUCTIONS = {Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.LOW: 3}
_MD_ESCAPE_RE = re.compile(r"([\\`*_\[\]|])")


def _clip(text: str, limit: int = 120) -> str:
    """终端显示时截断过长的文本；完整内容仍保留在 JSON 中。"""
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def calculate_score(findings: list[Finding]) -> tuple[int, str]:
    """按未通过项的严重级别扣分，返回 (分数, 等级)。"""
    deduction = sum(
        SEVERITY_DEDUCTIONS.get(finding.severity, 0)
        for finding in findings
        if not finding.passed
    )
    score = max(0, 100 - deduction)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def summarize(findings: list[Finding]) -> dict[str, Any]:
    """统计通过/未通过数量、按严重级别计数，并计算评分。"""
    failed = [finding for finding in findings if not finding.passed]
    by_severity = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in failed:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    score, grade = calculate_score(findings)
    return {
        "total": len(findings),
        "passed": len(findings) - len(failed),
        "failed": len(failed),
        "failed_by_severity": by_severity,
        "score": score,
        "grade": grade,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """把一条 Finding 转成可以写入 JSON 的普通字典。"""
    return {
        "check_id": finding.check_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "passed": finding.passed,
        "evidence": finding.evidence,
        "description": finding.description,
        "remediation": finding.remediation,
    }


def build_report(
    requested_url: str,
    response: requests.Response,
    findings: list[Finding],
    scanned_at: datetime | None = None,
) -> dict[str, Any]:
    """组装完整的扫描报告。

    报告不包含原始响应头，避免把 Cookie 等敏感值写入文件。
    """
    timestamp = scanned_at or datetime.now(timezone.utc)
    return {
        "tool": {"name": "WebLens", "version": __version__},
        "target": {
            "requested_url": requested_url,
            "final_url": response.url,
            "status_code": response.status_code,
        },
        "scanned_at": timestamp.astimezone(timezone.utc).isoformat(),
        "summary": summarize(findings),
        "findings": [finding_to_dict(finding) for finding in findings],
    }


def render_json(report: dict[str, Any]) -> str:
    """序列化 JSON；ensure_ascii=False 让中文保持可读。"""
    return json.dumps(report, ensure_ascii=False, indent=2)


def render_text(
    requested_url: str,
    response: requests.Response,
    findings: list[Finding],
    verbose: bool = False,
) -> str:
    """生成终端文本；verbose=True 时额外输出证据、说明、建议和响应头。"""
    lines = [
        f"目标      : {requested_url}",
        f"最终 URL  : {response.url}",
        f"状态码    : {response.status_code}",
        f"耗时      : {response.elapsed.total_seconds():.2f} 秒",
        f"响应大小  : {len(response.content)} 字节",
    ]

    if response.history:
        lines.append("")
        lines.append("重定向链：")
        for hop in response.history:
            location = hop.headers.get("Location", "?")
            lines.append(f"  {hop.status_code} {hop.url} -> {location}")

    lines.append("")
    lines.append("检查结果：")
    for finding in findings:
        tag = "PASS" if finding.passed else "FAIL"
        lines.append(f"  [{tag}] [{finding.severity.value.upper()}] {finding.title}")
        if verbose:
            if finding.evidence:
                lines.append(f"    证据: {_clip(finding.evidence)}")
            if finding.description:
                lines.append(f"    说明: {finding.description}")
            if finding.remediation:
                lines.append(f"    建议: {finding.remediation}")

    summary = summarize(findings)
    failed_by_severity = summary["failed_by_severity"]
    lines.append("")
    lines.append(
        "汇总: 未通过 {failed} 项（HIGH {high} / MEDIUM {medium} / LOW {low}），"
        "通过 {passed} 项，共 {total} 项".format(
            failed=summary["failed"],
            high=failed_by_severity["high"],
            medium=failed_by_severity["medium"],
            low=failed_by_severity["low"],
            passed=summary["passed"],
            total=summary["total"],
        )
    )
    lines.append(
        f"评分: {summary['score']} / 100（等级 {summary['grade']}）"
        " —— 仅基于未通过项扣分，供参考"
    )

    if verbose:
        lines.append("")
        lines.append("响应头：")
        for name, value in response.headers.items():
            if name.lower() == "set-cookie":
                # Cookie 的值属于敏感信息，终端里不直接展示
                lines.append(f"  {name}: <已隐藏>")
            else:
                lines.append(f"  {name}: {value}")

    return "\n".join(lines)


def _md_text(value: object) -> str:
    """转义可能破坏 Markdown 结构或注入 HTML 的字符。"""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE_RE.sub(r"\\\1", text)
    return text.replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """生成适合粘贴到 GitHub Issue、文档或博客的 Markdown 报告。"""
    target = report["target"]
    summary = report["summary"]
    findings = report["findings"]
    failed = [finding for finding in findings if not finding["passed"]]
    passed = [finding for finding in findings if finding["passed"]]
    by_severity = summary["failed_by_severity"]

    lines = [
        "# WebLens 扫描报告",
        "",
        f"- **目标**: `{_md_text(target['requested_url'])}`",
        f"- **最终 URL**: `{_md_text(target['final_url'] or '（未知）')}`",
        f"- **HTTP 状态码**: {target['status_code']}",
        f"- **扫描时间（UTC）**: {_md_text(report['scanned_at'])}",
        f"- **评分**: **{summary['score']} / 100（等级 {summary['grade']}）**",
        "",
        "## 摘要",
        "",
        "| 指标 | 数量 |",
        "| --- | ---: |",
        f"| HIGH | {by_severity['high']} |",
        f"| MEDIUM | {by_severity['medium']} |",
        f"| LOW | {by_severity['low']} |",
        f"| 未通过合计 | {summary['failed']} |",
        f"| 通过 | {summary['passed']} |",
        f"| 检查结果总数 | {summary['total']} |",
        "",
        "> 评分规则：从 100 分起，每个未通过的 HIGH 扣 15 分、MEDIUM 扣 7 分、"
        "LOW 扣 3 分，最低 0 分；90+ 为 A，80+ 为 B，70+ 为 C，60+ 为 D，其余为 F。"
        "评分只是启发式参考，不能替代人工评估。",
        "",
        f"## 未通过项（{len(failed)}）",
        "",
    ]

    if not failed:
        lines.extend(["未发现未通过项。", ""])

    for finding in failed:
        severity = finding["severity"].upper()
        lines.append(f"### [{severity}] {_md_text(finding['title'])}")
        lines.append("")
        lines.append(f"- **检查编号**: `{_md_text(finding['check_id'])}`")
        if finding["evidence"]:
            lines.append(f"- **证据**: {_md_text(finding['evidence'])}")
        if finding["description"]:
            lines.append(f"- **说明**: {_md_text(finding['description'])}")
        if finding["remediation"]:
            lines.append(f"- **修复建议**: {_md_text(finding['remediation'])}")
        lines.append("")

    lines.append(f"## 通过项（{len(passed)}）")
    lines.append("")
    if not passed:
        lines.append("没有通过的检查项。")
        lines.append("")
    for finding in passed:
        lines.append(
            f"- [{finding['severity'].upper()}] {_md_text(finding['title'])}"
        )
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        f"由 WebLens {report['tool']['version']} 生成。"
        "本报告仅反映被动安全配置检查结果，请结合人工验证。"
    )
    lines.append("")
    return "\n".join(lines)
