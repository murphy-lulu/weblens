"""报告生成：把检查结果转换成终端文本或 JSON。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import requests

from weblens import __version__
from weblens.models import Finding, Severity

SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.LOW)


def _clip(text: str, limit: int = 120) -> str:
    """终端显示时截断过长的文本；完整内容仍保留在 JSON 中。"""
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def summarize(findings: list[Finding]) -> dict[str, Any]:
    """统计通过/未通过数量，并只对未通过项按严重级别计数。"""
    failed = [finding for finding in findings if not finding.passed]
    by_severity = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in failed:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    return {
        "total": len(findings),
        "passed": len(findings) - len(failed),
        "failed": len(failed),
        "failed_by_severity": by_severity,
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
