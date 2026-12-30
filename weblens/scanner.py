"""扫描流程编排：响应检查 + TLS 检查。"""

from __future__ import annotations

import requests

from weblens.checks import CHECKS
from weblens.checks.tls import check_tls
from weblens.models import Finding


def run_checks(response: requests.Response) -> list[Finding]:
    """依次运行响应检查器（不会额外发起网络请求）。"""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(response))
    return findings


def scan(response: requests.Response, timeout: float = 10.0) -> list[Finding]:
    """完整扫描：先运行响应检查器，再对 HTTPS 目标执行 TLS 检查。"""
    findings = run_checks(response)
    if (response.url or "").lower().startswith("https://"):
        findings.extend(check_tls(response.url, timeout=timeout))
    return findings
