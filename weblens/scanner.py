"""扫描流程编排：响应检查 + TLS 检查 + 公开文件检查。"""

from __future__ import annotations

import requests

from weblens.checks import CHECKS
from weblens.checks.public_files import check_public_files
from weblens.checks.tls import check_tls
from weblens.models import Finding


def run_checks(response: requests.Response) -> list[Finding]:
    """依次运行响应检查器（不会额外发起网络请求）。"""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(response))
    return findings


def scan(
    response: requests.Response, timeout: float = 10.0, verify: bool = True
) -> list[Finding]:
    """完整扫描：响应检查 + HTTPS 目标的 TLS 检查 + 同源公开文件检查。"""
    findings = run_checks(response)
    target_url = response.url or ""
    if target_url.lower().startswith("https://"):
        findings.extend(check_tls(target_url, timeout=timeout))
    findings.extend(check_public_files(target_url, timeout=timeout, verify=verify))
    return findings
