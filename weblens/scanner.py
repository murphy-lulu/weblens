"""扫描流程编排：依次运行所有检查器。"""

from __future__ import annotations

import requests

from weblens.checks import CHECKS
from weblens.models import Finding


def run_checks(response: requests.Response) -> list[Finding]:
    """依次运行注册表中的检查器，收集所有结果。"""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(response))
    return findings
