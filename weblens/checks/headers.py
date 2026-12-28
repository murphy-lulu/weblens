"""HTTP 响应头相关的安全检查。"""

from __future__ import annotations

import re

import requests

from weblens.models import Finding, Severity

HSTS_HEADER = "Strict-Transport-Security"


def _parse_max_age(value: str) -> int | None:
    """从 HSTS 头中提取 max-age 的秒数；缺失或格式不对时返回 None。"""
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not match:
        return None
    return int(match.group(1))


def check_hsts(response: requests.Response) -> list[Finding]:
    """检查是否启用了有效的 HSTS。"""
    value = response.headers.get(HSTS_HEADER)

    if value is None:
        return [
            Finding(
                check_id="header.hsts",
                title="缺少 Strict-Transport-Security (HSTS) 响应头",
                severity=Severity.MEDIUM,
                evidence="响应头中未出现 Strict-Transport-Security",
                description=(
                    "HSTS 告诉浏览器在一段时间内只能通过 HTTPS 访问本站，"
                    "可以降低 HTTPS 被降级为 HTTP 的风险（例如 SSL 剥离攻击）。"
                ),
                remediation=(
                    "在 HTTPS 响应中添加："
                    "Strict-Transport-Security: max-age=31536000; includeSubDomains。"
                    "启用 includeSubDomains 前请确认所有子域都支持 HTTPS；"
                    "上线初期可以先用较小的 max-age 逐步验证。"
                ),
            )
        ]

    max_age = _parse_max_age(value)
    if max_age is None or max_age <= 0:
        return [
            Finding(
                check_id="header.hsts",
                title="HSTS 响应头已存在，但 max-age 无效",
                severity=Severity.MEDIUM,
                evidence=f"Strict-Transport-Security: {value}",
                description="max-age 缺失、格式错误或为 0 时，HSTS 无法起到保护作用。",
                remediation="将 max-age 设置为正整数，例如 max-age=31536000（一年）。",
            )
        ]

    return [
        Finding(
            check_id="header.hsts",
            title="已启用 HSTS",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Strict-Transport-Security: {value}",
            description=f"浏览器将在 {max_age} 秒内只通过 HTTPS 访问该站点。",
        )
    ]
