"""传输层检查：站点是否强制使用 HTTPS。"""

from __future__ import annotations

from urllib.parse import urlsplit

import requests

from weblens.models import Finding, Severity


def _scheme(url: str | None) -> str:
    """取出 URL 的协议名（小写），例如 https。"""
    if not url:
        return ""
    return urlsplit(url).scheme.lower()


def _describe_chain(response: requests.Response) -> str:
    """把重定向链描述成 `旧 URL --状态码--> 新 URL` 的形式。"""
    if not response.history:
        return response.url or "（未知）"

    steps: list[str] = []
    for index, hop in enumerate(response.history):
        if index + 1 < len(response.history):
            next_url = response.history[index + 1].url
        else:
            next_url = response.url
        steps.append(f"{hop.url} --{hop.status_code}--> {next_url}")
    return "；".join(steps)


def check_https(response: requests.Response) -> list[Finding]:
    """检查最终是否通过 HTTPS 提供服务，以及是否做了 HTTP 到 HTTPS 的跳转。"""
    final_url = response.url
    initial_url = response.history[0].url if response.history else final_url

    if _scheme(final_url) != "https":
        return [
            Finding(
                check_id="transport.https",
                title="站点未使用 HTTPS",
                severity=Severity.HIGH,
                evidence=f"最终 URL: {final_url or '（未知）'}",
                description="页面最终通过明文 HTTP 传输，内容可能被窃听或篡改。",
                remediation=(
                    "为站点部署有效的 TLS 证书并启用 HTTPS，"
                    "再将 HTTP 请求用 301/308 重定向到 HTTPS，并配置 HSTS。"
                ),
            )
        ]

    if _scheme(initial_url) == "http":
        return [
            Finding(
                check_id="transport.https",
                title="已从 HTTP 重定向到 HTTPS",
                severity=Severity.INFO,
                passed=True,
                evidence=_describe_chain(response),
                description="初始请求使用 HTTP，最终通过 HTTPS 提供服务。",
            )
        ]

    return [
        Finding(
            check_id="transport.https",
            title="已使用 HTTPS",
            severity=Severity.INFO,
            passed=True,
            evidence=f"最终 URL: {final_url}",
            description="请求通过 HTTPS 进行。",
        )
    ]
