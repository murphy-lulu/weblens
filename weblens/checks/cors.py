"""CORS 响应头的被动观察。"""

from __future__ import annotations

import requests

from weblens.models import Finding, Severity


def check_cors(response: requests.Response) -> list[Finding]:
    """只观察响应中的 CORS 头，不主动发送 Origin 探测请求。"""
    allow_origin = response.headers.get("Access-Control-Allow-Origin")
    allow_credentials = (
        response.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
        == "true"
    )

    if allow_origin is None:
        return [
            Finding(
                check_id="cors.policy",
                title="未观察到 CORS 放行配置",
                severity=Severity.INFO,
                passed=True,
                evidence="响应头中未出现 Access-Control-Allow-Origin",
                description="没有允许浏览器跨域读取响应的 CORS 配置。",
            )
        ]

    value = allow_origin.strip()

    if value == "*":
        if allow_credentials:
            return [
                Finding(
                    check_id="cors.policy",
                    title="CORS 配置同时允许任意来源和凭据",
                    severity=Severity.MEDIUM,
                    evidence=(
                        "Access-Control-Allow-Origin: *；"
                        "Access-Control-Allow-Credentials: true"
                    ),
                    description=(
                        "浏览器规范不允许 * 与凭据同时生效；这种配置通常说明 CORS 策略设计有误，"
                        "若以后改成反射请求来源，可能直接变成高危问题。"
                    ),
                    remediation=(
                        "不要使用 * 配合凭据；如确需携带 Cookie，"
                        "请明确列出可信来源，否则移除 CORS 头或关闭凭据支持。"
                    ),
                )
            ]
        return [
            Finding(
                check_id="cors.policy",
                title="CORS 允许任意来源（不带凭据）",
                severity=Severity.INFO,
                passed=True,
                evidence="Access-Control-Allow-Origin: *",
                description=(
                    "公开可读资源常见的配置；"
                    "若响应中包含敏感数据，请人工确认是否应该公开。"
                ),
            )
        ]

    if value.lower() == "null":
        return [
            Finding(
                check_id="cors.policy",
                title="CORS 允许 null 来源",
                severity=Severity.LOW,
                evidence="Access-Control-Allow-Origin: null",
                description=(
                    "null 来源可能来自沙箱 iframe 或 data URL，"
                    "允许它可能被恶意页面利用。"
                ),
                remediation="改为明确的可信域名，不要将 null 作为允许来源。",
            )
        ]

    if "," in value or " " in value:
        return [
            Finding(
                check_id="cors.policy",
                title="Access-Control-Allow-Origin 取值无效",
                severity=Severity.LOW,
                evidence=f"Access-Control-Allow-Origin: {value}",
                description=(
                    "CORS 规范只允许单个来源、* 或 null；"
                    "多个来源并列会被浏览器拒绝。"
                ),
                remediation="按请求来源动态返回一个明确的来源，或使用 *（不带凭据时）。",
            )
        ]

    if not value.startswith(("http://", "https://")):
        return [
            Finding(
                check_id="cors.policy",
                title="Access-Control-Allow-Origin 取值无效",
                severity=Severity.LOW,
                evidence=f"Access-Control-Allow-Origin: {value}",
                description="该值不是合法的来源格式。",
                remediation=(
                    "使用带协议和主机的来源，例如 https://app.example.com，"
                    "或使用 *（不带凭据时）。"
                ),
            )
        ]

    if allow_credentials:
        return [
            Finding(
                check_id="cors.policy",
                title="CORS 允许特定来源并携带凭据（需人工确认）",
                severity=Severity.INFO,
                passed=True,
                evidence=(
                    f"Access-Control-Allow-Origin: {value}；"
                    "Access-Control-Allow-Credentials: true"
                ),
                description=(
                    "配置允许指定来源携带凭据读取响应；"
                    "请确认该来源可信，且响应中没有不应暴露的数据。"
                ),
            )
        ]

    return [
        Finding(
            check_id="cors.policy",
            title="CORS 允许特定来源（需人工确认）",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Access-Control-Allow-Origin: {value}",
            description="已允许一个特定来源跨域读取响应；请确认该来源可信。",
        )
    ]
