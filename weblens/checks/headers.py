"""HTTP 响应头相关的安全检查。"""

from __future__ import annotations

import re

import requests

from weblens.models import Finding, Severity

HSTS_HEADER = "Strict-Transport-Security"
CSP_HEADER = "Content-Security-Policy"
X_CONTENT_TYPE_OPTIONS_HEADER = "X-Content-Type-Options"
X_FRAME_OPTIONS_HEADER = "X-Frame-Options"
REFERRER_POLICY_HEADER = "Referrer-Policy"
PERMISSIONS_POLICY_HEADER = "Permissions-Policy"

SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
RECOGNIZED_REFERRER_POLICIES = SAFE_REFERRER_POLICIES | {"unsafe-url"}


def _parse_max_age(value: str) -> int | None:
    """从 HSTS 头中提取 max-age 的秒数；缺失或格式不对时返回 None。"""
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not match:
        return None
    return int(match.group(1))


def check_hsts(response: requests.Response) -> list[Finding]:
    """检查是否启用了有效的 HSTS。"""
    final_url = getattr(response, "url", "") or ""
    if not final_url.lower().startswith("https://"):
        return [
            Finding(
                check_id="header.hsts",
                title="站点未通过 HTTPS 提供服务，HSTS 不生效",
                severity=Severity.MEDIUM,
                evidence=f"最终 URL: {final_url or '（未知）'}",
                description=(
                    "浏览器会忽略通过明文 HTTP 传输的 HSTS 响应头；"
                    "没有 HTTPS，HSTS 无法提供保护。"
                ),
                remediation="先为站点部署有效的 TLS 证书并强制使用 HTTPS，再配置 HSTS。",
            )
        ]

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


def check_csp(response: requests.Response) -> list[Finding]:
    """检查是否配置了 Content-Security-Policy。"""
    value = response.headers.get(CSP_HEADER)

    if value is None or not value.strip():
        evidence = "响应头中未出现 Content-Security-Policy"
        if value is not None:
            evidence = "Content-Security-Policy 响应头为空"
        return [
            Finding(
                check_id="header.csp",
                title="缺少 Content-Security-Policy (CSP) 响应头",
                severity=Severity.MEDIUM,
                evidence=evidence,
                description="CSP 限制页面能加载和执行哪些来源的资源，可降低 XSS 等注入类风险。",
                remediation=(
                    "按业务需要逐步配置 CSP，例如先使用 default-src 'self'，"
                    "再细化 script-src、style-src 等指令；可先在测试环境用 "
                    "Content-Security-Policy-Report-Only 观察，避免影响线上页面。"
                ),
            )
        ]

    return [
        Finding(
            check_id="header.csp",
            title="已配置 Content-Security-Policy (CSP)",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Content-Security-Policy: {value}",
            description=(
                "已存在 CSP 响应头。当前只检查是否配置，"
                "策略是否足够严格需要结合业务人工评估。"
            ),
        )
    ]


def check_x_content_type_options(response: requests.Response) -> list[Finding]:
    """检查 X-Content-Type-Options 是否为 nosniff。"""
    value = response.headers.get(X_CONTENT_TYPE_OPTIONS_HEADER)

    if value is None:
        return [
            Finding(
                check_id="header.x_content_type_options",
                title="缺少 X-Content-Type-Options 响应头",
                severity=Severity.LOW,
                evidence="响应头中未出现 X-Content-Type-Options",
                description=(
                    "未禁用浏览器的 MIME 类型嗅探，"
                    "某些响应内容可能被按不同类型解析，增加安全风险。"
                ),
                remediation="添加响应头：X-Content-Type-Options: nosniff。",
            )
        ]

    if value.strip().lower() != "nosniff":
        return [
            Finding(
                check_id="header.x_content_type_options",
                title="X-Content-Type-Options 的值不是 nosniff",
                severity=Severity.LOW,
                evidence=f"X-Content-Type-Options: {value}",
                description="只有取值 nosniff 才能禁用 MIME 类型嗅探。",
                remediation="将其设置为：X-Content-Type-Options: nosniff。",
            )
        ]

    return [
        Finding(
            check_id="header.x_content_type_options",
            title="已启用 X-Content-Type-Options",
            severity=Severity.INFO,
            passed=True,
            evidence=f"X-Content-Type-Options: {value}",
            description="浏览器不会对响应内容做 MIME 类型嗅探。",
        )
    ]


def _has_frame_ancestors(csp_value: str) -> bool:
    """判断 CSP 中是否包含带取值的 frame-ancestors 指令。"""
    match = re.search(
        r"(?:^|;)\s*frame-ancestors\b\s*([^;]*)", csp_value, re.IGNORECASE
    )
    return bool(match and match.group(1).strip())


def check_x_frame_options(response: requests.Response) -> list[Finding]:
    """检查防点击劫持措施：X-Frame-Options 或 CSP frame-ancestors。"""
    xfo_value = response.headers.get(X_FRAME_OPTIONS_HEADER)
    csp_value = response.headers.get(CSP_HEADER, "")

    if _has_frame_ancestors(csp_value):
        evidence = f"Content-Security-Policy: {csp_value}"
        if xfo_value is not None:
            evidence += f"；X-Frame-Options: {xfo_value}"
        return [
            Finding(
                check_id="header.x_frame_options",
                title="已配置防点击劫持策略（CSP frame-ancestors）",
                severity=Severity.INFO,
                passed=True,
                evidence=evidence,
                description=(
                    "CSP 的 frame-ancestors 指令限制了哪些页面可以嵌入当前页面，"
                    "现代浏览器会优先采用它。"
                ),
            )
        ]

    if xfo_value is None:
        return [
            Finding(
                check_id="header.x_frame_options",
                title="缺少防点击劫持响应头",
                severity=Severity.MEDIUM,
                evidence="响应头中未出现 X-Frame-Options，CSP 中也没有 frame-ancestors 指令",
                description=(
                    "若页面可被任意站点用 iframe 嵌入，"
                    "攻击者可能通过点击劫持诱导用户执行操作。"
                ),
                remediation=(
                    "设置 Content-Security-Policy: frame-ancestors 'none'（或 'self'），"
                    "或添加 X-Frame-Options: DENY / SAMEORIGIN。"
                ),
            )
        ]

    normalized = xfo_value.strip().upper()
    if normalized in {"DENY", "SAMEORIGIN"}:
        meaning = "不允许任何页面嵌入" if normalized == "DENY" else "只允许同源页面嵌入"
        return [
            Finding(
                check_id="header.x_frame_options",
                title="已启用 X-Frame-Options",
                severity=Severity.INFO,
                passed=True,
                evidence=f"X-Frame-Options: {xfo_value}",
                description=f"X-Frame-Options 已设置为 {normalized}，{meaning}。",
            )
        ]

    return [
        Finding(
            check_id="header.x_frame_options",
            title="X-Frame-Options 的取值不受推荐",
            severity=Severity.LOW,
            evidence=f"X-Frame-Options: {xfo_value}",
            description="现代浏览器只支持 DENY 和 SAMEORIGIN；ALLOW-FROM 已被废弃。",
            remediation=(
                "改用 Content-Security-Policy: frame-ancestors 'none'（或 'self'），"
                "或设置为 X-Frame-Options: DENY / SAMEORIGIN。"
            ),
        )
    ]


def _effective_referrer_policy(value: str) -> str | None:
    """按浏览器规则取最后一个可识别的 Referrer-Policy 取值。"""
    tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
    for token in reversed(tokens):
        if token in RECOGNIZED_REFERRER_POLICIES:
            return token
    return None


def check_referrer_policy(response: requests.Response) -> list[Finding]:
    """检查 Referrer-Policy 是否缺失或使用了不安全的取值。"""
    value = response.headers.get(REFERRER_POLICY_HEADER)

    if value is None or not value.strip():
        return [
            Finding(
                check_id="header.referrer_policy",
                title="缺少 Referrer-Policy 响应头",
                severity=Severity.LOW,
                evidence="响应头中未出现 Referrer-Policy",
                description=(
                    "未明确限制 Referer 中携带的地址信息，"
                    "跨站跳转时可能泄露完整 URL 或路径。"
                ),
                remediation=(
                    "添加 Referrer-Policy: strict-origin-when-cross-origin（常用的平衡选项），"
                    "或根据隐私需求选择 no-referrer 等策略。"
                ),
            )
        ]

    effective = _effective_referrer_policy(value)
    if effective == "unsafe-url":
        return [
            Finding(
                check_id="header.referrer_policy",
                title="Referrer-Policy 使用了不安全的 unsafe-url",
                severity=Severity.LOW,
                evidence=f"Referrer-Policy: {value}",
                description=(
                    "unsafe-url 会在跨站请求中发送完整来源 URL，"
                    "可能泄露路径或查询参数中的敏感信息。"
                ),
                remediation=(
                    "改为 strict-origin-when-cross-origin、same-origin 或 no-referrer "
                    "等更严格的策略。"
                ),
            )
        ]

    if effective is None:
        return [
            Finding(
                check_id="header.referrer_policy",
                title="Referrer-Policy 的取值无法识别",
                severity=Severity.LOW,
                evidence=f"Referrer-Policy: {value}",
                description="浏览器不认识当前配置，会回退到默认策略。",
                remediation="使用标准取值，例如 strict-origin-when-cross-origin。",
            )
        ]

    return [
        Finding(
            check_id="header.referrer_policy",
            title="已配置 Referrer-Policy",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Referrer-Policy: {value}",
            description=f"当前生效策略为 {effective}。",
        )
    ]


def check_permissions_policy(response: requests.Response) -> list[Finding]:
    """检查是否配置了 Permissions-Policy。"""
    value = response.headers.get(PERMISSIONS_POLICY_HEADER)

    if value is None or not value.strip():
        return [
            Finding(
                check_id="header.permissions_policy",
                title="缺少 Permissions-Policy 响应头",
                severity=Severity.LOW,
                evidence="响应头中未出现 Permissions-Policy",
                description=(
                    "未通过 Permissions-Policy 限制摄像头、麦克风、地理位置等浏览器功能；"
                    "缺少它不会直接造成漏洞，但少了一层最小权限加固。"
                ),
                remediation=(
                    "按业务需要添加 Permissions-Policy，例如 "
                    "geolocation=(), camera=(), microphone=()，"
                    "只对确实需要的功能和来源开放。"
                ),
            )
        ]

    return [
        Finding(
            check_id="header.permissions_policy",
            title="已配置 Permissions-Policy",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Permissions-Policy: {value}",
            description=(
                "已声明浏览器功能的可用范围；"
                "具体策略是否合理需要结合业务人工评估。"
            ),
        )
    ]
