"""Cookie 安全标志检查：Secure、HttpOnly、SameSite。"""

from __future__ import annotations

from dataclasses import dataclass

import requests

from weblens.models import Finding, Severity

VALID_SAMESITE = {"lax", "strict", "none"}


@dataclass(frozen=True)
class CookieInfo:
    """从 Set-Cookie 中解析出的、可以安全写入报告的信息。"""

    name: str
    flags: frozenset[str]
    samesite: str | None
    attributes: str

    @property
    def evidence(self) -> str:
        attributes = self.attributes or "（无其他属性）"
        return f"Set-Cookie: {self.name}=<已隐藏>；属性: {attributes}"


def _extract_set_cookie_headers(response: requests.Response) -> list[str]:
    """优先从原始响应中取出每一条 Set-Cookie，避免多条 Cookie 被合并。"""
    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    getlist = getattr(raw_headers, "getlist", None)

    if callable(getlist):
        values = [str(value) for value in getlist("Set-Cookie")]
        if values:
            return values

    combined = response.headers.get("Set-Cookie")
    if combined:
        return [str(combined)]
    return []


def _parse_cookie(header_value: str) -> CookieInfo:
    """解析一条 Set-Cookie；只保留 Cookie 名和属性，不保留 Cookie 的值。"""
    parts = [part.strip() for part in header_value.split(";") if part.strip()]
    name = parts[0].split("=", 1)[0].strip() if parts else "（未知）"
    flags: set[str] = set()
    samesite: str | None = None

    for part in parts[1:]:
        if "=" not in part:
            flags.add(part.lower())
            continue
        key, value = part.split("=", 1)
        if key.strip().lower() == "samesite":
            samesite = value.strip()

    return CookieInfo(
        name=name or "（未知）",
        flags=frozenset(flags),
        samesite=samesite,
        attributes="; ".join(parts[1:]),
    )


def _iter_cookies(response: requests.Response) -> list[CookieInfo]:
    return [_parse_cookie(value) for value in _extract_set_cookie_headers(response)]


def _no_cookies(check_id: str) -> Finding:
    return Finding(
        check_id=check_id,
        title="响应未设置 Cookie",
        severity=Severity.INFO,
        passed=True,
        evidence="响应头中未出现 Set-Cookie",
        description="没有需要检查的 Cookie。",
    )


def _cookie_names(cookies: list[CookieInfo]) -> str:
    return ", ".join(cookie.name for cookie in cookies)


def check_cookie_secure(response: requests.Response) -> list[Finding]:
    """检查每个 Cookie 是否带有 Secure 标志。"""
    cookies = _iter_cookies(response)
    if not cookies:
        return [_no_cookies("cookie.secure")]

    missing = [cookie for cookie in cookies if "secure" not in cookie.flags]
    if not missing:
        return [
            Finding(
                check_id="cookie.secure",
                title=f"所有 Cookie 都设置了 Secure（共 {len(cookies)} 个）",
                severity=Severity.INFO,
                passed=True,
                evidence=_cookie_names(cookies),
                description="这些 Cookie 只会通过 HTTPS 发送。",
            )
        ]

    return [
        Finding(
            check_id="cookie.secure",
            title=f"Cookie '{cookie.name}' 缺少 Secure 标志",
            severity=Severity.LOW,
            evidence=cookie.evidence,
            description="缺少 Secure 的 Cookie 可能在明文 HTTP 连接中被发送，增加被窃听的风险。",
            remediation="在 Set-Cookie 中添加 ; Secure，仅通过 HTTPS 发送该 Cookie。",
        )
        for cookie in missing
    ]


def check_cookie_httponly(response: requests.Response) -> list[Finding]:
    """检查每个 Cookie 是否带有 HttpOnly 标志。"""
    cookies = _iter_cookies(response)
    if not cookies:
        return [_no_cookies("cookie.httponly")]

    missing = [cookie for cookie in cookies if "httponly" not in cookie.flags]
    if not missing:
        return [
            Finding(
                check_id="cookie.httponly",
                title=f"所有 Cookie 都设置了 HttpOnly（共 {len(cookies)} 个）",
                severity=Severity.INFO,
                passed=True,
                evidence=_cookie_names(cookies),
                description="这些 Cookie 无法被页面 JavaScript 通过 document.cookie 读取。",
            )
        ]

    return [
        Finding(
            check_id="cookie.httponly",
            title=f"Cookie '{cookie.name}' 缺少 HttpOnly 标志",
            severity=Severity.LOW,
            evidence=cookie.evidence,
            description=(
                "缺少 HttpOnly 的 Cookie 可以被页面 JavaScript 读取，"
                "一旦发生 XSS，其中的数据可能被窃取。"
            ),
            remediation="如果该 Cookie 不需要被前端 JavaScript 读取，在 Set-Cookie 中添加 ; HttpOnly。",
        )
        for cookie in missing
    ]


def check_cookie_samesite(response: requests.Response) -> list[Finding]:
    """检查每个 Cookie 是否显式设置了有效的 SameSite。"""
    cookies = _iter_cookies(response)
    if not cookies:
        return [_no_cookies("cookie.samesite")]

    findings: list[Finding] = []
    for cookie in cookies:
        if cookie.samesite is None:
            findings.append(
                Finding(
                    check_id="cookie.samesite",
                    title=f"Cookie '{cookie.name}' 缺少 SameSite 属性",
                    severity=Severity.LOW,
                    evidence=cookie.evidence,
                    description=(
                        "未显式设置 SameSite 时，现代浏览器通常按 Lax 处理，"
                        "但显式声明更可控，也能避免不同浏览器行为不一致。"
                    ),
                    remediation=(
                        "根据业务需要添加 ; SameSite=Lax 或 ; SameSite=Strict；"
                        "若必须跨站使用，设置 SameSite=None 时同时加上 Secure。"
                    ),
                )
            )
        elif cookie.samesite.lower() not in VALID_SAMESITE:
            findings.append(
                Finding(
                    check_id="cookie.samesite",
                    title=f"Cookie '{cookie.name}' 的 SameSite 取值无效",
                    severity=Severity.LOW,
                    evidence=cookie.evidence,
                    description="合法的 SameSite 取值为 Lax、Strict 或 None。",
                    remediation=(
                        "将 SameSite 设置为 Lax、Strict 或 None"
                        "（None 必须同时设置 Secure）。"
                    ),
                )
            )

    if not findings:
        summary = ", ".join(f"{cookie.name}={cookie.samesite}" for cookie in cookies)
        return [
            Finding(
                check_id="cookie.samesite",
                title=f"所有 Cookie 都设置了有效的 SameSite（共 {len(cookies)} 个）",
                severity=Severity.INFO,
                passed=True,
                evidence=summary,
                description="已显式声明 Cookie 的跨站发送规则。",
            )
        ]

    return findings
