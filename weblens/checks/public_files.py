"""公开配置文件检查：security.txt 与 robots.txt。"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import requests

from weblens import USER_AGENT
from weblens.models import Finding, Severity

MAX_FILE_BYTES = 128 * 1024
SENSITIVE_ROBOTS_RE = re.compile(
    r"admin|backup|config|confidential|database|debug|internal|private|secret|staging|"
    r"token|password|passwd|phpmyadmin|/db(?:/|$)|\.git|\.env|\.svn|\.htaccess|\.aws",
    re.IGNORECASE,
)


def _origin_url(url: str, path: str) -> str | None:
    """基于最终 URL 的同源地址拼接公开文件路径。"""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _fetch_text(
    session: requests.Session, url: str, timeout: float
) -> tuple[int, str]:
    """读取最多 MAX_FILE_BYTES 字节的文本，避免被超大文件拖垮。"""
    with session.get(
        url,
        timeout=timeout,
        stream=True,
        headers={"User-Agent": USER_AGENT},
    ) as response:
        status_code = response.status_code
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            remaining = MAX_FILE_BYTES - total
            if remaining <= 0:
                break
            piece = chunk[:remaining]
            chunks.append(piece)
            total += len(piece)
            if total >= MAX_FILE_BYTES:
                break
    return status_code, b"".join(chunks).decode("utf-8", errors="replace")


def _parse_fields(text: str) -> dict[str, list[str]]:
    """解析 `Key: Value` 形式的文本字段。"""
    fields: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)
    return fields


def _parse_rfc3339(value: str) -> datetime | None:
    """解析 ISO 8601 / RFC 3339 时间，兼容 Python 3.10 不支持 Z 后缀的情况。"""
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate_security_txt(
    status_code: int, text: str, now: datetime | None = None
) -> Finding:
    """根据 HTTP 状态码和文件内容判断 security.txt 是否有效。"""
    if status_code == 200:
        fields = _parse_fields(text)
        contacts = fields.get("contact", [])
        expires_values = fields.get("expires", [])
        problems: list[str] = []

        if not contacts:
            problems.append("缺少 Contact 字段")
        if not expires_values:
            problems.append("缺少 Expires 字段")
        elif len(expires_values) > 1:
            problems.append("Expires 字段出现了多次")
        else:
            expires = _parse_rfc3339(expires_values[0])
            current = now or datetime.now(timezone.utc)
            if expires is None:
                problems.append(f"Expires 字段格式无法解析：{expires_values[0]}")
            elif expires < current:
                problems.append(f"security.txt 已过期（Expires: {expires_values[0]}）")

        if problems:
            return Finding(
                check_id="pubfile.security_txt",
                title="security.txt 存在但内容不完整或已过期",
                severity=Severity.LOW,
                evidence="；".join(problems),
                description=(
                    "security.txt（RFC 9116）应包含有效的 Contact 和 Expires 字段，"
                    "否则安全研究者可能无法联系站点，或忽略了过期文件。"
                ),
                remediation=(
                    "在 /.well-known/security.txt 中补充 Contact 和未来的 Expires 时间，"
                    "并定期更新（建议使用 ISO 8601 格式并带时区）。"
                ),
            )

        evidence = f"Contact: {contacts[0]}；Expires: {expires_values[0]}"
        return Finding(
            check_id="pubfile.security_txt",
            title="已发布有效的 security.txt",
            severity=Severity.INFO,
            passed=True,
            evidence=evidence,
            description="站点提供了安全漏洞报告渠道。",
        )

    if status_code in (404, 410):
        return Finding(
            check_id="pubfile.security_txt",
            title="未发现 security.txt",
            severity=Severity.LOW,
            evidence=f"GET /.well-known/security.txt 返回 HTTP {status_code}",
            description=(
                "security.txt 是安全研究者向站点报告漏洞的标准渠道（RFC 9116），"
                "有助于建立负责任披露流程。"
            ),
            remediation=(
                "在 /.well-known/security.txt 发布文件，至少包含 Contact 和 Expires 字段；"
                "可参考 RFC 9116。"
            ),
        )

    return Finding(
        check_id="pubfile.security_txt",
        title=f"访问 security.txt 失败（HTTP {status_code}）",
        severity=Severity.LOW,
        evidence=f"GET /.well-known/security.txt 返回 HTTP {status_code}",
        description="未能正常获取 security.txt，无法判断其内容。",
        remediation="确认该路径可公开访问且返回 200；若不需要该文件可忽略此项。",
    )


def evaluate_robots_txt(status_code: int, text: str) -> Finding:
    """根据 HTTP 状态码和文件内容判断 robots.txt 的风险线索。"""
    if status_code == 200:
        stripped = text.strip()
        if not stripped:
            return Finding(
                check_id="pubfile.robots",
                title="robots.txt 存在但内容为空",
                severity=Severity.INFO,
                passed=True,
                evidence="文件长度: 0 字节",
                description="空的 robots.txt 等同于没有限制，也不会暴露路径线索。",
            )

        if stripped.lower().startswith(("<!doctype html", "<html")):
            return Finding(
                check_id="pubfile.robots",
                title="robots.txt 返回了 HTML 页面",
                severity=Severity.LOW,
                evidence="响应内容疑似 HTML（常见于单页应用的所有路径回退）",
                description="这不是有效的 robots.txt；搜索引擎和工具可能把它当作指令解析。",
                remediation=(
                    "让 /robots.txt 返回真实的 text/plain 内容，"
                    "或在 Web 服务器中单独配置该路径。"
                ),
            )

        disallowed: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            path = value.strip()
            if key.strip().lower() == "disallow" and path:
                disallowed.append(path)

        sensitive: list[str] = []
        for path in disallowed:
            if SENSITIVE_ROBOTS_RE.search(path) and path not in sensitive:
                sensitive.append(path)

        if sensitive:
            shown = "、".join(f"Disallow: {path}" for path in sensitive[:6])
            if len(sensitive) > 6:
                shown += f" 等共 {len(sensitive)} 条"
            return Finding(
                check_id="pubfile.robots",
                title="robots.txt 暴露了敏感路径线索",
                severity=Severity.LOW,
                evidence=shown,
                description=(
                    "robots.txt 是公开文件，不能作为访问控制。把管理、备份、配置等路径写进去，"
                    "等于给攻击者提供了目录线索。"
                ),
                remediation=(
                    "移除 robots.txt 中的敏感路径；这些路径本身应通过认证和授权保护，"
                    "而不是依赖搜索引擎不收录。"
                ),
            )

        return Finding(
            check_id="pubfile.robots",
            title="robots.txt 可访问，未发现明显敏感路径",
            severity=Severity.INFO,
            passed=True,
            evidence=f"共 {len(disallowed)} 条 Disallow 规则",
            description="未在 Disallow 规则中发现常见的敏感路径关键词。",
        )

    if status_code in (404, 410):
        return Finding(
            check_id="pubfile.robots",
            title="未提供 robots.txt",
            severity=Severity.INFO,
            passed=True,
            evidence=f"GET /robots.txt 返回 HTTP {status_code}",
            description="robots.txt 是可选文件；站点没有提供它并不构成安全问题。",
        )

    return Finding(
        check_id="pubfile.robots",
        title=f"访问 robots.txt 失败（HTTP {status_code}）",
        severity=Severity.LOW,
        evidence=f"GET /robots.txt 返回 HTTP {status_code}",
        description="未能正常获取 robots.txt，无法判断其中是否包含敏感路径线索。",
        remediation="确认 /robots.txt 可公开访问，或忽略该项。",
    )


def _check_public_file(
    url: str,
    path: str,
    check_id: str,
    label: str,
    timeout: float,
    session: requests.Session | None,
    verify: bool,
    evaluate,
) -> list[Finding]:
    target_url = _origin_url(url, path)
    if target_url is None:
        return []

    owns_session = session is None
    active_session = session or requests.Session()
    if owns_session:
        active_session.verify = verify

    try:
        try:
            status_code, text = _fetch_text(active_session, target_url, timeout)
        except requests.RequestException as exc:
            return [
                Finding(
                    check_id=check_id,
                    title=f"{label} 检查失败",
                    severity=Severity.LOW,
                    evidence=f"{target_url} — {exc}",
                    description=f"请求 {label} 时发生网络错误，未能完成检查。",
                    remediation="确认目标可访问后重试。",
                )
            ]
        return [evaluate(status_code, text)]
    finally:
        if owns_session:
            active_session.close()


def check_security_txt(
    url: str,
    timeout: float = 10.0,
    session: requests.Session | None = None,
    verify: bool = True,
) -> list[Finding]:
    """请求同源的 /.well-known/security.txt 并判断其内容。"""
    return _check_public_file(
        url,
        "/.well-known/security.txt",
        "pubfile.security_txt",
        "security.txt",
        timeout,
        session,
        verify,
        evaluate_security_txt,
    )


def check_robots_txt(
    url: str,
    timeout: float = 10.0,
    session: requests.Session | None = None,
    verify: bool = True,
) -> list[Finding]:
    """请求同源的 /robots.txt 并分析敏感路径线索。"""
    return _check_public_file(
        url,
        "/robots.txt",
        "pubfile.robots",
        "robots.txt",
        timeout,
        session,
        verify,
        evaluate_robots_txt,
    )


def check_public_files(
    url: str, timeout: float = 10.0, verify: bool = True
) -> list[Finding]:
    """用同一个 Session 顺序检查两个公开文件。"""
    with requests.Session() as session:
        session.verify = verify
        findings = check_security_txt(url, timeout=timeout, session=session)
        findings.extend(check_robots_txt(url, timeout=timeout, session=session))
    return findings
