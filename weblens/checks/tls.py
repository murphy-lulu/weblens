"""TLS 证书与协议版本检查（基于 Python 标准库 ssl / socket）。"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from weblens.models import Finding, Severity

MODERN_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3"}
EXPIRY_WARNING_DAYS = 30
EXPIRY_URGENT_DAYS = 14


@dataclass(frozen=True)
class TlsInfo:
    """一次 TLS 检查收集到的信息。错误字段非空时，其余字段可能缺失。"""

    host: str
    port: int
    tls_version: str | None = None
    not_after: datetime | None = None
    verification_error: str | None = None
    connection_error: str | None = None


def fetch_tls_info(url: str, timeout: float = 10.0) -> TlsInfo:
    """连接目标并完成一次经过验证的 TLS 握手，取出协议版本和证书到期时间。"""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or 443
    except ValueError as exc:
        return TlsInfo(host="", port=443, connection_error=f"无法解析 URL：{exc}")

    if parts.scheme.lower() != "https" or not host:
        return TlsInfo(host=host, port=port, connection_error="目标不是有效的 HTTPS 地址")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                certificate = tls_sock.getpeercert()
                tls_version = tls_sock.version()
    except ssl.SSLCertVerificationError as exc:
        # 常见原因：证书过期、域名不匹配、证书链不完整或签发者不受信任
        return TlsInfo(
            host=host,
            port=port,
            verification_error=exc.verify_message or str(exc),
        )
    except (ssl.SSLError, OSError) as exc:
        return TlsInfo(host=host, port=port, connection_error=str(exc))

    not_after: datetime | None = None
    not_after_raw = certificate.get("notAfter") if isinstance(certificate, dict) else None
    if not_after_raw:
        try:
            not_after = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(not_after_raw),
                tz=timezone.utc,
            )
        except ValueError:
            not_after = None

    return TlsInfo(
        host=host,
        port=port,
        tls_version=tls_version,
        not_after=not_after,
    )


def evaluate_tls(info: TlsInfo, now: datetime | None = None) -> list[Finding]:
    """把 TLS 信息转换成检查结果；now 参数方便单元测试固定时间。"""
    current = now or datetime.now(timezone.utc)
    target = f"{info.host}:{info.port}"

    if info.verification_error:
        return [
            Finding(
                check_id="tls.certificate",
                title="TLS 证书验证失败",
                severity=Severity.HIGH,
                evidence=f"{target} — {info.verification_error}",
                description=(
                    "浏览器无法信任该站点的证书：可能已过期、与域名不匹配，"
                    "或证书链不完整、签发者不受信任。"
                ),
                remediation="检查证书有效期、域名匹配和中间证书链，修复后重新测试。",
            )
        ]

    if info.connection_error:
        return [
            Finding(
                check_id="tls.connection",
                title="TLS 连接检查失败",
                severity=Severity.LOW,
                evidence=f"{target} — {info.connection_error}",
                description="未能完成 TLS 握手，因此无法检查证书状态。",
                remediation="确认目标端口可访问、网络稳定后重试。",
            )
        ]

    findings: list[Finding] = []

    if info.not_after is None:
        findings.append(
            Finding(
                check_id="tls.certificate",
                title="无法读取 TLS 证书有效期",
                severity=Severity.LOW,
                evidence=target,
                description="TLS 握手成功，但未能解析证书的到期时间。",
                remediation="请人工检查服务器证书配置。",
            )
        )
    else:
        days_left = int((info.not_after - current).total_seconds() // 86400)

        if days_left < 0:
            findings.append(
                Finding(
                    check_id="tls.certificate",
                    title="TLS 证书已过期",
                    severity=Severity.HIGH,
                    evidence=f"证书到期时间: {info.not_after.isoformat()}",
                    description="证书已过期，浏览器会阻止或警告用户访问该站点。",
                    remediation="尽快续期并部署新证书，建议启用自动续期和到期监控。",
                )
            )
        elif days_left <= EXPIRY_URGENT_DAYS:
            findings.append(
                Finding(
                    check_id="tls.certificate",
                    title=f"TLS 证书即将过期（剩余 {days_left} 天）",
                    severity=Severity.MEDIUM,
                    evidence=f"证书到期时间: {info.not_after.isoformat()}",
                    description=f"证书将在 {days_left} 天后过期，过期后浏览器会警告用户。",
                    remediation="尽快完成续期并部署新证书，建议设置到期监控。",
                )
            )
        elif days_left <= EXPIRY_WARNING_DAYS:
            findings.append(
                Finding(
                    check_id="tls.certificate",
                    title=f"TLS 证书将在 30 天内过期（剩余 {days_left} 天）",
                    severity=Severity.LOW,
                    evidence=f"证书到期时间: {info.not_after.isoformat()}",
                    description="证书临近到期，需要提前安排续期。",
                    remediation="提前完成证书续期，避免过期导致访问中断。",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="tls.certificate",
                    title=f"TLS 证书有效且与域名匹配（剩余 {days_left} 天）",
                    severity=Severity.INFO,
                    passed=True,
                    evidence=f"证书到期时间: {info.not_after.isoformat()}（{days_left} 天后）",
                    description="证书链和主机名校验通过，且距离到期还有充足时间。",
                )
            )

    if info.tls_version in MODERN_TLS_VERSIONS:
        findings.append(
            Finding(
                check_id="tls.protocol",
                title=f"TLS 协议版本为 {info.tls_version}",
                severity=Severity.INFO,
                passed=True,
                evidence=f"协商协议: {info.tls_version}",
                description="当前协商的协议版本属于推荐使用的 TLS 1.2 / TLS 1.3。",
            )
        )
    elif info.tls_version is None:
        findings.append(
            Finding(
                check_id="tls.protocol",
                title="无法确定 TLS 协议版本",
                severity=Severity.LOW,
                evidence=target,
                description="TLS 握手成功，但未能获取协商的协议版本。",
                remediation="请人工检查服务器 TLS 配置。",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="tls.protocol",
                title=f"TLS 协议版本过旧（{info.tls_version}）",
                severity=Severity.HIGH,
                evidence=f"协商协议: {info.tls_version}",
                description="TLS 1.0 / 1.1 及更早版本已被弃用，存在已知安全弱点。",
                remediation="在服务器上禁用 SSLv3、TLS 1.0、TLS 1.1，仅保留 TLS 1.2 和 TLS 1.3。",
            )
        )

    return findings


def check_tls(url: str, timeout: float = 10.0) -> list[Finding]:
    """对 HTTPS 目标执行 TLS 检查；非 HTTPS 目标直接跳过。"""
    if not url.lower().startswith("https://"):
        return []
    return evaluate_tls(fetch_tls_info(url, timeout=timeout))
