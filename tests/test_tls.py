"""TLS 检查的单元测试：用固定的当前时间验证到期判断。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from weblens.checks.tls import TlsInfo, check_tls, evaluate_tls
from weblens.models import Severity

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_valid_certificate_and_modern_protocol_pass() -> None:
    info = TlsInfo(
        host="example.com",
        port=443,
        tls_version="TLSv1.3",
        not_after=NOW + timedelta(days=90),
    )

    findings = evaluate_tls(info, now=NOW)

    assert len(findings) == 2
    assert [finding.check_id for finding in findings] == ["tls.certificate", "tls.protocol"]
    assert all(finding.passed for finding in findings)
    assert all(finding.severity is Severity.INFO for finding in findings)


@pytest.mark.parametrize(
    ("days", "expected_severity"),
    [
        (20, Severity.LOW),
        (10, Severity.MEDIUM),
        (-1, Severity.HIGH),
    ],
)
def test_expiry_thresholds(days: int, expected_severity: Severity) -> None:
    info = TlsInfo(
        host="example.com",
        port=443,
        tls_version="TLSv1.3",
        not_after=NOW + timedelta(days=days),
    )

    certificate_finding = evaluate_tls(info, now=NOW)[0]

    assert certificate_finding.check_id == "tls.certificate"
    assert certificate_finding.passed is False
    assert certificate_finding.severity is expected_severity


def test_old_protocol_is_high_severity() -> None:
    info = TlsInfo(
        host="example.com",
        port=443,
        tls_version="TLSv1.1",
        not_after=NOW + timedelta(days=90),
    )

    findings = evaluate_tls(info, now=NOW)
    protocol_finding = findings[1]

    assert protocol_finding.check_id == "tls.protocol"
    assert protocol_finding.passed is False
    assert protocol_finding.severity is Severity.HIGH


def test_verification_error_is_reported_as_high() -> None:
    info = TlsInfo(
        host="expired.example",
        port=443,
        verification_error="certificate has expired",
    )

    findings = evaluate_tls(info, now=NOW)

    assert len(findings) == 1
    assert findings[0].check_id == "tls.certificate"
    assert findings[0].passed is False
    assert findings[0].severity is Severity.HIGH
    assert "certificate has expired" in findings[0].evidence


def test_connection_error_is_reported_as_low() -> None:
    info = TlsInfo(host="example.com", port=443, connection_error="timed out")

    findings = evaluate_tls(info, now=NOW)

    assert len(findings) == 1
    assert findings[0].check_id == "tls.connection"
    assert findings[0].passed is False
    assert findings[0].severity is Severity.LOW


def test_check_tls_skips_non_https_targets() -> None:
    assert check_tls("http://example.com", timeout=1) == []
