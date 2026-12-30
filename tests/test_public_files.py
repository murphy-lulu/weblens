"""公开配置文件检查的纯逻辑测试。"""

from __future__ import annotations

from datetime import datetime, timezone

from weblens.checks.public_files import (
    evaluate_robots_txt,
    evaluate_security_txt,
)
from weblens.models import Severity

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
VALID_SECURITY_TXT = (
    "Contact: mailto:security@example.com\n"
    "Expires: 2027-01-01T00:00:00Z\n"
    "Preferred-Languages: zh, en\n"
)


def test_valid_security_txt_passes() -> None:
    finding = evaluate_security_txt(200, VALID_SECURITY_TXT, now=NOW)

    assert finding.passed is True
    assert finding.severity is Severity.INFO
    assert "security@example.com" in finding.evidence


def test_security_txt_missing_fields_fails() -> None:
    finding = evaluate_security_txt(200, "Contact: mailto:security@example.com\n", now=NOW)

    assert finding.passed is False
    assert finding.severity is Severity.LOW
    assert "Expires" in finding.evidence


def test_security_txt_expired_fails() -> None:
    text = "Contact: mailto:security@example.com\nExpires: 2025-01-01T00:00:00Z\n"
    finding = evaluate_security_txt(200, text, now=NOW)

    assert finding.passed is False
    assert finding.severity is Severity.LOW
    assert "过期" in finding.evidence


def test_security_txt_missing_returns_404_failure() -> None:
    finding = evaluate_security_txt(404, "", now=NOW)

    assert finding.passed is False
    assert finding.severity is Severity.LOW
    assert "未发现" in finding.title


def test_robots_sensitive_disallow_paths_detected() -> None:
    text = (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "Disallow: /backup/\n"
        "Disallow: /public/\n"
    )

    finding = evaluate_robots_txt(200, text)

    assert finding.passed is False
    assert finding.severity is Severity.LOW
    assert "/admin" in finding.evidence
    assert "/backup/" in finding.evidence
    assert "/public/" not in finding.evidence


def test_robots_normal_content_passes() -> None:
    finding = evaluate_robots_txt(200, "User-agent: *\nDisallow: /public/\n")

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_robots_404_is_not_a_failure() -> None:
    finding = evaluate_robots_txt(404, "")

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_robots_html_fallback_is_low_failure() -> None:
    finding = evaluate_robots_txt(200, "<!DOCTYPE html><html><body>Not here</body></html>")

    assert finding.passed is False
    assert finding.severity is Severity.LOW
