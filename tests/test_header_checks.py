"""其余响应头检查器与检查器注册表的单元测试。"""

from __future__ import annotations

import requests
from requests.structures import CaseInsensitiveDict

from weblens.checks import CHECKS
from weblens.checks.headers import (
    check_csp,
    check_permissions_policy,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
)
from weblens.models import Severity
from weblens.scanner import run_checks


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    """构造一个只带响应头的假响应。"""
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    return response


def test_csp_missing_fails() -> None:
    finding = check_csp(make_response({}))[0]

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    assert finding.check_id == "header.csp"


def test_csp_present_passes() -> None:
    finding = check_csp(
        make_response({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"})
    )[0]

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_x_content_type_options_requires_nosniff() -> None:
    missing = check_x_content_type_options(make_response({}))[0]
    assert missing.passed is False
    assert missing.severity is Severity.LOW

    valid = check_x_content_type_options(
        make_response({"X-Content-Type-Options": "nosniff"})
    )[0]
    assert valid.passed is True

    invalid = check_x_content_type_options(
        make_response({"X-Content-Type-Options": "sniff"})
    )[0]
    assert invalid.passed is False
    assert invalid.severity is Severity.LOW


def test_x_frame_options_accepts_deny_and_sameorigin() -> None:
    for value in ("DENY", "sameorigin"):
        finding = check_x_frame_options(make_response({"X-Frame-Options": value}))[0]
        assert finding.passed is True


def test_x_frame_options_can_be_satisfied_by_csp_frame_ancestors() -> None:
    finding = check_x_frame_options(
        make_response(
            {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
        )
    )[0]

    assert finding.passed is True
    assert "frame-ancestors" in finding.title


def test_x_frame_options_missing_or_invalid() -> None:
    missing = check_x_frame_options(make_response({}))[0]
    assert missing.passed is False
    assert missing.severity is Severity.MEDIUM

    invalid = check_x_frame_options(
        make_response({"X-Frame-Options": "ALLOW-FROM https://example.com"})
    )[0]
    assert invalid.passed is False
    assert invalid.severity is Severity.LOW


def test_referrer_policy_checks_missing_unsafe_and_valid() -> None:
    missing = check_referrer_policy(make_response({}))[0]
    assert missing.passed is False
    assert missing.severity is Severity.LOW

    unsafe = check_referrer_policy(
        make_response({"Referrer-Policy": "unsafe-url"})
    )[0]
    assert unsafe.passed is False
    assert unsafe.severity is Severity.LOW

    valid = check_referrer_policy(
        make_response({"Referrer-Policy": "strict-origin-when-cross-origin"})
    )[0]
    assert valid.passed is True


def test_referrer_policy_uses_last_recognized_token() -> None:
    finding = check_referrer_policy(
        make_response({"Referrer-Policy": "unsafe-url, no-referrer"})
    )[0]

    assert finding.passed is True
    assert "no-referrer" in finding.description


def test_permissions_policy_missing_and_present() -> None:
    missing = check_permissions_policy(make_response({}))[0]
    assert missing.passed is False
    assert missing.severity is Severity.LOW

    valid = check_permissions_policy(
        make_response({"Permissions-Policy": "geolocation=(), camera=(), microphone=()"})
    )[0]
    assert valid.passed is True


def test_all_builtin_checks_pass_with_all_headers() -> None:
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    }

    findings = run_checks(make_response(headers))

    assert len(findings) == len(CHECKS)
    assert all(finding.passed for finding in findings)


def test_empty_headers_fail_all_header_checks() -> None:
    findings = run_checks(make_response({}))
    header_findings = [
        finding for finding in findings if finding.check_id.startswith("header.")
    ]

    assert len(header_findings) == 6
    assert all(finding.passed is False for finding in header_findings)
