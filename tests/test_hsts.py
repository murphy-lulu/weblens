"""HSTS 检查器的单元测试：不需要真实网络，速度很快。"""

from __future__ import annotations

import requests
from requests.structures import CaseInsensitiveDict

from weblens.checks.headers import check_hsts
from weblens.models import Severity


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    """构造一个只带响应头的假响应。"""
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    return response


def test_missing_hsts_is_medium_failure() -> None:
    findings = check_hsts(make_response({}))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "header.hsts"
    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    assert "未出现" in finding.evidence


def test_valid_hsts_passes() -> None:
    findings = check_hsts(
        make_response(
            {"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}
        )
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.passed is True
    assert finding.severity is Severity.INFO
    assert "31536000" in finding.description


def test_header_name_is_case_insensitive() -> None:
    findings = check_hsts(make_response({"strict-transport-security": "max-age=3600"}))

    assert findings[0].passed is True


def test_zero_or_missing_max_age_fails() -> None:
    for value in ("max-age=0", "includeSubDomains"):
        findings = check_hsts(make_response({"Strict-Transport-Security": value}))

        assert findings[0].passed is False
        assert findings[0].severity is Severity.MEDIUM


def test_hsts_header_over_http_is_ignored() -> None:
    response = make_response({"Strict-Transport-Security": "max-age=31536000"})
    response.url = "http://example.com/"

    finding = check_hsts(response)[0]

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    assert "HTTPS" in finding.title
