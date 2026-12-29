"""Cookie 安全标志检查的单元测试。"""

from __future__ import annotations

import requests
from requests.structures import CaseInsensitiveDict

from weblens.checks.cookies import (
    check_cookie_httponly,
    check_cookie_samesite,
    check_cookie_secure,
)
from weblens.models import Severity


class _FakeRawHeaders:
    def __init__(self, values: list[str]) -> None:
        self._values = values

    def getlist(self, name: str) -> list[str]:
        if name.lower() == "set-cookie":
            return list(self._values)
        return []


class _FakeRaw:
    def __init__(self, values: list[str]) -> None:
        self.headers = _FakeRawHeaders(values)


def make_cookie_response(*set_cookie_values: str) -> requests.Response:
    """构造一个带若干条 Set-Cookie 的假响应。"""
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict()
    response.raw = _FakeRaw(list(set_cookie_values))
    return response


def test_cookie_secure_missing_is_detected_and_value_is_hidden() -> None:
    response = make_cookie_response(
        "sessionid=super-secret-value; Path=/; HttpOnly; SameSite=Lax"
    )

    findings = check_cookie_secure(response)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.passed is False
    assert finding.severity is Severity.LOW
    assert "sessionid" in finding.title
    assert "super-secret-value" not in finding.evidence
    assert "<已隐藏>" in finding.evidence


def test_cookie_secure_passes_when_all_cookies_have_it() -> None:
    response = make_cookie_response(
        "a=1; Secure; Path=/",
        "b=2; Secure; HttpOnly; SameSite=Lax",
    )

    findings = check_cookie_secure(response)

    assert len(findings) == 1
    assert findings[0].passed is True
    assert "2" in findings[0].title


def test_mixed_cookies_only_reports_offending_cookie() -> None:
    response = make_cookie_response(
        "good=1; Secure; HttpOnly; SameSite=Lax",
        "bad=2; SameSite=Lax",
    )

    findings = check_cookie_secure(response)

    assert len(findings) == 1
    assert "bad" in findings[0].title
    assert "good" not in findings[0].title


def test_cookie_httponly_missing_and_present() -> None:
    missing = check_cookie_httponly(
        make_cookie_response("sid=abc; Secure; SameSite=Lax")
    )[0]
    assert missing.passed is False
    assert missing.severity is Severity.LOW

    present = check_cookie_httponly(
        make_cookie_response("sid=abc; Secure; HttpOnly; SameSite=Lax")
    )[0]
    assert present.passed is True


def test_cookie_samesite_accepts_valid_values() -> None:
    for value in ("Lax", "Strict", "None"):
        response = make_cookie_response(
            f"sid=abc; Secure; HttpOnly; SameSite={value}"
        )
        finding = check_cookie_samesite(response)[0]
        assert finding.passed is True, value


def test_cookie_samesite_missing_or_invalid_fails() -> None:
    missing = check_cookie_samesite(
        make_cookie_response("sid=abc; Secure; HttpOnly")
    )[0]
    assert missing.passed is False
    assert missing.severity is Severity.LOW

    invalid = check_cookie_samesite(
        make_cookie_response("sid=abc; Secure; SameSite=Sometimes")
    )[0]
    assert invalid.passed is False
    assert invalid.severity is Severity.LOW


def test_no_cookies_passes_all_three_checks() -> None:
    response = make_cookie_response()
    for check in (check_cookie_secure, check_cookie_httponly, check_cookie_samesite):
        finding = check(response)[0]
        assert finding.passed is True
        assert finding.severity is Severity.INFO
