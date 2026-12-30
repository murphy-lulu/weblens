"""CORS 被动观察检查的单元测试。"""

from __future__ import annotations

import requests
from requests.structures import CaseInsensitiveDict

from weblens.checks.cors import check_cors
from weblens.models import Severity


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    return response


def test_cors_absent_passes() -> None:
    finding = check_cors(make_response())[0]

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_wildcard_without_credentials_passes() -> None:
    finding = check_cors(
        make_response({"Access-Control-Allow-Origin": "*"})
    )[0]

    assert finding.passed is True
    assert "任意来源" in finding.title


def test_wildcard_with_credentials_is_medium_failure() -> None:
    finding = check_cors(
        make_response(
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }
        )
    )[0]

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM


def test_null_origin_is_low_failure() -> None:
    finding = check_cors(
        make_response({"Access-Control-Allow-Origin": "null"})
    )[0]

    assert finding.passed is False
    assert finding.severity is Severity.LOW


def test_invalid_origin_is_low_failure() -> None:
    for value in ("https://a.example, https://b.example", "not-a-url"):
        finding = check_cors(
            make_response({"Access-Control-Allow-Origin": value})
        )[0]
        assert finding.passed is False
        assert finding.severity is Severity.LOW


def test_specific_origin_with_credentials_needs_manual_review() -> None:
    finding = check_cors(
        make_response(
            {
                "Access-Control-Allow-Origin": "https://app.example",
                "Access-Control-Allow-Credentials": "true",
            }
        )
    )[0]

    assert finding.passed is True
    assert "人工确认" in finding.title
