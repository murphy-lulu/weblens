"""信息泄露检查的单元测试。"""

from __future__ import annotations

import requests
from requests.structures import CaseInsensitiveDict

from weblens.checks.disclosure import (
    check_server_header,
    check_tech_stack_headers,
)
from weblens.models import Severity


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    return response


def test_server_header_with_version_is_low_failure() -> None:
    for value in ("nginx/1.24.0", "Apache/2", "LabServer/1.0", "Microsoft-IIS/10.0"):
        finding = check_server_header(make_response({"Server": value}))[0]
        assert finding.passed is False
        assert finding.severity is Severity.LOW


def test_server_header_without_version_passes() -> None:
    finding = check_server_header(make_response({"Server": "cloudflare"}))[0]

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_missing_server_header_passes() -> None:
    finding = check_server_header(make_response())[0]

    assert finding.passed is True


def test_tech_stack_headers_report_each_present_header() -> None:
    findings = check_tech_stack_headers(
        make_response(
            {"X-Powered-By": "PHP/8.1.2", "X-AspNet-Version": "4.0.30319"}
        )
    )

    assert len(findings) == 2
    assert all(finding.passed is False for finding in findings)
    assert all(finding.severity is Severity.LOW for finding in findings)
    assert all(finding.check_id == "info.tech_stack" for finding in findings)


def test_no_tech_stack_headers_passes() -> None:
    finding = check_tech_stack_headers(make_response())[0]

    assert finding.passed is True
    assert finding.severity is Severity.INFO
