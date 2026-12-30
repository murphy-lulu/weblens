"""扫描编排：响应检查与 TLS 检查的组合。"""

from __future__ import annotations

from datetime import timedelta

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from weblens import scanner
from weblens.models import Finding, Severity


def make_response(url: str) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.headers = CaseInsensitiveDict()
    response._content = b""
    response.elapsed = timedelta(seconds=0)
    response.history = []
    return response


def test_scan_appends_tls_findings_for_https(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tls_finding = Finding(
        check_id="tls.protocol",
        title="TLS 协议版本为 TLSv1.3",
        severity=Severity.INFO,
        passed=True,
    )
    monkeypatch.setattr(scanner, "check_tls", lambda url, timeout=10.0: [tls_finding])
    monkeypatch.setattr(
        scanner,
        "check_public_files",
        lambda url, timeout=10.0, verify=True: [],
    )
    response = make_response("https://example.com/")

    findings = scanner.scan(response, timeout=10.0, verify=True)

    assert tls_finding in findings
    assert len(findings) == len(scanner.run_checks(response)) + 1


def test_scan_skips_tls_for_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_check_tls(url: str, timeout: float = 10.0) -> list[Finding]:
        calls.append(url)
        return []

    monkeypatch.setattr(scanner, "check_tls", fake_check_tls)
    monkeypatch.setattr(
        scanner,
        "check_public_files",
        lambda url, timeout=10.0, verify=True: [],
    )
    response = make_response("http://example.com/")

    scanner.scan(response, timeout=10.0, verify=True)

    assert calls == []
