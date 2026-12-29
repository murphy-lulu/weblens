"""HTTPS 重定向检查的单元测试。"""

from __future__ import annotations

import requests

from weblens.checks.transport import check_https
from weblens.models import Severity


def make_response(url: str, history: list[requests.Response] | None = None) -> requests.Response:
    """构造一个最终响应，history 表示它之前的每一次重定向。"""
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.history = history or []
    return response


def make_hop(url: str, status_code: int) -> requests.Response:
    """构造重定向链中的一跳。"""
    hop = requests.Response()
    hop.url = url
    hop.status_code = status_code
    return hop


def test_https_direct_passes() -> None:
    finding = check_https(make_response("https://example.com/"))[0]

    assert finding.passed is True
    assert finding.severity is Severity.INFO
    assert finding.title == "已使用 HTTPS"


def test_http_to_https_redirect_passes() -> None:
    response = make_response(
        "https://github.com/",
        history=[make_hop("http://github.com/", 301)],
    )

    finding = check_https(response)[0]

    assert finding.passed is True
    assert finding.title == "已从 HTTP 重定向到 HTTPS"
    assert "301" in finding.evidence
    assert "https://github.com/" in finding.evidence


def test_http_final_response_fails() -> None:
    finding = check_https(make_response("http://example.com/"))[0]

    assert finding.passed is False
    assert finding.severity is Severity.HIGH


def test_https_to_http_downgrade_fails() -> None:
    response = make_response(
        "http://example.com/",
        history=[make_hop("https://example.com/", 302)],
    )

    finding = check_https(response)[0]

    assert finding.passed is False
    assert finding.severity is Severity.HIGH
