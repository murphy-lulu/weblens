"""报告生成（JSON 与终端文本）的单元测试。"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import requests
from requests.structures import CaseInsensitiveDict

from weblens import __version__
from weblens.models import Finding, Severity
from weblens.report import (
    build_report,
    calculate_score,
    render_json,
    render_markdown,
    render_text,
    summarize,
)


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    response._content = b""
    response.elapsed = timedelta(seconds=0)
    response.history = []
    return response


def test_summarize_counts_only_failed_by_severity() -> None:
    findings = [
        Finding(check_id="a", title="通过项", severity=Severity.INFO, passed=True),
        Finding(check_id="b", title="低危", severity=Severity.LOW),
        Finding(check_id="c", title="高危", severity=Severity.HIGH),
        Finding(check_id="d", title="中危", severity=Severity.MEDIUM),
    ]

    summary = summarize(findings)

    assert summary["total"] == 4
    assert summary["passed"] == 1
    assert summary["failed"] == 3
    assert summary["failed_by_severity"] == {"high": 1, "medium": 1, "low": 1}
    assert summary["score"] == 75
    assert summary["grade"] == "C"


def test_build_report_contains_expected_fields() -> None:
    timestamp = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    finding = Finding(
        check_id="demo",
        title="标题",
        severity=Severity.MEDIUM,
        evidence="证据",
        description="说明",
        remediation="建议",
    )

    report = build_report(
        "https://example.com",
        make_response(),
        [finding],
        scanned_at=timestamp,
    )

    assert report["tool"] == {"name": "WebLens", "version": __version__}
    assert report["target"] == {
        "requested_url": "https://example.com",
        "final_url": "https://example.com/",
        "status_code": 200,
    }
    assert report["scanned_at"] == "2026-01-02T03:04:05+00:00"
    assert report["summary"] == {
        "total": 1,
        "passed": 0,
        "failed": 1,
        "failed_by_severity": {"high": 0, "medium": 1, "low": 0},
        "score": 93,
        "grade": "A",
    }
    assert report["findings"][0]["check_id"] == "demo"
    assert report["findings"][0]["severity"] == "medium"
    assert report["findings"][0]["passed"] is False


def test_render_json_is_valid_and_keeps_chinese_readable() -> None:
    finding = Finding(check_id="demo", title="中文标题", severity=Severity.LOW)
    report = build_report("https://example.com", make_response(), [finding])

    text = render_json(report)

    assert "中文标题" in text
    assert json.loads(text)["findings"][0]["title"] == "中文标题"


def test_render_text_is_compact_by_default_and_verbose_on_demand() -> None:
    finding = Finding(
        check_id="demo",
        title="缺少某头",
        severity=Severity.MEDIUM,
        evidence="证据E",
        description="说明D",
        remediation="建议R",
    )
    response = make_response({"Content-Type": "text/html"})

    compact = render_text("https://example.com", response, [finding])

    assert "[FAIL] [MEDIUM] 缺少某头" in compact
    assert "证据E" not in compact
    assert "说明D" not in compact
    assert "未通过 1 项（HIGH 0 / MEDIUM 1 / LOW 0）" in compact
    assert "评分: 93 / 100（等级 A）" in compact
    assert "响应头：" not in compact

    verbose = render_text("https://example.com", response, [finding], verbose=True)

    assert "证据: 证据E" in verbose
    assert "说明: 说明D" in verbose
    assert "建议: 建议R" in verbose
    assert "Content-Type: text/html" in verbose


def test_render_text_redacts_set_cookie_header_in_verbose_mode() -> None:
    response = make_response({"Set-Cookie": "sid=super-secret; HttpOnly; Secure"})

    text = render_text("https://example.com", response, [], verbose=True)

    assert "Set-Cookie: <已隐藏>" in text
    assert "super-secret" not in text


def test_render_text_shows_redirect_chain() -> None:
    hop = requests.Response()
    hop.status_code = 301
    hop.url = "http://example.com/"
    hop.headers = CaseInsensitiveDict({"Location": "https://example.com/"})
    response = make_response()
    response.history = [hop]

    text = render_text("http://example.com", response, [])

    assert "301 http://example.com/ -> https://example.com/" in text


def test_calculate_score_boundaries() -> None:
    assert calculate_score([]) == (100, "A")
    assert calculate_score(
        [Finding(check_id="a", title="a", severity=Severity.HIGH)]
    ) == (85, "B")
    assert calculate_score(
        [
            Finding(check_id="a", title="a", severity=Severity.HIGH),
            Finding(check_id="b", title="b", severity=Severity.MEDIUM),
            Finding(check_id="c", title="c", severity=Severity.LOW),
        ]
    ) == (75, "C")
    assert calculate_score(
        [
            Finding(check_id=str(index), title="high", severity=Severity.HIGH)
            for index in range(7)
        ]
    ) == (0, "F")


def test_render_markdown_contains_sections_and_escapes() -> None:
    failed = Finding(
        check_id="demo",
        title="<b>标题</b>",
        severity=Severity.MEDIUM,
        evidence="a|b",
        description="说明",
        remediation="建议",
    )
    passed = Finding(
        check_id="ok",
        title="通过项",
        severity=Severity.INFO,
        passed=True,
    )
    report = build_report(
        "https://example.com", make_response(), [failed, passed]
    )

    markdown = render_markdown(report)

    assert "# WebLens 扫描报告" in markdown
    assert "### [MEDIUM]" in markdown
    assert "&lt;b&gt;标题&lt;/b&gt;" in markdown
    assert "<b>" not in markdown
    assert "a\\|b" in markdown
    assert "## 通过项（1）" in markdown
    assert "修复建议" in markdown
