"""HTML 报告渲染的单元测试。"""

from __future__ import annotations

from weblens.html_report import render_html


def make_report(title: str = "缺少某头", evidence: str = "证据E") -> dict:
    return {
        "tool": {"name": "WebLens", "version": "0.1.0"},
        "target": {
            "requested_url": "https://example.com",
            "final_url": "https://example.com/",
            "status_code": 200,
        },
        "scanned_at": "2026-01-02T03:04:05+00:00",
        "summary": {
            "total": 2,
            "passed": 1,
            "failed": 1,
            "failed_by_severity": {"high": 0, "medium": 1, "low": 0},
            "score": 93,
            "grade": "A",
        },
        "findings": [
            {
                "check_id": "demo.fail",
                "title": title,
                "severity": "medium",
                "passed": False,
                "evidence": evidence,
                "description": "说明D",
                "remediation": "建议R",
            },
            {
                "check_id": "demo.pass",
                "title": "通过项示例",
                "severity": "info",
                "passed": True,
                "evidence": "",
                "description": "一切正常",
                "remediation": "",
            },
        ],
    }


def test_html_contains_key_sections_and_numbers() -> None:
    html = render_html(make_report())

    assert html.startswith("<!DOCTYPE html>")
    assert "Web 安全配置扫描报告" in html
    assert "缺少某头" in html
    assert "通过项示例" in html
    assert "93" in html
    assert "等级 A" in html
    assert "demo.fail" in html


def test_html_escapes_untrusted_content() -> None:
    report = make_report(
        title='<script>alert("x")</script>',
        evidence="<img src=x onerror=alert(1)>",
    )

    html = render_html(report)

    assert '<script>alert("x")</script>' not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in html
