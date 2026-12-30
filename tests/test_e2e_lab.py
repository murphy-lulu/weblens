"""端到端测试：对本地靶场执行真实的 HTTP 扫描。"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator

import pytest

from lab.server import create_server
from weblens import cli


@pytest.fixture()
def lab_url() -> Iterator[str]:
    server = create_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_scan_lab_end_to_end_json(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "reports" / "lab-report.json"

    exit_code = cli.main([lab_url, "--format", "json", "--output", str(output)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "报告已写入" in captured.out
    raw = output.read_text(encoding="utf-8")
    report = json.loads(raw)
    check_ids = {finding["check_id"] for finding in report["findings"]}

    assert {
        "header.hsts",
        "header.csp",
        "transport.https",
        "cookie.secure",
        "cookie.httponly",
        "cookie.samesite",
        "cors.policy",
        "info.server",
        "info.tech_stack",
        "pubfile.security_txt",
        "pubfile.robots",
    } <= check_ids
    assert "tls.certificate" not in check_ids
    assert report["summary"]["failed"] > 0
    assert report["summary"]["score"] < 100
    assert "lab-secret-demo-value" not in raw

    by_check = {}
    for finding in report["findings"]:
        by_check.setdefault(finding["check_id"], []).append(finding)
    assert by_check["pubfile.security_txt"][0]["passed"] is True
    assert by_check["pubfile.robots"][0]["passed"] is False
    assert "admin" in by_check["pubfile.robots"][0]["evidence"]


def test_scan_lab_end_to_end_html(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "reports" / "lab-report.html"

    exit_code = cli.main([lab_url, "--format", "html", "--output", str(output)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "报告已写入" in captured.out
    html = output.read_text(encoding="utf-8")

    assert "<!DOCTYPE html>" in html
    assert "Web 安全配置扫描报告" in html
    assert "robots.txt 暴露了敏感路径线索" in html
    assert "缺少 Secure 标志" in html
    assert "lab-secret-demo-value" not in html
