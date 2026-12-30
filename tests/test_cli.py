"""命令行入口的单元测试：用 monkeypatch 替换网络请求。"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from weblens import cli


def make_response(headers: dict[str, str] | None = None) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = "https://example.com/"
    response.headers = CaseInsensitiveDict(headers or {})
    response._content = b""
    response.elapsed = timedelta(seconds=0)
    response.history = []
    return response


def test_normalize_url_adds_https() -> None:
    assert cli.normalize_url("example.com") == "https://example.com"


def test_normalize_url_rejects_ftp() -> None:
    with pytest.raises(ValueError):
        cli.normalize_url("ftp://example.com")


def test_main_json_output(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake = make_response()
    monkeypatch.setattr(cli, "fetch", lambda url, timeout: fake)

    exit_code = cli.main(["https://example.com", "--format", "json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["tool"]["name"] == "WebLens"
    assert report["target"]["final_url"] == "https://example.com/"
    assert report["summary"]["total"] == len(report["findings"])


def test_main_writes_json_report_to_file(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path,
) -> None:
    fake = make_response()
    monkeypatch.setattr(cli, "fetch", lambda url, timeout: fake)
    output = tmp_path / "reports" / "report.json"

    exit_code = cli.main(
        ["https://example.com", "--format", "json", "--output", str(output)]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "报告已写入" in captured.out
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["tool"]["name"] == "WebLens"


def test_main_invalid_url_returns_2(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["ftp://example.com"])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "地址无效" in captured.err


def test_main_request_failure_returns_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing_fetch(url: str, timeout: float) -> requests.Response:
        raise requests.ConnectionError("boom")

    monkeypatch.setattr(cli, "fetch", failing_fetch)

    exit_code = cli.main(["https://example.com"])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "请求失败" in captured.err
