"""WebLens 命令行入口。"""

from __future__ import annotations

import argparse
import sys

import requests

from weblens import __version__
from weblens.models import Finding
from weblens.scanner import run_checks

# 一个明确标识自己的 User-Agent，方便目标方识别流量来源
USER_AGENT = f"WebLens/{__version__} (passive security configuration scanner)"
DEFAULT_TIMEOUT = 10.0


def build_parser() -> argparse.ArgumentParser:
    """定义命令行参数。"""
    parser = argparse.ArgumentParser(
        prog="weblens",
        description="WebLens：轻量 Web 安全配置扫描器（被动模式）",
        epilog="请只扫描你拥有或已获得明确授权的目标。",
    )
    parser.add_argument("url", help="目标地址，例如 https://example.com")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"请求超时时间（秒），默认 {DEFAULT_TIMEOUT:g}",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def normalize_url(raw: str) -> str:
    """补全协议并做最基本的校验。"""
    url = raw.strip()
    if "://" not in url:
        url = "https://" + url
    if not url.startswith(("http://", "https://")):
        raise ValueError("只支持 http:// 或 https:// 开头的地址")
    return url


def fetch(url: str, timeout: float) -> requests.Response:
    """发送一个普通的 GET 请求（只读，不修改目标状态）。"""
    headers = {"User-Agent": USER_AGENT}
    return requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)


def _clip(text: str, limit: int = 120) -> str:
    """终端显示时截断过长的文本；完整内容仍保存在 Finding 中。"""
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def print_findings(findings: list[Finding]) -> None:
    """把检查结果打印成人类可读的终端文本。"""
    print("\n检查结果：")
    for finding in findings:
        tag = "PASS" if finding.passed else "FAIL"
        print(f"  [{tag}] [{finding.severity.value.upper()}] {finding.title}")
        if finding.evidence:
            print(f"    证据: {_clip(finding.evidence)}")
        if finding.description:
            print(f"    说明: {finding.description}")
        if finding.remediation:
            print(f"    建议: {finding.remediation}")

    passed = sum(1 for finding in findings if finding.passed)
    failed = len(findings) - passed
    print(f"\n汇总: 通过 {passed} 项，未通过 {failed} 项")


def main(argv: list[str] | None = None) -> int:
    """程序主流程，返回退出码：0 成功，2 请求失败。"""
    args = build_parser().parse_args(argv)

    try:
        url = normalize_url(args.url)
    except ValueError as exc:
        print(f"[!] 地址无效：{exc}", file=sys.stderr)
        return 2

    try:
        response = fetch(url, timeout=args.timeout)
    except requests.RequestException as exc:
        print(f"[!] 请求失败：{exc}", file=sys.stderr)
        return 2

    print(f"目标      : {url}")
    print(f"最终 URL  : {response.url}")
    print(f"状态码    : {response.status_code}")
    print(f"耗时      : {response.elapsed.total_seconds():.2f} 秒")
    print(f"响应大小  : {len(response.content)} 字节")

    if response.history:
        print("\n重定向链：")
        for hop in response.history:
            location = hop.headers.get("Location", "?")
            print(f"  {hop.status_code} {hop.url} -> {location}")

    print_findings(run_checks(response))

    print("\n响应头：")
    for name, value in response.headers.items():
        print(f"  {name}: {value}")

    return 0
