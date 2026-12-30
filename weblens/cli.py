"""WebLens 命令行入口。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import requests
import urllib3

from weblens import USER_AGENT, __version__
from weblens.html_report import render_html
from weblens.report import build_report, render_json, render_markdown, render_text
from weblens.scanner import scan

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
        "--format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="报告格式：text（默认）、json、markdown 或 html",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="把报告写入文件；不指定时输出到终端",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="text 格式下显示证据、说明、修复建议和响应头",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="忽略 HTTPS 证书校验错误继续扫描（仅用于已授权的测试目标）",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def configure_console_encoding() -> None:
    """让 Windows 下管道/重定向输出统一使用 UTF-8，避免中文乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            continue


def normalize_url(raw: str) -> str:
    """补全协议并做最基本的校验。"""
    url = raw.strip()
    if "://" not in url:
        url = "https://" + url
    if not url.startswith(("http://", "https://")):
        raise ValueError("只支持 http:// 或 https:// 开头的地址")
    return url


def fetch(url: str, timeout: float, verify: bool = True) -> requests.Response:
    """发送一个普通的 GET 请求（只读，不修改目标状态）。"""
    headers = {"User-Agent": USER_AGENT}
    if not verify:
        # 证书问题会由 TLS 检查统一报告，这里避免 urllib3 重复输出警告
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return requests.get(
        url, headers=headers, timeout=timeout, allow_redirects=True, verify=verify
    )


def main(argv: list[str] | None = None) -> int:
    """程序主流程，返回退出码：0 成功，2 地址/请求/写入失败。"""
    args = build_parser().parse_args(argv)

    try:
        url = normalize_url(args.url)
    except ValueError as exc:
        print(f"[!] 地址无效：{exc}", file=sys.stderr)
        return 2

    try:
        response = fetch(url, timeout=args.timeout, verify=not args.insecure)
    except requests.exceptions.SSLError as exc:
        print(f"[!] TLS 证书校验失败：{exc}", file=sys.stderr)
        print(
            "    如已获授权并需要继续检查，可加 --insecure 重试；"
            "WebLens 的 TLS 检查仍会报告证书问题。",
            file=sys.stderr,
        )
        return 2
    except requests.RequestException as exc:
        print(f"[!] 请求失败：{exc}", file=sys.stderr)
        return 2

    findings = scan(response, timeout=args.timeout, verify=not args.insecure)
    report = build_report(url, response, findings)

    if args.format == "json":
        content = render_json(report)
    elif args.format == "markdown":
        content = render_markdown(report)
    elif args.format == "html":
        content = render_html(report)
    else:
        content = render_text(url, response, findings, verbose=args.verbose)

    if args.output:
        output_path = Path(args.output).expanduser()
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(content + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[!] 写入报告失败：{exc}", file=sys.stderr)
            return 2
        print(f"报告已写入：{output_path}")
    else:
        print(content)

    return 0


def console_main() -> int:
    """console_scripts 入口：先配置输出编码，再运行主流程。"""
    configure_console_encoding()
    return main()
