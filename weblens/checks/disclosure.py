"""信息泄露检查：Server、X-Powered-By 等技术栈响应头。"""

from __future__ import annotations

import re

import requests

from weblens.models import Finding, Severity

VERSION_RE = re.compile(r"/\d+(?:\.\d+)*|\b\d+\.\d+\b")
TECH_STACK_HEADERS = (
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
)


def check_server_header(response: requests.Response) -> list[Finding]:
    """检查 Server 响应头是否暴露了版本信息。"""
    value = response.headers.get("Server")

    if value is None:
        return [
            Finding(
                check_id="info.server",
                title="未返回 Server 响应头",
                severity=Severity.INFO,
                passed=True,
                evidence="响应头中未出现 Server",
                description="未暴露服务器软件信息。",
            )
        ]

    if VERSION_RE.search(value):
        return [
            Finding(
                check_id="info.server",
                title="Server 响应头暴露了版本信息",
                severity=Severity.LOW,
                evidence=f"Server: {value}",
                description="服务器软件和版本号能帮助攻击者匹配已知漏洞。",
                remediation=(
                    "在 Web 服务器配置中隐藏版本号（如 Nginx 的 server_tokens off），"
                    "或返回不含版本的通用标识。"
                ),
            )
        ]

    return [
        Finding(
            check_id="info.server",
            title="Server 响应头存在但未发现版本号",
            severity=Severity.INFO,
            passed=True,
            evidence=f"Server: {value}",
            description="响应头暴露了服务器软件名称，但没有明显版本号；仍可评估是否需要隐藏。",
        )
    ]


def check_tech_stack_headers(response: requests.Response) -> list[Finding]:
    """检查 X-Powered-By、X-AspNet-Version 等技术栈标识头。"""
    findings: list[Finding] = []
    for header in TECH_STACK_HEADERS:
        value = response.headers.get(header)
        if value is None:
            continue
        findings.append(
            Finding(
                check_id="info.tech_stack",
                title=f"{header} 响应头泄露了技术栈信息",
                severity=Severity.LOW,
                evidence=f"{header}: {value}",
                description="暴露应用框架、语言或生成器信息，能帮助攻击者缩小攻击范围。",
                remediation=(
                    "在应用或框架配置中移除该响应头；"
                    "例如关闭框架的 X-Powered-By 输出，或在反向代理中清除该头。"
                ),
            )
        )

    if findings:
        return findings

    return [
        Finding(
            check_id="info.tech_stack",
            title="未发现常见技术栈泄露响应头",
            severity=Severity.INFO,
            passed=True,
            evidence=f"未出现 {', '.join(TECH_STACK_HEADERS)}",
            description="未观察到 X-Powered-By 等常见技术栈标识。",
        )
    ]
