# WebLens

> 轻量、被动式的 Web 安全配置扫描器 —— 用 Python 读取目标公开暴露的配置，给出有证据、有修复建议的检查结果。

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-78%20passed-brightgreen.svg)](tests/)

WebLens 只做“看”的事情：读取目标返回的 HTTP 响应头、Cookie 属性、TLS 证书和公开配置文件，找出常见的安全配置问题。它不发送攻击载荷，不尝试绕过认证，不做目录爆破或暴力破解，也不会修改目标状态。

> 当前版本：**v0.1.0**（本地已完成，推送到 GitHub 后 CI 自动生效）

![WebLens 终端输出演示](docs/demo.svg)

## 检查项

WebLens 共覆盖 **17 类配置检查**：13 个响应检查器，加上 TLS 与公开文件检查。

| 类别 | 检查内容 | 关注点 |
| --- | --- | --- |
| HTTP 安全响应头 | `Strict-Transport-Security` | 是否启用 HSTS、`max-age` 是否有效 |
| | `Content-Security-Policy` | 是否配置 CSP（存在性检查） |
| | `X-Content-Type-Options` | 是否为 `nosniff` |
| | `X-Frame-Options` / CSP `frame-ancestors` | 是否具备防点击劫持措施 |
| | `Referrer-Policy` | 是否缺失、是否使用不安全的 `unsafe-url` |
| | `Permissions-Policy` | 是否声明浏览器功能权限 |
| 传输层 | HTTPS 强制与重定向 | 最终是否 HTTPS、是否从 HTTP 跳转 |
| | TLS 证书 | 证书链、主机名校验、到期时间 |
| | TLS 协议版本 | 推荐 TLS 1.2 / 1.3，旧版本判为 HIGH |
| Cookie | `Secure` / `HttpOnly` / `SameSite` | 逐条解析 `Set-Cookie`，证据中隐藏 Cookie 值 |
| CORS | `Access-Control-Allow-Origin` / `-Credentials` | 被动观察危险组合与无效取值 |
| 信息泄露 | `Server`、`X-Powered-By`、`X-AspNet-Version`、`X-Generator` 等 | 是否暴露版本号或技术栈 |
| 公开文件 | `/.well-known/security.txt`、`/robots.txt` | security.txt 字段是否完整；robots.txt 是否泄露敏感路径线索 |

每个检查项都会返回一条 `Finding`：包含检查编号、标题、严重级别、是否通过、证据、说明和修复建议。

## 快速开始

环境要求：**Python 3.10+**。

```powershell
git clone https://github.com/murphy-lulu/weblens.git
cd weblens

python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Windows PowerShell

python -m pip install -e ".[dev]"   # 安装为可编辑包，同时安装测试与 lint 依赖
```

如果 PowerShell 不允许激活虚拟环境，也可以跳过激活，直接使用 `.\.venv\Scripts\python.exe`。

## 使用方式

安装后可以直接使用 `weblens` 命令；不安装时也可以用 `python -m weblens`。

```powershell
# 终端简洁模式（默认）
weblens https://example.com

# 详细模式：显示证据、说明、修复建议和响应头
weblens https://example.com --verbose

# JSON / Markdown / HTML 报告
weblens https://example.com --format json
weblens https://example.com --format markdown --output reports\example.md
weblens https://example.com --format html --output reports\example.html

# 只扫描已获授权的证书异常站点时，可用于继续检查
weblens https://target.example --insecure
```

约定：`--output` 不指定时输出到终端，指定时写入文件（目录会自动创建）。JSON、Markdown、HTML 报告不包含原始响应头；终端与报告中的 Cookie 值会被隐藏。

### 示例输出

```text
目标      : https://example.com
最终 URL  : https://example.com/
状态码    : 200
耗时      : 2.34 秒
响应大小  : 577 字节

检查结果：
  [FAIL] [MEDIUM] 缺少 Strict-Transport-Security (HSTS) 响应头
  [FAIL] [MEDIUM] 缺少 Content-Security-Policy (CSP) 响应头
  [FAIL] [LOW] 缺少 X-Content-Type-Options 响应头
  [FAIL] [MEDIUM] 缺少防点击劫持响应头
  [FAIL] [LOW] 缺少 Referrer-Policy 响应头
  [FAIL] [LOW] 缺少 Permissions-Policy 响应头
  [PASS] [INFO] 已使用 HTTPS
  [PASS] [INFO] 响应未设置 Cookie
  [PASS] [INFO] 响应未设置 Cookie
  [PASS] [INFO] 响应未设置 Cookie
  [PASS] [INFO] 未观察到 CORS 放行配置
  [PASS] [INFO] Server 响应头存在但未发现版本号
  [PASS] [INFO] 未发现常见技术栈泄露响应头
  [PASS] [INFO] TLS 证书有效且与域名匹配（剩余 54 天）
  [PASS] [INFO] TLS 协议版本为 TLSv1.3
  [FAIL] [LOW] 未发现 security.txt
  [PASS] [INFO] 未提供 robots.txt

汇总: 未通过 7 项（HIGH 0 / MEDIUM 3 / LOW 4），通过 10 项，共 17 项
评分: 67 / 100（等级 D） —— 仅基于未通过项扣分，供参考
```

> 实际结果会随时间、CDN 缓存和目标配置变化；证书剩余天数尤其如此。

### 示例报告

- [HTML 报告](docs/sample-report.html)（自包含单文件，可离线打开、可打印）
- [Markdown 报告](docs/sample-report.md)
- [JSON 报告](docs/sample-report.json)

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `url` | 目标地址，可省略 `http(s)://`，默认补全为 `https://` |
| `--timeout FLOAT` | 请求 / TLS / 公开文件检查的超时时间（秒），默认 10 |
| `--format {text,json,markdown,html}` | 报告格式，默认 `text` |
| `-o, --output FILE` | 把报告写入文件；不指定则输出到终端 |
| `-v, --verbose` | `text` 格式下输出证据、说明、修复建议和响应头（`Set-Cookie` 隐藏） |
| `--insecure` | 忽略 requests 的 HTTPS 证书校验错误继续扫描；WebLens 自己的 TLS 检查仍然校验证书 |
| `--version` | 显示版本 |

## 评分规则

评分是一个**透明的启发式参考**，不是安全认证：

- 从 100 分开始，每个**未通过**的检查项扣分：`HIGH` 扣 15 分、`MEDIUM` 扣 7 分、`LOW` 扣 3 分，最低 0 分；
- 90–100 分为 A，80–89 为 B，70–79 为 C，60–69 为 D，低于 60 为 F；
- 通过的检查不扣分；一个检查器产生多条问题（例如多个 Cookie）时，每条都按自身级别扣分。

## JSON 报告结构

```json
{
  "tool": { "name": "WebLens", "version": "0.1.0" },
  "target": {
    "requested_url": "https://example.com",
    "final_url": "https://example.com/",
    "status_code": 200
  },
  "scanned_at": "2026-12-30T16:07:50+00:00",
  "summary": {
    "total": 17,
    "passed": 10,
    "failed": 7,
    "failed_by_severity": { "high": 0, "medium": 3, "low": 4 },
    "score": 67,
    "grade": "D"
  },
  "findings": [
    {
      "check_id": "header.hsts",
      "title": "缺少 Strict-Transport-Security (HSTS) 响应头",
      "severity": "medium",
      "passed": false,
      "evidence": "响应头中未出现 Strict-Transport-Security",
      "description": "...",
      "remediation": "..."
    }
  ]
}
```

- `scanned_at` 使用 UTC 的 ISO 8601 时间；
- JSON 不包含原始响应头，避免泄露 Cookie 等敏感值；
- `summary.failed_by_severity` 只统计未通过项。

## 本地演示靶场

仓库自带一个故意不安全的本地 HTTP 靶场，适合演示和端到端测试：

```powershell
# 终端 1
python lab/server.py

# 终端 2
weblens http://127.0.0.1:8000/
```

靶场会触发缺失安全头、未使用 HTTPS、Cookie 缺少全部三个标志、CORS 危险组合、Server / `X-Powered-By` 信息泄露、`robots.txt` 敏感路径等问题，同时提供一个内容有效的 `security.txt`。靶场只有 HTTP，不执行任何真实攻击。

## 架构

```mermaid
flowchart LR
    CLI[cli.py<br/>参数解析 / 输出] -->|requests.get| Target[(目标站点)]
    CLI --> Scanner[scanner.scan]
    Scanner --> Registry[checks.CHECKS<br/>13 个响应检查器]
    Scanner --> TLS[checks.tls<br/>TLS 握手与证书]
    Scanner --> Pub[checks.public_files<br/>security.txt / robots.txt]
    Registry --> Findings[list of Finding]
    TLS --> Findings
    Pub --> Findings
    Findings --> Report[report.build_report<br/>统计 / 评分 / JSON / Markdown]
    Report --> HTML[html_report.render_html]
    Report --> CLI
```

更详细的模块职责、数据流与扩展方式见 [docs/architecture.md](docs/architecture.md)；每一块代码的原理与算法细节见 [docs/CODE_PRINCIPLES.md](docs/CODE_PRINCIPLES.md)。

```text
weblens/
├── weblens/
│   ├── cli.py            # 命令行入口与报告写出
│   ├── scanner.py        # 扫描编排
│   ├── models.py         # Finding / Severity 数据模型
│   ├── report.py         # 文本 / JSON / Markdown / 评分
│   ├── html_report.py    # 自包含 HTML 报告
│   └── checks/
│       ├── headers.py    # 6 个 HTTP 安全头检查
│       ├── cookies.py    # Secure / HttpOnly / SameSite
│       ├── transport.py  # HTTPS 强制与重定向
│       ├── tls.py        # TLS 证书与协议
│       ├── cors.py       # CORS 被动观察
│       ├── disclosure.py # 信息泄露
│       └── public_files.py # security.txt / robots.txt
├── lab/server.py         # 本地演示靶场
├── tests/                # 78 个测试
├── docs/                 # 架构、原理、示例报告、复盘、面试材料
├── pyproject.toml        # 打包与工具配置
└── .github/workflows/ci.yml
```

## 安全边界与已知限制

- **仅限授权目标**：只扫描你自己拥有或已获得明确书面授权的系统。
- **低影响**：除目标页面外，最多额外发起一次 TLS 握手（HTTPS）和两个同源公开文件 GET 请求（`security.txt`、`robots.txt`）；不做目录爆破、注入、绕过或暴力破解。
- **不是完整渗透测试**：结果只覆盖公开的配置基线，不能证明站点安全或存在漏洞。
- **部分检查只看“有没有”**：CSP、Permissions-Policy 只检查是否存在；Referrer-Policy 做常见取值校验；CORS 只观察响应头，不主动发送 `Origin` 探测请求。
- **Cookie 的 `HttpOnly` 需要结合语境**：前端 JavaScript 需要读取的 Cookie 不加 `HttpOnly` 可能是正常设计，因此此项为 LOW 提醒而非结论。
- **`security.txt` 是可选最佳实践**：缺失会记为 LOW，但不代表站点不安全。
- **评分是启发式**：不同环境、不同业务对风险的容忍度不同，请结合人工复核。
- **TLS 证书测试**：默认严格校验证书；证书异常时可使用 `--insecure` 继续扫描，WebLens 的 TLS 检查仍会报告证书验证失败。

## 开发

```powershell
# 运行全部测试（单元 + CLI + 本地靶场端到端）
python -m pytest

# 代码检查
ruff check .
```

CI 配置在 [.github/workflows/ci.yml](.github/workflows/ci.yml)，推送到 GitHub 后会在 Python 3.10 / 3.11 / 3.12 上自动运行 pytest 与 Ruff。

## 文档

- [架构说明](docs/architecture.md)
- [代码原理与算法细节](docs/CODE_PRINCIPLES.md)
- [项目复盘文章（草稿）](docs/PROJECT_STORY.md)
- [简历写法与面试题](docs/RESUME_AND_INTERVIEW.md)
- [学习路线记录](ROADMAP.md)
- [更新日志](CHANGELOG.md)

## 许可证

[MIT License](LICENSE)

## 免责声明

WebLens 仅用于合法的安全教育和已获授权的安全评估。使用者应自行确保对目标拥有授权，并遵守当地法律法规。作者不对任何未经授权的使用或由此造成的损失承担责任。
