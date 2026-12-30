# WebLens 架构说明

## 1. 设计目标

WebLens 的目标不是做一个“什么都能打”的漏洞扫描器，而是一个**边界清晰、证据充分、便于扩展**的被动式 Web 安全配置检查工具：

- 只发少量只读请求：目标页面、同源的 `/.well-known/security.txt` 和 `/robots.txt`，以及一次 TLS 握手；
- 所有结论都是 `Finding` 对象：**检查编号、标题、严重级别、是否通过、证据、说明、修复建议**；
- 默认安全：严格校验证书、隐藏 Cookie 值、JSON 不保存原始响应头；
- 检查逻辑与网络访问分离，方便单元测试；
- 输出同时面向人和机器：终端、JSON、Markdown、HTML。

## 2. 目录结构

```text
weblens/
├── weblens/
│   ├── __init__.py          # 版本号、默认 User-Agent
│   ├── __main__.py          # python -m weblens
│   ├── cli.py               # 参数解析、请求、报告写出、控制台编码
│   ├── scanner.py           # 扫描编排：响应检查 + TLS + 公开文件
│   ├── models.py            # Severity / Finding
│   ├── report.py            # 汇总、评分、文本 / JSON / Markdown
│   ├── html_report.py       # HTML 报告模板与转义
│   └── checks/
│       ├── base.py          # Check 类型别名
│       ├── headers.py       # 6 个 HTTP 安全响应头检查
│       ├── cookies.py       # Cookie 三标志检查
│       ├── transport.py     # HTTPS 强制与重定向
│       ├── tls.py           # TLS 证书与协议
│       ├── cors.py          # CORS 被动观察
│       ├── disclosure.py    # Server / 技术栈响应头
│       ├── public_files.py  # security.txt / robots.txt
│       └── __init__.py      # CHECKS 注册表
├── lab/server.py            # 本地演示靶场
├── tests/                   # 78 个测试
├── docs/                    # 文档与示例报告
├── pyproject.toml
├── requirements.txt / requirements-dev.txt
├── .github/workflows/ci.yml
├── LICENSE
└── CHANGELOG.md
```

## 3. 一次扫描的完整流程

```mermaid
flowchart TD
    A[命令行参数] --> B[normalize_url]
    B --> C[fetch: requests.get]
    C --> D[scanner.scan response]
    D --> E[run_checks: 13 个响应检查器]
    D --> F{最终 URL 是 HTTPS?}
    F -- 是 --> G[check_tls: 额外 TLS 握手]
    F -- 否 --> H[跳过 TLS]
    D --> I[check_public_files: 同源 2 个 GET]
    E --> J[list of Finding]
    G --> J
    I --> J
    J --> K[build_report: 汇总 / 评分 / 转 dict]
    K --> L{--format}
    L --> M[render_text]
    L --> N[render_json]
    L --> O[render_markdown]
    L --> P[render_html]
    M --> Q[终端或 --output 文件]
    N --> Q
    O --> Q
    P --> Q
```

### 3.1 抓取目标页面

`cli.fetch()` 使用 `requests.get(url, headers=USER_AGENT, timeout=..., allow_redirects=True, verify=...)`：

- 只读 GET，不发送任何攻击载荷；
- 自动跟随 301/302 重定向，最终响应保存在 `response`；
- 默认 `verify=True`，使用系统信任库校验证书；
- 证书校验失败时打印提示，建议在已获授权时使用 `--insecure`；TLS 检查仍然会校验证书；
- `--insecure` 时关闭 `urllib3` 的证书警告，避免污染输出。

### 3.2 响应检查器

`scanner.run_checks(response)` 遍历注册表 `CHECKS` 中的 13 个检查函数。每个函数只接收 `requests.Response`，返回 `list[Finding]`，**不会发起新请求**。

| 模块 | check_id | 说明 |
| --- | --- | --- |
| `headers.py` | `header.hsts` | HSTS 存在性与 `max-age` |
| | `header.csp` | CSP 存在性 |
| | `header.x_content_type_options` | 是否为 `nosniff` |
| | `header.x_frame_options` | X-Frame-Options 或 CSP `frame-ancestors` |
| | `header.referrer_policy` | 取值是否安全 |
| | `header.permissions_policy` | 是否存在 |
| `transport.py` | `transport.https` | 最终是否 HTTPS、是否 HTTP→HTTPS |
| `cookies.py` | `cookie.secure` | 每条 Cookie 是否有 Secure |
| | `cookie.httponly` | 每条 Cookie 是否有 HttpOnly |
| | `cookie.samesite` | 每条 Cookie 是否显式设置有效 SameSite |
| `cors.py` | `cors.policy` | ACAO / ACAC 的被动观察 |
| `disclosure.py` | `info.server` | Server 是否暴露版本号 |
| | `info.tech_stack` | X-Powered-By 等技术栈响应头 |

> 一个检查函数可以返回零条、一条或多条 `Finding`。例如 `check_tech_stack_headers` 会为每个泄露头各返回一条；Cookie 检查会为每条有问题的 Cookie 各返回一条。

### 3.3 额外检查（需要网络）

不属于 `CHECKS` 注册表、由 `scanner.scan()` 追加：

- **TLS 检查**（仅最终 URL 为 HTTPS）：`check_tls(url, timeout)` 单独建立一次 TLS 握手，调用 `evaluate_tls()` 产出 1–2 条 Finding；
- **公开文件检查**：`check_public_files(url, timeout, verify)` 用同一个 `requests.Session` 顺序请求：
  - `/.well-known/security.txt`；
  - `/robots.txt`；
  - 每个文件最多读取 128 KB。

之所以不把它们放进 `CHECKS`：`CHECKS` 的约定是“纯响应检查”，这能让大部分测试无需联网；TLS 和公开文件需要额外 I/O，单独编排更清晰。

### 3.4 报告生成

`report.build_report(requested_url, response, findings)` 输出普通字典：

```text
{
  tool, target, scanned_at,
  summary: {total, passed, failed, failed_by_severity, score, grade},
  findings: [finding_to_dict(...), ...]
}
```

报告**不保存原始响应头**。渲染函数：

- `render_text`：终端简洁输出；`--verbose` 增加证据、说明、建议、响应头（`Set-Cookie` 整行隐藏）；
- `render_json`：`json.dumps(..., ensure_ascii=False, indent=2)`；
- `render_markdown`：适合粘贴到 GitHub / 文档，所有外部文本做 Markdown/HTML 转义；
- `render_html`：自包含单文件 HTML（内联 CSS，无外部资源，无 JavaScript），所有外部文本经 `html.escape()`。

### 3.5 写出

`cli.main()` 根据 `--format` 选择渲染函数：

- 未指定 `--output`：打印到标准输出；
- 指定 `--output`：自动创建父目录，以 UTF-8 写入文件，并打印“报告已写入：路径”；
- 写入失败返回退出码 2。

退出码约定：`0` 成功；`2` 地址无效、请求失败、证书校验失败或报告写入失败。

## 4. 核心数据模型

```python
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    severity: Severity
    passed: bool = False
    evidence: str = ""
    description: str = ""
    remediation: str = ""
```

- `frozen=True` 让结果不可变，避免在检查器、汇总、渲染之间被意外修改；
- `Severity` 继承 `str`，可以直接 JSON 序列化；
- 通过项使用 `passed=True`、`severity=INFO`；未通过项的级别为 HIGH / MEDIUM / LOW；
- `check_id` 稳定且语义化，便于后续接入其他工具或做规则过滤。

## 5. 检查器注册表与扩展方式

添加一个**纯响应检查**只需要三步：

1. 在 `weblens/checks/` 写函数：

   ```python
   def check_example(response: requests.Response) -> list[Finding]:
       value = response.headers.get("X-Example")
       if value is None:
           return [Finding(check_id="header.example", title="缺少 X-Example",
                           severity=Severity.LOW, evidence="响应头中未出现 X-Example")]
       return [Finding(check_id="header.example", title="已设置 X-Example",
                       severity=Severity.INFO, passed=True, evidence=f"X-Example: {value}")]
   ```

2. 在 `weblens/checks/__init__.py` 导入并加入 `CHECKS` 列表；
3. 在 `tests/` 添加缺失 / 存在两种情况的测试，并运行 `python -m pytest`。

添加需要额外网络 I/O 的检查：在 `scanner.scan()` 中显式调用，并保证超时、限额、异常处理、可测试（把纯判断逻辑与请求分离）。

## 6. CLI 参数一览

| 参数 | 行为 |
| --- | --- |
| `url` | 目标地址；没有 `http(s)://` 时补全为 `https://` |
| `--timeout` | 传给页面请求、TLS 握手和公开文件请求 |
| `--format` | `text` / `json` / `markdown` / `html` |
| `-o, --output` | 写入文件；自动创建父目录 |
| `-v, --verbose` | 仅 text 格式有效 |
| `--insecure` | 关闭 requests 的证书校验；WebLens TLS 检查仍严格校验 |
| `--version` | 版本号 |

## 7. 测试分层

| 层级 | 文件 | 特点 |
| --- | --- | --- |
| 纯逻辑 / 响应检查 | `test_hsts.py`、`test_header_checks.py`、`test_cookies.py`、`test_transport.py`、`test_tls.py`、`test_disclosure.py`、`test_public_files.py`、`test_cors.py` | 用假 `requests.Response`，不联网 |
| 预览与渲染 | `test_report.py`、`test_html_report.py` | JSON / Markdown / HTML / 评分 |
| CLI | `test_cli.py` | monkeypatch 网络与扫描，检查参数、输出、退出码、文件写入 |
| 编排 | `test_scanner.py` | 验证 HTTPS/HTTP 目标下 TLS 与公开文件检查的组合 |
| 端到端 | `test_e2e_lab.py` | 启动真实本地 HTTP 靶场，跑完整 CLI，检查 JSON 与 HTML 输出 |

CI 在 Python 3.10 / 3.11 / 3.12 三个版本上运行 `ruff check .` 和 `python -m pytest`。

## 8. 已知边界与设计取舍

- **异步/并发**：当前是顺序执行、单一目标；17 类检查耗时主要是网络 RTT，适合轻量 CLI。并发会引入会话共享、限速和退出码处理等复杂度，v0.1 有意不做。
- **CSP 策略强弱**：只判断是否存在，不解析完整策略；避免在缺少业务上下文时产生大量误报。
- **CORS 不做主动探测**：不发送自定义 `Origin`，因此只能发现明显问题（`*` + 凭据、`null`、无效值等），不能证明是否存在“任意来源反射 + 凭据”的漏洞。
- **Cookie 的 HttpOnly**：无法判断 Cookie 用途，因此只给 LOW 提示，修复建议包含“如果不需要被 JavaScript 读取”。
- **TLS 错误区分有限**：证书验证失败时 TLS 握手中断，拿不到证书详情，因此合并报告为“TLS 证书验证失败”，并在证据中保留底层 `verify_message`。
- **robots.txt 关键词匹配**：使用保守的敏感词正则，可能有个别误报或漏报；定位为“线索”，不是结论。
- **评分**：按未通过项扣分的启发式，不能替代人工评估，也不适合跨组织比较。
