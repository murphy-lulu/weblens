# WebLens 代码原理与算法细节

本文解释 `weblens/` 中每一块代码的设计思路、关键算法和边界处理。读完后再看源码会更容易。

## 1. 总体设计原则

1. **结果统一建模**：所有检查最终都变成 `Finding`。这样报告、评分、输出格式不需要关心某个检查具体做了什么。
2. **检查逻辑纯函数化**：`check_xxx(response)` 只读取响应头或 URL，不产生副作用，方便用假 `Response` 做单元测试。
3. **网络 I/O 集中管理**：页面抓取在 `cli.fetch`；额外 TLS 握手在 `checks.tls`；同源公开文件在 `checks.public_files`。每处都有超时、异常处理或大小限制。
4. **结论必须有证据，修复必须有建议**：每条未通过项都带 `evidence`、`description`、`remediation`。
5. **默认安全**：严格校验证书；不输出 Cookie 值；报告不保存原始响应头；HTML 对所有外部文本做转义。
6. **诚实表达边界**：不确定的地方写进说明（例如 HttpOnly 需要人工确认、CSP 只检查存在性、评分只是启发式）。

## 2. 数据模型：models.py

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

- `frozen=True`：`Finding` 创建后不可修改，避免在检查器 → 汇总 → 渲染的过程中被意外改动。
- `Severity` 继承 `str`：既能当枚举用，也能直接进 JSON。
- `passed=True` 的项 `severity` 固定为 `INFO`；未通过的项使用 `LOW / MEDIUM / HIGH`。当前不存在“未通过但级别是 INFO”的情况，避免汇总数字对不上。
- `check_id` 用点分命名（如 `header.hsts`、`cookie.secure`、`pubfile.security_txt`），方便过滤和后续接入其他系统。

## 3. 响应头检查（checks/headers.py）

### 3.1 HSTS：`check_hsts`

1. **先看最终 URL 是否 HTTPS**。浏览器会忽略通过明文 HTTP 收到的 HSTS 头，所以不是 HTTPS 时直接返回未通过（MEDIUM）：`站点未通过 HTTPS 提供服务，HSTS 不生效`。
2. 头不存在 → 未通过 MEDIUM，建议设置 `max-age`。
3. 用正则提取 `max-age`：

   ```python
   re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", value, re.IGNORECASE)
   ```

   要求出现在开头或分号之后，避免把其他指令里的数字误认为 `max-age`。
4. `max-age` 缺失 / 格式不对 / `<= 0` → 未通过 MEDIUM。`max-age=0` 的语义是**关闭 HSTS**，不是“永不过期”。
5. 否则通过（INFO），说明中给出浏览器将在多少秒内只走 HTTPS。

边界：这里不检查 `includeSubDomains` / `preload` 是否设置，因为它们是增强项，缺失不应直接判失败；建议文本中提醒了启用 `includeSubDomains` 前要确认所有子域支持 HTTPS。

### 3.2 CSP：`check_csp`

- 只检查 `Content-Security-Policy` 是否存在且非空（空值也判失败，MEDIUM）。
- **有意不判断策略强弱**：`default-src 'self'` 和 `default-src * 'unsafe-inline'` 都会通过。CSP 是否合理需要结合页面实际资源来源，静态扫描很难不误报。通过项的说明里明确写了“当前只检查是否配置”。

### 3.3 X-Content-Type-Options：`check_x_content_type_options`

- 缺失 → LOW；
- 存在但 `value.strip().lower() != "nosniff"` → LOW；
- 正确设置 → 通过。

### 3.4 防点击劫持：`check_x_frame_options`

优先看 CSP 是否包含带取值的 `frame-ancestors`：

```python
re.search(r"(?:^|;)\s*frame-ancestors\b\s*([^;]*)", csp_value, re.IGNORECASE)
```

- 匹配且组内非空 → 通过；证据同时带上 CSP 与 X-Frame-Options（若存在）。
- 否则看 `X-Frame-Options`：
  - 缺失 → 未通过 MEDIUM；
  - 值为 `DENY` / `SAMEORIGIN`（大小写不敏感）→ 通过；
  - 其他值（例如已废弃的 `ALLOW-FROM`）→ 未通过 LOW。

为什么这样设计：现代浏览器优先采用 `frame-ancestors`，所以只发 CSP 也是合格的防护；反过来只发 `X-Frame-Options` 也仍然有效。两者都有时走 CSP 分支，因此输出标题会写“CSP frame-ancestors”（例如 GitHub）。

### 3.5 Referrer-Policy：`check_referrer_policy`

- 常见合法取值集合：`no-referrer`、`no-referrer-when-downgrade`、`origin`、`origin-when-cross-origin`、`same-origin`、`strict-origin`、`strict-origin-when-cross-origin`；
- `unsafe-url` 已知不安全；
- 头的值可以是逗号分隔的候选列表，**浏览器采用最后一个认识的取值**，所以代码从右往左找第一个可识别 token；
- 缺失、最后一个可识别值是 `unsafe-url`、或者完全无法识别 → 未通过 LOW；否则通过（描述中给出当前生效策略）。

### 3.6 Permissions-Policy：`check_permissions_policy`

- 只检查头是否存在且非空；
- 缺失 → LOW，说明它只是缺少一层最小权限加固，不是直接漏洞；
- 通过项也注明“具体策略是否合理需结合业务评估”。

## 4. Cookie 检查（checks/cookies.py）

### 4.1 取出每条 Set-Cookie

`response.headers` 可能把多条 `Set-Cookie` 合并，且 `Expires` 里带逗号，不能简单按逗号拆分。代码优先：

```python
response.raw.headers.getlist("Set-Cookie")
```

如果拿不到（例如测试里的假响应），退回 `response.headers.get("Set-Cookie")`。

### 4.2 解析与脱敏

每条头按 `;` 拆分：

- 第一段 `name=value` 只取 `name`；
- 后面的无等号段视为标志（`Secure`、`HttpOnly` 等，统一转小写存进 `flags`）；
- 有等号且 key 是 `SameSite` 时记录值；
- `attributes` 保存第一段之后的所有属性文本，用于证据展示。

`CookieInfo.evidence` 永远输出：

```text
Set-Cookie: <name>=<已隐藏>；属性: Path=/; HttpOnly; Secure; SameSite=Lax
```

**Cookie 的实际值从不进入 Finding、JSON、Markdown 或 HTML**，避免扫描报告自身变成会话泄露渠道。

### 4.3 三个检查函数

- `check_cookie_secure`：每条缺少 `secure` 的 Cookie 产生一条 LOW；全部通过则只返回一条汇总通过项；没有 Cookie 也返回一条通过项“响应未设置 Cookie”。
- `check_cookie_httponly`：逻辑同上。说明中写明“如果该 Cookie 不需要被前端 JavaScript 读取”，因为前端要读的 Cookie 故意不加 HttpOnly 是正常设计。
- `check_cookie_samesite`：缺失 → LOW；值不在 `lax / strict / none`（不区分大小写）→ LOW；全部有效 → 汇总通过。“SameSite=None 必须同时有 Secure”由 Secure 检查负责指出缺失；SameSite 检查的修复建议里也写了这一点。

## 5. HTTPS 检查（checks/transport.py）

- 用 `urllib.parse.urlsplit(url).scheme.lower()` 取协议；
- `initial_url = response.history[0].url if response.history else response.url`，`final_url = response.url`；
- 最终协议不是 `https` → 未通过 HIGH（包括 HTTPS 被降级到 HTTP 的情况）；
- 初始 HTTP、最终 HTTPS → 通过，证据是重定向链，格式为 `旧 URL --301--> 新 URL`；
- 初始 HTTPS、最终 HTTPS → 通过。

注意：`check_https` 只看最终结果和初始协议；它不会断言重定向中途有没有短暂经过 HTTP。

## 6. CORS 被动观察（checks/cors.py）

只读响应头，**不发送 `Origin` 探测请求**。分支：

| 条件 | 结果 |
| --- | --- |
| 无 `Access-Control-Allow-Origin` | 通过（INFO） |
| ACAO 为 `*` 且 ACAC 为 `true`（大小写不敏感） | 未通过 MEDIUM |
| ACAO 为 `*`、无凭据 | 通过（说明提醒公开数据的风险） |
| ACAO 为 `null` | 未通过 LOW |
| ACAO 含逗号或空格、不是 http(s) 开头 | 未通过 LOW（无效值） |
| ACAO 是具体来源 | 通过，但标题提示“需人工确认” |

因为不主动探测，这个检查**不能**确认“服务器是否反射任意 Origin”。报告明确写“被动观察”。

## 7. 信息泄露（checks/disclosure.py）

- `VERSION_RE = re.compile(r"/\d+(?:\.\d+)*|\b\d+\.\d+\b")`，匹配 `/1.24.0`、`/2`、`1.24` 这类版本号；
- `Server` 缺失 → 通过；有值且匹配版本号 → 未通过 LOW（如 `nginx/1.24.0`）；有值但没有版本号（如 `cloudflare`、`github.com`）→ 通过但保留证据；
- 技术栈头：`X-Powered-By`、`X-AspNet-Version`、`X-AspNetMvc-Version`、`X-Generator`。每个出现都产生一条 LOW；一个都没有则返回一条通过。

## 8. TLS 检查（checks/tls.py）

### 8.1 获取证书信息

```python
context = ssl.create_default_context()
with socket.create_connection((host, port), timeout=timeout) as sock:
    with context.wrap_socket(sock, server_hostname=host) as tls_sock:
        certificate = tls_sock.getpeercert()
        tls_version = tls_sock.version()
```

- `create_default_context()` 加载系统信任库，默认开启证书链与主机名校验；
- `server_hostname=host` 同时用于 SNI 和证书主机名匹配；
- `getpeercert()` 返回解析后的证书字典（含 `notAfter`）；
- `version()` 返回协商出的协议，如 `TLSv1.3`；
- 异常分类：
  - `ssl.SSLCertVerificationError` → 记录 `verify_message`（过期、域名不匹配、链不受信任等）；
  - 其他 `ssl.SSLError` / `OSError` → 记录连接错误；
- 由于验证失败时握手直接中断，拿不到证书详情，所以失败时只报告一个 HIGH：“TLS 证书验证失败”，证据保留底层英文 `verify_message`。

### 8.2 判定逻辑

- 有证书验证错误 → HIGH；
- 有连接错误 → LOW（无法完成检查，提示人工复核）；
- 解析 `notAfter` 为 UTC `datetime`，计算：

  ```python
  days_left = int((not_after - current).total_seconds() // 86400)
  ```

  - `< 0` → HIGH（已过期）
  - `<= 14` → MEDIUM（即将过期）
  - `<= 30` → LOW
  - `> 30` → 通过（证据给出到期时间和剩余天数）
- 协议版本属于 `{TLSv1.2, TLSv1.3}` → 通过；否则 → HIGH（禁用旧协议的建议）。
- `check_tls(url, timeout)` 只在 `https://` 时执行；`scanner.scan` 也先判断一次，避免 HTTP 目标浪费时间。

### 8.3 `--insecure` 的关系

`--insecure` 只关掉 `requests.get(..., verify=False)` 的证书校验，目的是让 HTTP 页面检查能在证书异常时继续。WebLens 自己的 TLS 检查始终用 `create_default_context()`，所以仍然会如实报告证书验证失败。默认不加 `--insecure` 时，证书异常会在 `cli.fetch` 阶段被捕获，并提示可用该开关重试。

## 9. 公开文件检查（checks/public_files.py）

### 9.1 同源 URL 构造与读取

- `_origin_url(url, path)` 取最终 URL 的 `scheme + netloc`，拼成同源地址；
- `check_public_files` 用一个 `requests.Session` 顺序检查两个文件，`verify` 参数与主请求保持一致；
- `_fetch_text` 使用 `stream=True`，逐块读取，最多保留 **128 KB**，避免站点返回超大文件拖垮内存；UTF-8 解码，非法字节用替换字符。

### 9.2 security.txt（RFC 9116）

- 解析 `Key: Value` 字段（忽略空行、`#` 注释）；
- 200 时校验：
  - 必须有 `Contact`；
  - 必须有且只有一个 `Expires`，能解析为 ISO 8601 / RFC 3339 时间且晚于当前时间；
  - 为了兼容 Python 3.10，`_parse_rfc3339` 手动把结尾的 `Z` / `z` 替换为 `+00:00` 再 `datetime.fromisoformat`；
- 404/410 → 未通过 LOW（建议发布）；其他状态码 → LOW（无法正常获取）；
- 通过项的标题是“已发布有效的 security.txt”，证据包含第一个 Contact 与 Expires。

### 9.3 robots.txt

- 404/410 → 通过（可选文件，不算安全问题）；
- 空文件 → 通过；
- 内容以 `<!doctype html` / `<html` 开头 → 未通过 LOW（常见于 SPA 路由回退，不是真正的 robots.txt）；
- 收集 `Disallow:` 路径，用保守的敏感词正则匹配（admin、backup、config、database、debug、internal、private、secret、staging、token、password、passwd、phpmyadmin、`/db`、`.git`、`.env`、`.svn`、`.htaccess`、`.aws`）；
- 命中 → 未通过 LOW，证据最多展示 6 条路径（再多用“等共 N 条”概括）；
- 否则通过。

## 10. 扫描编排（scanner.py）

```python
def run_checks(response):
    findings = []
    for check in CHECKS:
        findings.extend(check(response))
    return findings

def scan(response, timeout=10.0, verify=True):
    findings = run_checks(response)
    target_url = response.url or ""
    if target_url.lower().startswith("https://"):
        findings.extend(check_tls(target_url, timeout=timeout))
    findings.extend(check_public_files(target_url, timeout=timeout, verify=verify))
    return findings
```

- `CHECKS` 是纯响应检查器列表；
- `scan` 负责追加 TLS 与同源公开文件；
- 额外请求都使用同一个 `timeout` 和 `verify` 语义。

## 11. 报告与评分（report.py）

### 11.1 汇总与评分

```python
SEVERITY_DEDUCTIONS = {Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.LOW: 3}

deduction = sum(SEVERITY_DEDUCTIONS.get(f.severity, 0) for f in findings if not f.passed)
score = max(0, 100 - deduction)
```

- 等级：90+ A，80+ B，70+ C，60+ D，其余 F；
- `summarize()` 返回 `total / passed / failed / failed_by_severity / score / grade`；
- 通过项的 INFO 不参与扣分，也不进 `failed_by_severity`。

### 11.2 `build_report`

- 记录工具名与版本、请求 URL、最终 URL、状态码、UTC 扫描时间；
- `findings` 用 `finding_to_dict` 转成普通字典；
- **不包含原始响应头**。

### 11.3 终端文本

- 默认只输出标题行、级别、汇总和评分；
- `--verbose` 时增加证据（超过 120 字符截断显示）、说明、建议、原始响应头；
- 原始响应头中的 `Set-Cookie` 整行显示为 `<已隐藏>`。

### 11.4 JSON

`json.dumps(report, ensure_ascii=False, indent=2)`：中文不转义、缩进便于人读。

### 11.5 Markdown

- 所有来自目标的文本经 `_md_text` 处理：`&`、`<`、`>` 转成 HTML 实体，Markdown 元字符（反斜杠、反引号、`*`、`_`、`[`、`]`、`|`）加反斜杠，换行折叠为空格，防止标题/证据破坏文档结构或注入 HTML；
- 输出“目标信息 + 评分 + 摘要表 + 未通过项（含证据/说明/建议）+ 通过项列表”。

### 11.6 HTML（html_report.py）

- 手写自包含模板：内联 CSS，无 JavaScript、无外部资源，可直接离线打开或打印成 PDF；
- 所有动态文本（URL、标题、证据、说明、建议）都经 `html.escape(..., quote=True)`，防止响应头内容注入 HTML/脚本；
- 未通过项卡片按严重级别显示不同颜色；通过项用可折叠的 `<details>`；
- 顶部展示分数/等级/统计卡片。

## 12. 命令行入口（cli.py）

流程：解析参数 → `normalize_url` → `fetch` → `scan` → `build_report` → 选择渲染函数 → 写文件或打印。

- `normalize_url`：没有 `://` 时补 `https://`；只接受 http/https；
- `fetch`：只读 GET；`--insecure` 时关闭证书校验并禁用 urllib3 警告；
- 捕获 `requests.exceptions.SSLError` 时给出中文提示和 `--insecure` 用法，返回 2；其他 `RequestException` 也返回 2；
- `console_main()` 先在 Windows 下把 stdout/stderr 重新配置为 UTF-8，再调用 `main()`，因此通过 `pip install` 生成的 `weblens` 命令在管道/重定向中也不容易乱码；
- 输出文件用 UTF-8 写入；父目录自动创建；写入失败返回 2。

## 13. 本地靶场与测试设计

- `lab/server.py` 是一个基于 `http.server.ThreadingHTTPServer` 的本地 HTTP 服务，故意返回缺失安全头、无 HTTPS、不安全 Cookie、危险 CORS、版本泄露、含敏感路径的 robots.txt，以及一个有效的 security.txt；
- 测试分为纯逻辑、CLI（monkeypatch 网络）、编排、端到端（真实启动靶场）四层；
- 单元测试用假 `requests.Response` 构造响应头，速度快、无外部依赖；
- TLS 检查用固定 `now` 测试到期阈值，不依赖真实时间；
- 端到端测试启动靶场后真实执行 `cli.main()`，验证 JSON / HTML 输出、Cookie 值未泄露、公开文件检查生效。

## 14. 如何继续扩展

- 新响应头检查：写 `check_xxx(response)` → 注册到 `CHECKS` → 加测试；
- 新需要网络的检查：单独模块 + 明确超时/限额/异常处理 → 在 `scanner.scan()` 追加；
- 新报告格式：基于 `build_report()` 的字典渲染，注意对所有外部文本转义；
- 未来方向：异步与限速、更多被动检查、CSP 策略分级评估、可选主动 CORS 探测（需明确授权与开关）、报告国际化、接入 SARIF 等。
