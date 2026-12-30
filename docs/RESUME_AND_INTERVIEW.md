# WebLens 简历写法与面试材料

> 使用前请确保你能解释项目中的每个核心设计和主要代码；面试官很可能会追问具体实现。

## 1. 简历项目描述

### 短版（2 条 bullet）

- **WebLens — 被动式 Web 安全配置扫描器（个人项目）**  
  使用 Python（requests / ssl / socket）实现 17 类配置检查：HTTP 安全响应头、Cookie 三标志、HTTPS 强制、TLS 证书与协议、CORS 被动观察、信息泄露、`security.txt` / `robots.txt`；输出终端 / JSON / Markdown / HTML 报告，并基于未通过项严重级别提供 100 分制评分。
- 设计 `Finding` 统一数据模型与检查器注册表，使用 pytest 编写 78 个测试（含本地靶场端到端测试），使用 Ruff 与 GitHub Actions CI 在 Python 3.10–3.12 上做质量保障；对 Cookie 值脱敏、不保存原始响应头，HTML 报告对动态内容做转义。

### 长版（4 条 bullet）

- 独立设计并开发被动式 Web 安全配置扫描器 WebLens，覆盖 HTTP 安全响应头、HTTPS/TLS、Cookie、CORS、信息泄露与公开文件等 17 类检查，定位为低影响、只读的安全基线评估工具。
- 建立 `Finding` 数据模型（检查编号、级别、证据、说明、修复建议）和检查器注册表，11 个响应头 / Cookie / CORS / HTTPS 检查器和 2 个信息泄露检查器可扩展注册，额外检查与网络 I/O 分离，便于测试与维护。
- 设计终端 / JSON / Markdown / HTML 四种报告与透明评分规则；实现 Cookie 值脱敏、原始响应头不入报告、HTML 转义等安全输出策略。
- 使用 pytest 构建 78 个测试（单元、CLI monkeypatch、本地 HTTP 靶场端到端），配置 Ruff 与 GitHub Actions 矩阵 CI，提供本地靶场、示例报告与完整文档。

### 简历技能关键词

`Python`、`requests`、`ssl`、`HTTP`、`TLS`、`Web 安全`、`安全配置基线`、`被动扫描`、`Cookie 安全`、`CORS`、`pytest`、`Ruff`、`GitHub Actions`、`CI/CD`、`技术文档`

## 2. 一分钟项目讲述（STAR）

- **Situation**：很多 Web 站点的风险来自配置疏忽，例如缺少 HSTS/CSP、Cookie 标志不全、TLS 证书过期。这些问题不需要攻击载荷就能发现。
- **Task**：做一个轻量、低影响、可展示的被动式安全配置扫描器，并完成工程化交付。
- **Action**：
  - 定义 `Finding` 数据模型与检查器注册表；
  - 实现 17 类检查（响应头、HTTPS/TLS、Cookie、CORS、信息泄露、公开文件）；
  - 处理容易误判的点：HSTS 只在 HTTPS 生效、`max-age=0` 表示关闭、`frame-ancestors` 可替代 X-Frame-Options、Cookie `Expires` 中的逗号；
  - 输出终端 / JSON / Markdown / HTML 报告和评分；
  - 用 78 个测试（含本地靶场端到端）与 CI 保障质量。
- **Result**：得到一个可安装、可演示、可扩展的开源安全工具；对被动扫描的边界、误报控制和报告安全有了完整实践。

## 3. 高频面试题与参考回答

### Q1：WebLens 是主动扫描还是被动扫描？

定位是**被动式、低影响**的配置检查。它只请求目标页面、同源 `/.well-known/security.txt` 和 `/robots.txt`，以及做一次 TLS 握手；不发送攻击 payload，不做目录爆破、注入、认证绕过或暴力破解。严格说它有少量固定只读请求，不是零流量，但属于被动/低影响检查，不是漏洞利用工具。

### Q2：为什么用 `requests`，TLS 检查却用 `ssl` + `socket`？

`requests`（底层 urllib3）能方便地处理 HTTP、重定向、Cookie 响应头等；但要读取服务器证书的 `notAfter` / 协议版本，直接用标准库 `ssl` 做一次显式握手更直接，不需要额外依赖。`ssl.create_default_context()` 会加载系统信任库并开启主机名校验。

### Q3：什么是 HSTS？为什么 `max-age=0` 不是“永不过期”？

HSTS 告诉浏览器在一段时间内只通过 HTTPS 访问站点。`max-age=0` 的语义是**关闭 HSTS**（让浏览器清除策略）。浏览器还会忽略通过明文 HTTP 收到的 HSTS 头，所以检查时先确认最终 URL 是 HTTPS。

### Q4：为什么有 `X-Frame-Options` 还要看 CSP？

它们都能防点击劫持，但方式不同：

- `X-Frame-Options: DENY / SAMEORIGIN` 是较早的响应头；
- CSP 的 `frame-ancestors` 是现代推荐方式，可以细化允许嵌入的来源。

检查时优先看 `frame-ancestors`，存在就通过；否则再看 `X-Frame-Options` 是否为合法值。

### Q5：Cookie 的 `HttpOnly` 为什么只给 LOW？

`HttpOnly` 禁止 JavaScript 读取 Cookie。会话 Cookie 通常应该加，但有些 Cookie 就是给前端 JS 用的（界面偏好、某些 CSRF 方案等）。扫描器只看响应头无法知道用途，所以给 LOW 并提示人工确认，而不是直接判漏洞。`Secure`、`SameSite` 同样要结合站点是否全站 HTTPS、是否跨站使用来判断。

### Q6：`SameSite` 有哪些取值？缺失会怎样？

`Strict`、`Lax`、`None`。缺失时现代浏览器通常按 `Lax` 处理；`SameSite=None` 必须配合 `Secure`，否则浏览器会拒绝。WebLens 检查是否缺失、是否在合法集合内，并建议显式声明。

### Q7：为什么报告里看不到 Cookie 的值？

`Set-Cookie` 的值可能是会话令牌；如果写进终端、日志、截图或报告，扫描器自身就会泄露会话。所以证据只保留 Cookie 名和属性，值显示为 `<已隐藏>`；`--verbose` 的原始响应头也会整行隐藏 `Set-Cookie`；JSON 不包含原始响应头。

### Q8：TLS 证书验证失败时，为什么只报“TLS 证书验证失败”而不是剩余天数？

校验失败的握手会直接中断，`getpeercert()` 拿不到可用的证书详情。所以只记录底层 `SSLCertVerificationError.verify_message`（例如 expired / hostname mismatch）并判 HIGH。证书仍有效但临近到期时，握手能成功，就可以算剩余天数并按 14/30 天阈值提醒。

### Q9：`--insecure` 会不会让 TLS 检查失效？

不会。`--insecure` 只关闭 `requests.get` 的证书校验，让其他 HTTP 检查在证书异常时还能执行；WebLens 的 TLS 检查仍然使用 `create_default_context()` 严格校验，并会报告证书验证失败（HIGH）。默认不加 `--insecure` 时，证书异常会让页面抓取直接失败并提示用户。

### Q10：CORS 的被动观察能发现什么？不能发现什么？

能发现：`Access-Control-Allow-Origin: *` 同时 `Access-Control-Allow-Credentials: true`（配置冲突）、`ACAO: null`、多来源并列或格式非法等明显问题。

不能发现：服务器是否反射任意 `Origin`、是否信任了不可信来源——要验证这些需要发送自定义 `Origin` 的主动请求，本项目有意不做，以免越过“被动观察”的边界。

### Q11：评分是怎么设计的？有什么问题？

从 100 分起，每个未通过项按严重级别扣分：HIGH 15、MEDIUM 7、LOW 3，最低 0 分；90+ A，80+ B，70+ C，60+ D，其余 F。问题是权重是主观的、不同数量检查之间不完全可比、可能被低危项数量影响。所以我把它定位为“快速参考的启发式”，并在文档中明确它不能替代人工评估。

### Q12：为什么 JSON 报告不包含原始响应头？

一是避免敏感信息（如 `Set-Cookie`）写入文件；二是报告结构更稳定，聚焦于标准化后的 `findings`。原始响应头只作为 `--verbose` 终端调试信息展示，且隐藏 `Set-Cookie`。

### Q13：你是如何做测试的？78 个测试都测了什么？

分四层：

1. **纯逻辑 / 响应检查**：构造假 `requests.Response` 与不同响应头，测每条分支；
2. **报告与渲染**：评分、JSON、Markdown、HTML 转义；
3. **CLI**：monkeypatch `fetch` 与 `scan`，测输出格式、退出码、文件写入、`--insecure` 传参；
4. **端到端**：启动本地 HTTP 靶场，真实跑 `cli.main()`，检查 JSON/HTML 输出、Cookie 值未泄露。

TLS 用固定 `now` 测到期阈值；本地靶场覆盖大部分检查。

### Q14：报告里的 HTML 为什么要做转义？

响应头、标题等可能包含 `<script>`、`<img onerror=...>` 之类内容，如果直接拼进 HTML，打开报告时可能执行恶意脚本（报告本身变成 XSS 载体）。HTML 渲染对所有动态文本都用 `html.escape(..., quote=True)`。Markdown 也做类似转义，避免破坏结构或注入 HTML。

### Q15：如何扩展一个新的检查？

如果是纯响应检查：

1. 在 `checks/` 写 `check_xxx(response) -> list[Finding]`；
2. 在 `checks/__init__.py` 的 `CHECKS` 注册；
3. 补单元测试。

如果要额外网络请求：单独模块实现并处理超时、限额、异常；在 `scanner.scan()` 追加；用 `verify` 等参数和主请求保持一致；再加端到端测试。

### Q16：为什么不用线程/异步并发？

v0.1 定位是单目标轻量 CLI，主要耗时是少量网络 RTT。并发会引入会话共享、限速、取消、退出码和测试复杂度。对于多目标或大规模扫描，后续可以加任务队列、速率限制与并发。面试时可以进一步讲 `concurrent.futures` / `asyncio` + `httpx` 的取舍。

### Q17：这个项目和 OWASP ZAP / Nuclei 有什么区别？

它们是成熟的综合安全平台/引擎，WebLens 是一个**面向学习和轻量配置基线**的小工具：范围小、零额外依赖（除 requests）、报告可读、代码量小便于阅读和扩展。它不试图替代专业扫描器，也不做主动漏洞利用。

### Q18：扫描器容易有哪些误报？

- `HttpOnly`：JS 需要的 Cookie 不加是正常的；
- CSP 存在但策略很弱时仍会通过（漏报）；
- `robots.txt` 关键词可能误匹配无关路径；
- 缺少 `Permissions-Policy` / `security.txt` 是加固建议，不一定是漏洞；
- CORS 具体来源虽通过但无法判断来源是否可信。

好的安全工具要写清边界，并把“线索”和“结论”区分开。

### Q19：你如何保证工具本身不越界？

- 只对命令行给定的单个目标扫描；
- 仅请求固定路径，不做爬虫/目录枚举；
- 受 `--timeout` 控制；
- 不做攻击载荷或绕过；
- README 与 `--help` 明确只限授权目标；
- `--insecure` 只影响证书校验，且文档说明风险。

### Q20：如果让你继续改进，你会先做什么？

- 异步/限速与多目标任务队列；
- CSP 策略分级评估（`unsafe-inline`、通配符、`object-src` 等）；
- 可选、默认关闭的主动 CORS 探测；
- SARIF 输出接入 CI 安全网关；
- 更完善的 `robots.txt` / `security.txt` 解析与国际化；
- 更多被动信息泄露检查（例如 source map、错误页指纹）。

## 4. 面试前自测清单

- [ ] 能不看稿画出 CLI → scanner → checks → report 的数据流
- [ ] 能解释 `Finding` 每个字段的用途和 `passed` / `severity` 的关系
- [ ] 能说清 HSTS 的三个判断层（HTTPS、存在性、max-age）
- [ ] 能说清 X-Frame-Options 与 `frame-ancestors` 的关系
- [ ] 能解释为什么 Set-Cookie 不能按逗号拆
- [ ] 能解释 Cookie 脱敏与 HTML 转义的必要性
- [ ] 能讲清 TLS 握手如何验证证书、`--insecure` 的范围
- [ ] 能说出评分的公式、边界和局限
- [ ] 能列举至少 3 个误报场景
- [ ] 能现场写出一个最小 `check_xxx` 函数
