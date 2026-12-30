# WebLens 扫描报告

- **目标**: `https://example.com`
- **最终 URL**: `https://example.com/`
- **HTTP 状态码**: 200
- **扫描时间（UTC）**: 2026-12-30T16:07:50.964625+00:00
- **评分**: **67 / 100（等级 D）**

## 摘要

| 指标 | 数量 |
| --- | ---: |
| HIGH | 0 |
| MEDIUM | 3 |
| LOW | 4 |
| 未通过合计 | 7 |
| 通过 | 10 |
| 检查结果总数 | 17 |

> 评分规则：从 100 分起，每个未通过的 HIGH 扣 15 分、MEDIUM 扣 7 分、LOW 扣 3 分，最低 0 分；90+ 为 A，80+ 为 B，70+ 为 C，60+ 为 D，其余为 F。评分只是启发式参考，不能替代人工评估。

## 未通过项（7）

### [MEDIUM] 缺少 Strict-Transport-Security (HSTS) 响应头

- **检查编号**: `header.hsts`
- **证据**: 响应头中未出现 Strict-Transport-Security
- **说明**: HSTS 告诉浏览器在一段时间内只能通过 HTTPS 访问本站，可以降低 HTTPS 被降级为 HTTP 的风险（例如 SSL 剥离攻击）。
- **修复建议**: 在 HTTPS 响应中添加：Strict-Transport-Security: max-age=31536000; includeSubDomains。启用 includeSubDomains 前请确认所有子域都支持 HTTPS；上线初期可以先用较小的 max-age 逐步验证。

### [MEDIUM] 缺少 Content-Security-Policy (CSP) 响应头

- **检查编号**: `header.csp`
- **证据**: 响应头中未出现 Content-Security-Policy
- **说明**: CSP 限制页面能加载和执行哪些来源的资源，可降低 XSS 等注入类风险。
- **修复建议**: 按业务需要逐步配置 CSP，例如先使用 default-src 'self'，再细化 script-src、style-src 等指令；可先在测试环境用 Content-Security-Policy-Report-Only 观察，避免影响线上页面。

### [LOW] 缺少 X-Content-Type-Options 响应头

- **检查编号**: `header.x\_content\_type\_options`
- **证据**: 响应头中未出现 X-Content-Type-Options
- **说明**: 未禁用浏览器的 MIME 类型嗅探，某些响应内容可能被按不同类型解析，增加安全风险。
- **修复建议**: 添加响应头：X-Content-Type-Options: nosniff。

### [MEDIUM] 缺少防点击劫持响应头

- **检查编号**: `header.x\_frame\_options`
- **证据**: 响应头中未出现 X-Frame-Options，CSP 中也没有 frame-ancestors 指令
- **说明**: 若页面可被任意站点用 iframe 嵌入，攻击者可能通过点击劫持诱导用户执行操作。
- **修复建议**: 设置 Content-Security-Policy: frame-ancestors 'none'（或 'self'），或添加 X-Frame-Options: DENY / SAMEORIGIN。

### [LOW] 缺少 Referrer-Policy 响应头

- **检查编号**: `header.referrer\_policy`
- **证据**: 响应头中未出现 Referrer-Policy
- **说明**: 未明确限制 Referer 中携带的地址信息，跨站跳转时可能泄露完整 URL 或路径。
- **修复建议**: 添加 Referrer-Policy: strict-origin-when-cross-origin（常用的平衡选项），或根据隐私需求选择 no-referrer 等策略。

### [LOW] 缺少 Permissions-Policy 响应头

- **检查编号**: `header.permissions\_policy`
- **证据**: 响应头中未出现 Permissions-Policy
- **说明**: 未通过 Permissions-Policy 限制摄像头、麦克风、地理位置等浏览器功能；缺少它不会直接造成漏洞，但少了一层最小权限加固。
- **修复建议**: 按业务需要添加 Permissions-Policy，例如 geolocation=(), camera=(), microphone=()，只对确实需要的功能和来源开放。

### [LOW] 未发现 security.txt

- **检查编号**: `pubfile.security\_txt`
- **证据**: GET /.well-known/security.txt 返回 HTTP 404
- **说明**: security.txt 是安全研究者向站点报告漏洞的标准渠道（RFC 9116），有助于建立负责任披露流程。
- **修复建议**: 在 /.well-known/security.txt 发布文件，至少包含 Contact 和 Expires 字段；可参考 RFC 9116。

## 通过项（10）

- [INFO] 已使用 HTTPS
- [INFO] 响应未设置 Cookie
- [INFO] 响应未设置 Cookie
- [INFO] 响应未设置 Cookie
- [INFO] 未观察到 CORS 放行配置
- [INFO] Server 响应头存在但未发现版本号
- [INFO] 未发现常见技术栈泄露响应头
- [INFO] TLS 证书有效且与域名匹配（剩余 54 天）
- [INFO] TLS 协议版本为 TLSv1.3
- [INFO] 未提供 robots.txt

---

由 WebLens 0.1.0 生成。本报告仅反映被动安全配置检查结果，请结合人工验证。

