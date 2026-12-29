# WebLens

一个用 Python 编写的轻量级 Web 安全配置扫描器（**被动模式**）。

WebLens 只做“看”的事情：读取目标返回的 HTTP 响应头、Cookie 标志、TLS 证书和公开配置文件，找出常见的安全配置问题，并给出可操作的修复建议。它不发送攻击载荷，不尝试绕过认证，也不做暴力破解。

> 学习项目 · 当前进度：第 4 天（响应头 + HTTPS + Cookie 检查）

## 功能规划

- [x] 抓取目标并展示状态码、响应头、重定向链
- [x] HSTS 检查（缺失 / max-age 无效 / 已启用）
- [x] HTTP 安全响应头检查（CSP / X-Content-Type-Options / X-Frame-Options 或 CSP frame-ancestors / Referrer-Policy / Permissions-Policy）
- [x] Cookie 安全标志检查（Secure / HttpOnly / SameSite）
- [x] HTTP → HTTPS 重定向检查（HSTS 仅在 HTTPS 响应中生效）
- [ ] TLS 证书检查（到期时间、证书域名、协议版本）
- [ ] 信息泄露检查（Server、X-Powered-By 等）
- [ ] 公开配置文件检查（`security.txt`、`robots.txt`）
- [ ] CORS 配置检查（只做被动观察）
- [ ] 终端表格 / JSON / HTML 报告
- [x] 单元测试（pytest）
- [ ] GitHub Actions CI

完整学习路线见 [ROADMAP.md](ROADMAP.md)。

## 快速开始

环境要求：Python 3.10+。

```powershell
# 1. 进入项目目录
cd weblens

# 2. 创建并激活虚拟环境（Windows PowerShell）
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. 安装依赖
python -m pip install -r requirements-dev.txt

# 4. 运行：python -m weblens <目标地址>
python -m weblens https://example.com
```

如果 PowerShell 不允许激活虚拟环境，可以跳过激活，直接使用：

```powershell
.\.venv\Scripts\python.exe -m weblens https://example.com
```

### 运行测试

```powershell
python -m pytest
```

### 相对路径

```powershell
# 等价于 https://example.com
python -m weblens example.com
```

## 当前输出示例

```text
目标      : https://example.com
最终 URL  : https://example.com/
状态码    : 200
耗时      : 0.35 秒
响应大小  : 1256 字节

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

汇总: 通过 4 项，未通过 6 项

响应头：
  Content-Type: text/html; charset=UTF-8
  ...
```

（终端会为每条结果打印证据、说明和修复建议，上面只截取了标题行。）

## 使用须知

- 请只扫描**你自己拥有**或**已获得明确书面授权**的目标。
- 本项目定位为被动、低影响的配置检查，不包含漏洞利用代码。
- 扫描结果只是线索，不等同于完整的渗透测试结论，请结合人工验证。
- 终端和报告证据中会隐藏 Cookie 的实际值，只保留 Cookie 名称和属性。

## 许可证

待补充（计划使用 MIT License）。
