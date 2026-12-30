# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 风格，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [0.1.0] - 2026-12-30

### 新增

- 被动式 HTTP 安全配置检查：HSTS、CSP、X-Content-Type-Options、X-Frame-Options / frame-ancestors、Referrer-Policy、Permissions-Policy
- HTTPS 强制与重定向检查
- Cookie 安全标志检查（Secure、HttpOnly、SameSite），证据中自动隐藏 Cookie 值
- CORS 响应头的被动观察
- 信息泄露检查（Server 版本号、X-Powered-By 等）
- 公开文件检查（`/.well-known/security.txt`、`/robots.txt`）
- TLS 证书有效期、主机名校验与协议版本检查
- 终端简洁 / 详细输出，以及 JSON、Markdown、HTML 四种报告格式
- 基于未通过项扣分的 100 分制评分与 A–F 等级
- `--format`、`--output`、`--verbose`、`--insecure` 等命令行参数
- 本地演示靶场、单元测试与端到端测试
- `pyproject.toml` 打包与 GitHub Actions CI

### 安全

- 默认使用系统信任库校验证书；`--insecure` 仅用于已授权目标
- JSON 报告不包含原始响应头
- 终端、HTML 报告与证据中隐藏 Cookie 值
