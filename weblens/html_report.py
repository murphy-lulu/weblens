"""HTML 报告渲染：生成自包含、可离线打开的单个 HTML 文件。"""

from __future__ import annotations

import html
from typing import Any


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


_STYLE = """
:root {
  --bg: #eef2f8;
  --card: #ffffff;
  --text: #182237;
  --muted: #667085;
  --border: #e2e8f0;
  --high: #dc2626;
  --high-bg: #fee2e2;
  --medium: #c2410c;
  --medium-bg: #ffedd5;
  --low: #1d4ed8;
  --low-bg: #dbeafe;
  --ok: #15803d;
  --ok-bg: #dcfce7;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(circle at top left, #e0ecff 0, transparent 42%), var(--bg);
  color: var(--text);
  font-family: "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif;
  line-height: 1.65;
}
.page { max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }
.hero {
  position: relative;
  overflow: hidden;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  padding: 34px 36px 24px;
  border-radius: 22px;
  background: linear-gradient(135deg, #0b1220 0%, #172554 55%, #1d4ed8 100%);
  color: #fff;
  box-shadow: 0 24px 60px rgba(15, 23, 42, 0.25);
}
.hero::after {
  content: "";
  position: absolute;
  width: 320px;
  height: 320px;
  right: -70px;
  top: -130px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(147, 197, 253, .55), transparent 68%);
  pointer-events: none;
}
.hero-main { position: relative; z-index: 1; min-width: 260px; flex: 1 1 420px; }
.eyebrow { margin: 0 0 8px; font-size: 12px; letter-spacing: .16em; font-weight: 700; color: #93c5fd; }
.hero h1 { margin: 0; font-size: clamp(26px, 4vw, 38px); line-height: 1.2; letter-spacing: -.02em; }
.hero-target { margin: 12px 0 0; color: #dbeafe; font-size: 15px; word-break: break-all; }
.score {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  min-width: 150px;
  padding: 14px 20px;
  border-radius: 18px;
  background: rgba(255,255,255,.12);
  border: 1px solid rgba(255,255,255,.22);
}
.score strong { font-size: 44px; line-height: 1; }
.score span { margin-top: 6px; font-size: 13px; color: #dbeafe; }
.hero-note {
  position: relative;
  z-index: 1;
  flex: 1 1 100%;
  margin: 0;
  padding-top: 14px;
  border-top: 1px solid rgba(255,255,255,.14);
  color: #bfdbfe;
  font-size: 12.5px;
}
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 18px 0; }
.meta div { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 14px 16px; }
.meta span { display: block; color: var(--muted); font-size: 12px; margin-bottom: 4px; }
.meta strong { display: block; font-size: 13.5px; font-weight: 600; word-break: break-all; }
.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); gap: 12px; margin: 18px 0 26px; }
.stat {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.stat strong { font-size: 28px; line-height: 1.1; }
.stat span { font-size: 12px; color: var(--muted); font-weight: 600; letter-spacing: .03em; }
.stat.high strong { color: var(--high); }
.stat.medium strong { color: var(--medium); }
.stat.low strong { color: var(--low); }
.stat.pass strong { color: var(--ok); }
.stat.fail strong { color: var(--text); }
.findings h2 { font-size: 20px; margin: 28px 0 12px; }
.count {
  display: inline-block;
  margin-left: 6px;
  padding: 2px 10px;
  border-radius: 999px;
  background: #e2e8f0;
  color: #334155;
  font-size: 13px;
  vertical-align: middle;
}
.finding {
  background: var(--card);
  border: 1px solid var(--border);
  border-left: 5px solid #94a3b8;
  border-radius: 14px;
  padding: 18px 20px;
  margin: 12px 0;
  box-shadow: 0 4px 14px rgba(15, 23, 42, .04);
}
.finding.fail.sev-high { border-left-color: var(--high); }
.finding.fail.sev-medium { border-left-color: var(--medium); }
.finding.fail.sev-low { border-left-color: var(--low); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.finding-head h3 { flex: 1 1 100%; margin: 6px 0 0; font-size: 16px; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .06em;
}
.badge.high { background: var(--high-bg); color: var(--high); }
.badge.medium { background: var(--medium-bg); color: var(--medium); }
.badge.low { background: var(--low-bg); color: var(--low); }
.badge.info { background: #eef2ff; color: #4338ca; }
.status { font-size: 12px; font-weight: 700; }
.status.failed { color: var(--high); }
.status.passed { color: var(--ok); }
.check-id {
  margin: 2px 0 10px;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
  color: var(--muted);
}
.check-id.inline { margin: 0; }
.block h4 {
  margin: 12px 0 4px;
  font-size: 12px;
  color: var(--muted);
  letter-spacing: .08em;
}
.block pre {
  margin: 0;
  padding: 10px 12px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 10px;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 12.5px;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}
.block.remediation {
  margin-top: 10px;
  padding: 10px 14px;
  background: #f0fdf4;
  border: 1px solid #bbf7d0;
  border-radius: 10px;
}
.block.remediation p { margin: 4px 0 0; }
.description { margin: 10px 0 0; color: #344054; }
.finding.pass { border-left-color: var(--ok); padding: 0; }
.finding.pass summary {
  cursor: pointer;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 14px 18px;
  list-style: none;
}
.finding.pass summary::-webkit-details-marker { display: none; }
.pass-title { font-weight: 600; flex: 1 1 auto; }
.finding-body { padding: 0 18px 16px; }
.empty {
  color: var(--muted);
  background: var(--card);
  border: 1px dashed var(--border);
  border-radius: 12px;
  padding: 18px;
}
footer { margin-top: 32px; color: var(--muted); font-size: 12px; text-align: center; }
footer p { margin: 4px 0; }
@media (max-width: 640px) {
  .page { padding: 20px 14px 40px; }
  .hero { padding: 26px 22px 20px; }
}
@media print {
  body { background: #fff; }
  .page { max-width: none; padding: 0; }
  .hero { box-shadow: none; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .finding, .stat, .meta div { box-shadow: none; break-inside: avoid; }
}
"""


def _render_failed(finding: dict[str, Any]) -> str:
    severity = str(finding["severity"]).lower()
    blocks: list[str] = []
    if finding["evidence"]:
        blocks.append(
            '<div class="block"><h4>证据</h4>'
            f'<pre>{_esc(finding["evidence"])}</pre></div>'
        )
    if finding["description"]:
        blocks.append(f'<p class="description">{_esc(finding["description"])}</p>')
    if finding["remediation"]:
        blocks.append(
            '<div class="block remediation"><h4>修复建议</h4>'
            f'<p>{_esc(finding["remediation"])}</p></div>'
        )

    return f'''
    <article class="finding fail sev-{severity}">
      <div class="finding-head">
        <span class="badge {severity}">{_esc(str(finding["severity"]).upper())}</span>
        <span class="status failed">未通过</span>
        <h3>{_esc(finding["title"])}</h3>
      </div>
      <p class="check-id">{_esc(finding["check_id"])}</p>
      {"".join(blocks)}
    </article>
    '''


def _render_passed(finding: dict[str, Any]) -> str:
    blocks: list[str] = []
    if finding["evidence"]:
        blocks.append(
            '<div class="block"><h4>证据</h4>'
            f'<pre>{_esc(finding["evidence"])}</pre></div>'
        )
    if finding["description"]:
        blocks.append(f'<p class="description">{_esc(finding["description"])}</p>')
    body = "".join(blocks)
    if body:
        body = f'<div class="finding-body">{body}</div>'

    return f'''
    <details class="finding pass">
      <summary>
        <span class="badge info">INFO</span>
        <span class="status passed">通过</span>
        <span class="pass-title">{_esc(finding["title"])}</span>
        <span class="check-id inline">{_esc(finding["check_id"])}</span>
      </summary>
      {body}
    </details>
    '''


def render_html(report: dict[str, Any]) -> str:
    """把报告字典渲染成一个自包含的 HTML 页面。"""
    target = report["target"]
    summary = report["summary"]
    findings = report["findings"]
    failed = [finding for finding in findings if not finding["passed"]]
    passed = [finding for finding in findings if finding["passed"]]
    by_severity = summary["failed_by_severity"]
    final_url = target["final_url"] or "（未知）"
    grade = str(summary["grade"]).lower()

    failed_cards = "\n".join(_render_failed(finding) for finding in failed) or (
        '<p class="empty">没有未通过的检查项。</p>'
    )
    passed_cards = "\n".join(_render_passed(finding) for finding in passed) or (
        '<p class="empty">没有通过的检查项。</p>'
    )

    return f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebLens 扫描报告 - {_esc(final_url)}</title>
<style>{_STYLE}</style>
</head>
<body>
<main class="page">
  <header class="hero">
    <div class="hero-main">
      <p class="eyebrow">WEBLENS · PASSIVE WEB SECURITY SCANNER</p>
      <h1>Web 安全配置扫描报告</h1>
      <p class="hero-target">{_esc(final_url)}</p>
    </div>
    <div class="score grade-{grade}">
      <strong>{summary["score"]}</strong>
      <span>/ 100 · 等级 {_esc(summary["grade"])}</span>
    </div>
    <p class="hero-note">评分仅根据未通过项的严重级别扣分，用于快速参考，不能替代人工评估。</p>
  </header>

  <section class="meta" aria-label="扫描目标信息">
    <div><span>目标</span><strong>{_esc(target["requested_url"])}</strong></div>
    <div><span>最终 URL</span><strong>{_esc(final_url)}</strong></div>
    <div><span>HTTP 状态码</span><strong>{_esc(target["status_code"])}</strong></div>
    <div><span>扫描时间（UTC）</span><strong>{_esc(report["scanned_at"])}</strong></div>
  </section>

  <section class="summary" aria-label="结果统计">
    <div class="stat total"><strong>{summary["failed"] + summary["passed"]}</strong><span>检查结果总数</span></div>
    <div class="stat fail"><strong>{summary["failed"]}</strong><span>未通过</span></div>
    <div class="stat high"><strong>{by_severity["high"]}</strong><span>HIGH</span></div>
    <div class="stat medium"><strong>{by_severity["medium"]}</strong><span>MEDIUM</span></div>
    <div class="stat low"><strong>{by_severity["low"]}</strong><span>LOW</span></div>
    <div class="stat pass"><strong>{summary["passed"]}</strong><span>通过</span></div>
  </section>

  <section class="findings">
    <h2>未通过项 <span class="count">{len(failed)}</span></h2>
    {failed_cards}
  </section>

  <section class="findings passed-section">
    <h2>通过项 <span class="count">{len(passed)}</span></h2>
    {passed_cards}
  </section>

  <footer>
    <p>由 WebLens {_esc(report["tool"]["version"])} 生成。本报告仅反映被动安全配置检查结果，请结合人工验证。</p>
    <p>请只对已获得授权的目标进行扫描。</p>
  </footer>
</main>
</body>
</html>
'''
