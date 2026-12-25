"""Report rendering: terminal table, JSON, SARIF 2.1.0 and standalone HTML."""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import quote

from . import __version__
from .models import AuditReport
from .rules import CATEGORIES, RULES, RULES_BY_ID, SEVERITIES

# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------

_ANSI = {
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "red": "\x1b[31m",
    "bred": "\x1b[1;31m",
    "orange": "\x1b[38;5;208m",
    "yellow": "\x1b[33m",
    "cyan": "\x1b[36m",
    "green": "\x1b[32m",
    "bgreen": "\x1b[1;32m",
    "grey": "\x1b[90m",
}
_SEV_COLOR = {"CRITICAL": "bred", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "cyan"}


def _c(text: str, color: str | None, enabled: bool) -> str:
    if not enabled or not color:
        return text
    return _ANSI.get(color, "") + text + _ANSI["reset"]


def _sev_badge(sev: str, color: bool) -> str:
    return _c(f"[{sev:8s}]", _SEV_COLOR.get(sev), color)


def render_text(report: AuditReport, *, color: bool = False) -> str:
    lines: list[str] = []
    lines.append(_c(f"agent-trust-audit {__version__} — security audit report", "bold", color))
    lines.append(f"target      : {report.scan_path}")
    size_kb = report.bytes_scanned / 1024.0
    lines.append(f"scanned     : {report.files_scanned} file(s), {size_kb:.1f} KB, {report.duration_ms:.1f} ms")
    score_color = "bgreen" if report.score >= 75 else ("yellow" if report.score >= 50 else "bred")
    lines.append(f"trust score : {_c(str(report.score) + '/100', score_color, color)}  grade {_c(report.grade, score_color, color)}  verdict {report.verdict}")
    if report.baseline:
        b = report.baseline
        lines.append(
            f"baseline    : {b.get('path')} — baselined {b.get('baselined', 0)}, new {b.get('new', 0)}, "
            f"expired {b.get('expired_count', 0)}, stale {b.get('stale_entries', 0)} / {b.get('total_entries', 0)} entries"
        )
    if report.policy:
        p = report.policy
        status = _c("PASSED", "bgreen", color) if p["passed"] else _c("FAILED", "bred", color)
        where = "new findings" if p["baseline_active"] else "findings"
        lines.append(f"policy      : --fail-on {p['fail_on']} → {status} ({p['failing_findings']} {where} ≥ {p['fail_on']})")
    c = report.counts
    total = len(report.findings)
    lines.append(
        "counts      : "
        + "  ".join(_c(f"{s} {c.get(s, 0)}", _SEV_COLOR[s], color) for s in SEVERITIES)
        + f"   total {total}"
    )
    if total:
        lines.append("")
        lines.append("categories:")
        for row in report.category_summary():
            lines.append(
                f"  {row['label']:44s} {row['total']:3d}  (C:{row['critical']} H:{row['high']} M:{row['medium']} L:{row['low']})"
            )
        lines.append("")
        lines.append(f"findings ({total}):")
        for f in report.findings:
            tag = ""
            if f.baseline_status == "baselined":
                tag = " (baselined)"
            elif f.baseline_status == "new":
                tag = " (new)"
            lines.append(
                f"  {f.path}:{f.line}  {_sev_badge(f.severity, color)} {f.rule_id} {f.title}{tag}"
            )
            if f.evidence:
                lines.append(f"      evidence : {f.evidence}")
            if f.meta.get("decoded"):
                lines.append(f"      decoded  : {f.meta.get('decoded')}")
            lines.append(f"      fix      : {f.remediation}")
    else:
        lines.append("")
        lines.append("No findings. Trust score 100/100.")
    if report.fixes:
        lines.append("")
        lines.append("suggested fixes:")
        for fx in report.fixes:
            for op in fx.get("operations", []):
                lines.append(f"  {fx['file']}: {op['description']}")
        if report.fix_diff:
            lines.append("  (unified diff below — review before applying)")
    if report.warnings:
        lines.append("")
        lines.append("warnings:")
        for w in report.warnings[:20]:
            lines.append(f"  - {w}")
    if report.skipped:
        lines.append("")
        lines.append(f"skipped ({len(report.skipped)}):")
        for s in report.skipped[:15]:
            lines.append(f"  - {s.get('path')}: {s.get('reason')}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------


def _sarif_level(severity: str) -> str:
    return {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}.get(severity, "note")


def build_sarif(report: AuditReport) -> dict:
    """SARIF 2.1.0 (GitHub Code Scanning compatible) representation of a report."""
    rules_used: list[dict] = []
    rule_index: dict[str, int] = {}
    for f in report.findings:
        if f.rule_id in rule_index:
            continue
        rule = RULES_BY_ID.get(f.rule_id)
        rule_index[f.rule_id] = len(rules_used)
        rules_used.append(
            {
                "id": f.rule_id,
                "name": rule.title.replace(" ", "") if rule else f.rule_id,
                "shortDescription": {"text": rule.title if rule else f.title},
                "fullDescription": {"text": rule.description if rule else f.title},
                "help": {"text": (rule.remediation if rule else f.remediation), "markdown": (rule.remediation if rule else f.remediation)},
                "defaultConfiguration": {"level": _sarif_level(rule.severity if rule else f.severity)},
                "properties": {
                    "category": rule.category if rule else f.category,
                    "severity": rule.severity if rule else f.severity,
                    "tags": list(rule.tags) if rule else [],
                },
            }
        )
    results: list[dict] = []
    for f in report.findings:
        uri = quote(f.path.replace("\\", "/"), safe="/")
        res: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            "level": _sarif_level(f.severity),
            "message": {"text": f"{f.title}: {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {
                            "startLine": max(1, f.line),
                            "startColumn": max(1, f.column),
                            "snippet": {"text": f.evidence[:400]},
                        },
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "properties": {
                "severity": f.severity,
                "category": f.category,
                "kind": f.kind,
                "title": f.title,
                "remediation": f.remediation,
                "baseline": f.baseline_status,
            },
        }
        if f.baseline_status == "baselined":
            res["suppressions"] = [{"kind": "external", "justification": "Accepted in .trust-audit-baseline.json"}]
        results.append(res)
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "agent-trust-audit",
                "version": __version__,
                "informationUri": "https://github.com/wahrahwahrah/agent-trust-audit",
                "rules": rules_used,
            }
        },
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": {
            "trustScore": report.score,
            "grade": report.grade,
            "verdict": report.verdict,
            "scannedPath": report.scan_path,
            "filesScanned": report.files_scanned,
            "policy": report.policy,
            "baseline": report.baseline,
        },
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_HTML_CSS = """
:root{
  --bg:#070b16; --bg2:#0d1426; --card:#101a30; --card2:#15213c; --line:#20304f;
  --text:#e9effc; --muted:#8ba0c9; --dim:#5d7196;
  --critical:#f43f5e; --high:#fb923c; --medium:#eab308; --low:#38bdf8;
  --green:#34d399; --teal:#2dd4bf; --violet:#a78bfa;
  --radius:16px;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:radial-gradient(1100px 560px at 12% -12%, #19274a 0%, var(--bg) 58%) fixed;color:var(--text);
  font-family:"Inter","Pretendard","Apple SD Gothic Neo","Noto Sans KR",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  font-size:14px;line-height:1.55;-webkit-font-smoothing:antialiased}
.wrap{max-width:1180px;margin:0 auto;padding:34px 24px 64px}
header.top{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap;margin-bottom:24px}
.brand{display:flex;align-items:center;gap:14px}
.logo{width:46px;height:46px;border-radius:13px;background:linear-gradient(135deg,#0ea5e9,#6366f1 60%,var(--violet));
  display:grid;place-items:center;box-shadow:0 10px 34px rgba(99,102,241,.3)}
h1{font-size:24px;margin:0;letter-spacing:-.02em;font-weight:800}
.sub{color:var(--muted);font-size:13px;margin-top:2px}
.meta{color:var(--dim);font-size:12px;text-align:right;font-variant-numeric:tabular-nums}
.meta code{color:var(--muted);background:var(--card);padding:2px 7px;border-radius:6px;border:1px solid var(--line);word-break:break-all}
.hero{display:grid;grid-template-columns:340px 1fr;gap:16px;margin-bottom:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:20px}
.card h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0 0 14px;font-weight:800}
.scorecard{display:flex;align-items:center;gap:20px;background:linear-gradient(160deg,var(--card2),var(--card))}
.gauge{position:relative;width:128px;height:128px;flex:0 0 auto}
.gauge svg{width:100%;height:100%;transform:rotate(-90deg)}
.gauge .val{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.gauge .num{font-size:34px;font-weight:800;letter-spacing:-.03em;line-height:1}
.gauge .den{font-size:11px;color:var(--dim);margin-top:2px}
.scoremeta .grade{font-size:15px;font-weight:800;letter-spacing:.04em}
.scoremeta .verdict{font-size:12px;color:var(--muted);margin-top:2px}
.scoremeta .sub2{font-size:12px;color:var(--dim);margin-top:8px;max-width:150px}
.sev-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:12px}
.sev{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);border-radius:14px;padding:14px 16px;position:relative;overflow:hidden}
.sev::after{content:"";position:absolute;inset:0 0 auto 0;height:2px;background:var(--c)}
.sev .n{font-size:28px;font-weight:800;font-variant-numeric:tabular-nums}
.sev .l{font-size:11px;font-weight:800;letter-spacing:.08em;color:var(--muted)}
.sev.critical{--c:var(--critical)} .sev.high{--c:var(--high)} .sev.medium{--c:var(--medium)} .sev.low{--c:var(--low)}
.sev.critical .n{color:var(--critical)} .sev.high .n{color:var(--high)} .sev.medium .n{color:var(--medium)} .sev.low .n{color:var(--low)}
.kpi-row{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;color:var(--muted)}
.kpi-row .pill{background:var(--bg2);border:1px solid var(--line);border-radius:999px;padding:4px 12px}
.banner{border-radius:14px;padding:13px 18px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;font-weight:700;font-size:13px;border:1px solid}
.banner.pass{background:rgba(52,211,153,.08);border-color:rgba(52,211,153,.4);color:#6ee7b7}
.banner.fail{background:rgba(244,63,94,.1);border-color:rgba(244,63,94,.45);color:#fda4af}
.banner .note{font-weight:500;color:var(--muted);font-size:12px}
.cols{display:grid;grid-template-columns:1fr 1.35fr;gap:16px;margin-bottom:16px}
.bars{display:flex;flex-direction:column;gap:12px}
.bar-row{display:grid;grid-template-columns:1fr 70px;gap:8px;font-size:12px}
.bar-top{display:flex;justify-content:space-between;color:var(--muted);margin-bottom:4px}
.bar-track{height:8px;border-radius:999px;background:var(--bg2);overflow:hidden;display:flex}
.bar-seg{height:100%}
.bar-seg.critical{background:var(--critical)} .bar-seg.high{background:var(--high)} .bar-seg.medium{background:var(--medium)} .bar-seg.low{background:var(--low)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:11px;color:var(--dim);margin-top:12px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;vertical-align:1px}
.info-list{display:flex;flex-direction:column;gap:0}
.interactive-note{font-size:12px;color:var(--dim)}
.file-block{border:1px solid var(--line);border-radius:14px;background:var(--card);margin-bottom:12px;overflow:hidden}
.file-block summary{cursor:pointer;list-style:none;padding:13px 18px;display:flex;justify-content:space-between;align-items:center;gap:12px;background:linear-gradient(180deg,var(--card2),var(--card));font-weight:700;font-size:13px}
.file-block summary::-webkit-details-marker{display:none}
.file-block summary .path{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-all}
.file-block summary .badges{display:flex;gap:6px;flex:0 0 auto}
.finding{padding:14px 18px;border-top:1px solid var(--line)}
.f-head{display:flex;align-items:center;gap:9px;flex-wrap:wrap;font-size:13px}
.sev-pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:10.5px;font-weight:800;letter-spacing:.05em;border:1px solid}
.sev-pill.CRITICAL{color:#fda4af;border-color:rgba(244,63,94,.5);background:rgba(244,63,94,.12)}
.sev-pill.HIGH{color:#fdba74;border-color:rgba(251,146,60,.5);background:rgba(251,146,60,.12)}
.sev-pill.MEDIUM{color:#fde047;border-color:rgba(234,179,8,.5);background:rgba(234,179,8,.1)}
.sev-pill.LOW{color:#7dd3fc;border-color:rgba(56,189,248,.5);background:rgba(56,189,248,.1)}
.rule-id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:var(--muted);background:var(--bg2);border:1px solid var(--line);padding:1px 6px;border-radius:6px}
.f-title{font-weight:700}
.f-loc{color:var(--dim);font-size:11.5px;margin-left:auto;font-variant-numeric:tabular-nums}
.tag{font-size:10.5px;font-weight:700;padding:1px 8px;border-radius:999px;border:1px solid var(--line)}
.tag.new{color:#fda4af;border-color:rgba(244,63,94,.4);background:rgba(244,63,94,.08)}
.tag.baselined{color:#86efac;border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.08)}
.tag.decoded{color:#c4b5fd;border-color:rgba(167,139,250,.4);background:rgba(167,139,250,.1)}
pre.evidence{margin:10px 0 8px;padding:10px 12px;background:#060a15;border:1px solid var(--line);border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#d7e3fb;white-space:pre-wrap;word-break:break-word;overflow-x:auto}
.remediation{font-size:12.5px;color:var(--muted);margin:2px 0 0}
.remediation b{color:var(--text);font-weight:700;margin-right:6px}
pre.diff{margin:0;padding:14px 16px;background:#060a15;border:1px solid var(--line);border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word;color:#cbd8f2;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{color:var(--muted);text-align:left;font-weight:700;font-size:10.5px;letter-spacing:.07em;text-transform:uppercase;padding:0 10px 8px 0;border-bottom:1px solid var(--line)}
td{padding:8px 10px 8px 0;border-bottom:1px solid rgba(32,48,79,.6);vertical-align:top}
tr:last-child td{border-bottom:0}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:var(--muted)}
.small{font-size:12px;color:var(--dim)}
ul.plain{margin:6px 0 0;padding-left:18px;color:var(--muted);font-size:12.5px}
footer{margin-top:28px;color:var(--dim);font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
details.fold{border:1px solid var(--line);border-radius:14px;background:var(--card);margin-bottom:12px;overflow:hidden}
details.fold>summary{cursor:pointer;padding:13px 18px;font-weight:700;font-size:13px;background:linear-gradient(180deg,var(--card2),var(--card));list-style:none}
details.fold>summary::-webkit-details-marker{display:none}
details.fold>.body{padding:14px 18px}
@media (max-width:940px){.hero{grid-template-columns:1fr}.cols{grid-template-columns:1fr}.sev-grid{grid-template-columns:repeat(2,1fr)}}
@media (max-width:560px){.wrap{padding:20px 12px 44px}}
"""

_SEV_HEX = {"CRITICAL": "#f43f5e", "HIGH": "#fb923c", "MEDIUM": "#eab308", "LOW": "#38bdf8"}


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _gauge_svg(score: int, color: str) -> str:
    r = 54
    circ = 2 * 3.141592653589793 * r
    filled = circ * max(0, min(100, score)) / 100.0
    return (
        f'<svg viewBox="0 0 128 128" aria-hidden="true">'
        f'<circle cx="64" cy="64" r="{r}" fill="none" stroke="#1b2a48" stroke-width="11"/>'
        f'<circle cx="64" cy="64" r="{r}" fill="none" stroke="{color}" stroke-width="11" stroke-linecap="round" '
        f'stroke-dasharray="{filled:.1f} {circ:.1f}"/>'
        f"</svg>"
    )


def _score_color(score: int) -> str:
    if score >= 75:
        return "#34d399"
    if score >= 50:
        return "#eab308"
    return "#f43f5e"


def render_html(report: AuditReport) -> str:
    c = report.counts
    score_color = _score_color(report.score)
    verdict_labels = {"clean": "Clean — no findings", "low-risk": "Low risk — review suggested", "risky": "Risky — high-severity findings", "critical": "Critical — immediate action required"}
    sev_cards = "".join(
        f'<div class="sev {s.lower()}"><div class="l">{s}</div><div class="n">{c.get(s, 0)}</div></div>' for s in SEVERITIES
    )
    baseline_pills = ""
    if report.baseline:
        b = report.baseline
        baseline_pills += (
            f'<span class="pill">baseline: baselined {b.get("baselined", 0)} · new {b.get("new", 0)} · '
            f'expired {b.get("expired_count", 0)} · stale {b.get("stale_entries", 0)}</span>'
        )
    banner = ""
    if report.policy:
        p = report.policy
        cls = "pass" if p["passed"] else "fail"
        label = "POLICY PASSED" if p["passed"] else "POLICY FAILED"
        where = "new findings" if p["baseline_active"] else "findings"
        banner = (
            f'<div class="banner {cls}"><span>{label} · --fail-on {_e(p["fail_on"])} ({p["failing_findings"]} {where} ≥ {_e(p["fail_on"])})</span>'
            f'<span class="note">baseline active: {_e(p["baseline_active"])} · new findings: {_e(p["new_findings"])} · baselined: {_e(p["baselined_findings"])}</span></div>'
        )

    # category bars
    bars = []
    max_cat = max([row["total"] for row in report.category_summary()] + [1])
    for row in report.category_summary():
        segs = []
        for s in SEVERITIES:
            n = row[s.lower()]
            if n:
                segs.append(f'<div class="bar-seg {s.lower()}" style="width:{(n / max_cat * 100):.1f}%"></div>')
        seg_html = "".join(segs) or '<div class="bar-seg low" style="width:1%"></div>'
        bars.append(
            f'<div class="bar-row"><div><div class="bar-top"><span>{_e(row["label"])}</span><span>{row["total"]}</span></div>'
            f'<div class="bar-track">{seg_html}</div></div><div></div></div>'
        )
    legend = "".join(
        f'<span><span class="dot" style="background:{_SEV_HEX[s]}"></span>{s}</span>' for s in SEVERITIES
    )

    # findings grouped by file
    grouped: dict[str, list] = {}
    for f in report.findings:
        grouped.setdefault(f.path, []).append(f)
    findings_html_parts: list[str] = []
    for path in sorted(grouped):
        items = grouped[path]
        badge_html = ""
        for s in SEVERITIES:
            n = sum(1 for f in items if f.severity == s)
            if n:
                badge_html += f'<span class="sev-pill {s}">{s} {n}</span>'
        max_sev = min((SEVERITIES.index(f.severity) for f in items), default=3)
        open_attr = " open" if max_sev <= 1 else ""
        body = []
        for f in sorted(items, key=lambda x: (x.line, x.rule_id)):
            tags = ""
            if f.baseline_status == "baselined":
                tags += '<span class="tag baselined">baselined</span>'
            elif f.baseline_status == "new":
                tags += '<span class="tag new">new</span>'
            if f.meta.get("decoded"):
                tags += f'<span class="tag decoded">decoded: {_e(f.meta["decoded"])}</span>'
            body.append(
                f'<div class="finding"><div class="f-head"><span class="sev-pill {_e(f.severity)}">{_e(f.severity)}</span>'
                f'<span class="rule-id">{_e(f.rule_id)}</span><span class="f-title">{_e(f.title)}</span>{tags}'
                f'<span class="f-loc">line {_e(f.line)}</span></div>'
                f'<pre class="evidence">{_e(f.evidence)}</pre>'
                f'<div class="remediation"><b>Fix</b>{_e(f.remediation)}</div></div>'
            )
        findings_html_parts.append(
            f'<details class="file-block"{open_attr}><summary><span class="path">{_e(path)}</span>'
            f'<span class="badges">{badge_html}</span></summary>{"".join(body)}</details>'
        )
    findings_html = "".join(findings_html_parts) or '<div class="card"><div class="small">No findings. The scanned files passed every rule.</div></div>'

    # suggested fixes
    fixes_html = ""
    if report.fixes or report.fix_diff:
        ops = []
        for fx in report.fixes:
            for op in fx.get("operations", []):
                ops.append(f"<li><span class='rule-id'>{_e(fx['file'])}</span> {_e(op.get('description', ''))}</li>")
        diff_block = f'<pre class="diff">{_e(report.fix_diff)}</pre>' if report.fix_diff else '<div class="small">No mechanically applicable diff (findings need manual remediation).</div>'
        fixes_html = (
            f'<details class="fold" open><summary>Suggested fixes (review before applying — nothing was modified)</summary>'
            f'<div class="body"><ul class="plain">{"".join(ops)}</ul><div style="height:12px"></div>{diff_block}</div></details>'
        )

    # rule catalog (rules that fired + all reference)
    fired = sorted({f.rule_id for f in report.findings})
    rules_rows = []
    for rid in fired:
        r = RULES_BY_ID.get(rid)
        if not r:
            continue
        rules_rows.append(
            f'<tr><td class="mono">{_e(r.id)}</td><td>{_e(r.title)}</td><td class="mono">{_e(CATEGORIES.get(r.category, r.category))}</td>'
            f'<td><span class="sev-pill {_e(r.severity)}">{_e(r.severity)}</span></td><td class="small">{_e(r.description)}</td></tr>'
        )
    empty_rules_row = '<tr><td colspan="5" class="small">No rules triggered.</td></tr>'
    rules_body = "".join(rules_rows) or empty_rules_row
    rules_html = (
        '<table><thead><tr><th>Rule</th><th>Title</th><th>Category</th><th>Default severity</th><th>What it detects</th></tr></thead>'
        f'<tbody>{rules_body}</tbody></table>'
    )

    warnings_html = ""
    if report.warnings or report.skipped:
        wl = "".join(f"<li>{_e(w)}</li>" for w in report.warnings[:30])
        sl = "".join(f"<li>{_e(s.get('path'))}: {_e(s.get('reason'))}</li>" for s in report.skipped[:30])
        wl_html = f'<ul class="plain">{wl}</ul>' if wl else ""
        sl_html = f'<ul class="plain">{sl}</ul>' if sl else ""
        warnings_html = (
            f'<details class="fold"><summary>Warnings ({len(report.warnings)}) &amp; skipped files ({len(report.skipped)})</summary>'
            f'<div class="body">{wl_html}{sl_html}</div></details>'
        )

    total = len(report.findings)
    baselined_n = sum(1 for f in report.findings if f.baseline_status == "baselined")
    new_n = sum(1 for f in report.findings if f.baseline_status == "new")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Trust Audit — {_e(report.scan_path)}</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo"><svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 2.5 4.5 5.4v6.2c0 4.6 3.1 8.3 7.5 9.9 4.4-1.6 7.5-5.3 7.5-9.9V5.4L12 2.5Z" stroke="#fff" stroke-width="1.7" stroke-linejoin="round"/><path d="m8.7 12.2 2.3 2.3 4.4-4.7" stroke="#fff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
      <div>
        <h1>Agent Trust Audit</h1>
        <div class="sub">Static security review of skills, prompts, MCP servers and agent configs</div>
      </div>
    </div>
    <div class="meta">
      Generated {_e(report.generated_at)} · agent-trust-audit {_e(__version__)}<br>
      Target <code>{_e(report.scan_path)}</code>
    </div>
  </header>

  {banner}

  <div class="hero">
    <div class="card scorecard">
      <div class="gauge">
        {_gauge_svg(report.score, score_color)}
        <div class="val"><div class="num" style="color:{score_color}">{_e(report.score)}</div><div class="den">/ 100</div></div>
      </div>
      <div class="scoremeta">
        <div class="grade" style="color:{score_color}">Grade {_e(report.grade)}</div>
        <div class="verdict">{_e(verdict_labels.get(report.verdict, report.verdict))}</div>
        <div class="sub2">{_e(report.files_scanned)} file(s) · {report.bytes_scanned / 1024.0:.1f} KB · {report.duration_ms:.0f} ms</div>
      </div>
    </div>
    <div class="card">
      <h2>Findings summary</h2>
      <div class="sev-grid">{sev_cards}</div>
      <div class="kpi-row">
        <span class="pill">total {total}</span>
        <span class="pill">new {new_n}</span>
        <span class="pill">baselined {baselined_n}</span>
        <span class="pill">penalty −{report.penalty}</span>
        {baseline_pills}
      </div>
    </div>
  </div>

  <div class="cols">
    <div class="card">
      <h2>Categories</h2>
      <div class="bars">{"".join(bars)}</div>
      <div class="legend">{legend}</div>
    </div>
    <div class="card">
      <h2>Rules triggered</h2>
      {rules_html}
    </div>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h2>Findings by file ({len(grouped)} file(s))</h2>
    {findings_html}
  </div>

  {fixes_html}
  {warnings_html}

  <footer>
    <span>agent-trust-audit {_e(__version__)} — deterministic static analysis, no code executed, no network access.</span>
    <span>Trust score = 100 − Σ severity weights (CRITICAL 25 · HIGH 12 · MEDIUM 5 · LOW 1, top 3 per rule).</span>
  </footer>
</div>
</body>
</html>
"""


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def render_sarif(report: AuditReport) -> str:
    return json.dumps(build_sarif(report), ensure_ascii=False, indent=2)
