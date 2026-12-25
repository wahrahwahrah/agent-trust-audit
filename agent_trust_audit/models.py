"""Shared data models and text helpers for agent-trust-audit."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .rules import CATEGORIES, RULES, RULES_BY_ID, SEVERITY_ORDER, SEVERITY_WEIGHTS

__version__ = "0.1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Text position helpers (all on "\n"-split text: line 1 = first physical line)
# ---------------------------------------------------------------------------


def line_col(text: str, pos: int) -> tuple[int, int]:
    pos = max(0, min(pos, len(text)))
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1) + 1
    return line, col


def line_text(text: str, line: int) -> str:
    lines = text.split("\n")
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def window_evidence(text: str, start: int, end: int, *, max_len: int = 200) -> str:
    """Return the line containing the match, or a window around it if long."""
    start = max(0, min(start, len(text)))
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end < 0:
        line_end = len(text)
    line = text[line_start:line_end].strip()
    if len(line) <= max_len:
        return line
    rel = start - line_start
    half = max_len // 2
    w_start = max(0, rel - half)
    w_end = min(len(line), max(end - line_start, w_start + max_len))
    prefix = "…" if w_start > 0 else ""
    suffix = "…" if w_end < len(line) else ""
    return prefix + line[w_start:w_end].strip() + suffix


def clean_evidence(evidence: str, *, max_len: int = 240) -> str:
    ev = evidence.replace("\r", " ").replace("\n", " ⏎ ").replace("\t", " ")
    ev = re.sub(r" {2,}", " ", ev).strip()
    if len(ev) > max_len:
        ev = ev[: max_len - 1].rstrip() + "…"
    return ev


_SECRET_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.@:]{12,}")


def mask_secret_tokens(text: str) -> str:
    """Mask long secret-looking tokens inside evidence (keep 4 + … + 2 chars)."""

    def repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if len(tok) <= 8:
            return tok
        return tok[:4] + "…" + tok[-2:]

    return _SECRET_TOKEN_RE.sub(repl, text)


def normalize_for_fingerprint(text: str) -> str:
    norm = re.sub(r"\s+", " ", text.replace("\r", "\n")).strip()
    return norm[:400]


def make_fingerprint(rule_id: str, path: str, raw_line: str) -> str:
    """Stable line-number-independent fingerprint: rule + path + normalized line text."""
    payload = f"{rule_id}|{path}|{normalize_for_fingerprint(raw_line)}"
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Findings & reports
# ---------------------------------------------------------------------------


@dataclass
class RawFinding:
    """A finding emitted by an analyzer before rule metadata is attached."""

    rule_id: str
    line: int
    column: int = 1
    evidence: str = ""
    severity: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    fix: dict[str, Any] | None = None


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    path: str
    line: int
    column: int
    evidence: str
    remediation: str
    kind: str
    meta: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    baseline_status: str | None = None  # "new" | "baselined" | None
    fix: dict[str, Any] | None = None

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 99)

    def to_dict(self) -> dict:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "kind": self.kind,
            "fingerprint": self.fingerprint,
            "baseline": self.baseline_status,
        }
        if self.meta:
            d["meta"] = self.meta
        if self.fix:
            d["fix"] = self.fix
        return d


def score_findings(findings: list[Finding]) -> dict:
    """Trust score 0-100: 100 minus severity weights (top 3 findings per rule)."""
    by_rule: dict[str, list[str]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f.severity)
    penalty = 0
    breakdown: list[dict] = []
    for rid, sevs in sorted(by_rule.items()):
        ordered = sorted(sevs, key=lambda s: -SEVERITY_WEIGHTS.get(s, 0))[:3]
        p = sum(SEVERITY_WEIGHTS.get(s, 0) for s in ordered)
        penalty += p
        breakdown.append({"rule_id": rid, "count": len(sevs), "counted": len(ordered), "penalty": p})
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    if counts["CRITICAL"]:
        verdict = "critical"
    elif counts["HIGH"]:
        verdict = "risky"
    elif counts["MEDIUM"] or counts["LOW"]:
        verdict = "low-risk"
    else:
        verdict = "clean"
    return {"score": score, "grade": grade, "verdict": verdict, "penalty": penalty, "penalty_breakdown": breakdown, "counts": counts}


@dataclass
class AuditReport:
    scan_path: str
    scan_root: str
    files_scanned: int
    bytes_scanned: int
    findings: list[Finding]
    skipped: list[dict]
    warnings: list[str]
    score: int
    grade: str
    verdict: str
    counts: dict
    penalty: int
    penalty_breakdown: list[dict]
    by_category: dict
    by_rule: dict
    generated_at: str
    rule_version: str = __version__
    baseline: dict | None = None
    policy: dict | None = None
    fix_diff: str | None = None
    fixes: list[dict] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "schema": "agent-trust-audit/report/v1",
            "tool": "agent-trust-audit",
            "tool_version": __version__,
            "rule_version": self.rule_version,
            "generated_at": self.generated_at,
            "scan_path": self.scan_path,
            "scan_root": self.scan_root,
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "duration_ms": round(self.duration_ms, 2),
            "trust_score": self.score,
            "grade": self.grade,
            "verdict": self.verdict,
            "penalty": self.penalty,
            "penalty_breakdown": self.penalty_breakdown,
            "summary": {
                "counts": self.counts,
                "total": len(self.findings),
                "by_category": self.by_category,
                "by_rule": self.by_rule,
                "baselined": sum(1 for f in self.findings if f.baseline_status == "baselined"),
                "new": sum(1 for f in self.findings if f.baseline_status == "new"),
            },
            "findings": [f.to_dict() for f in self.findings],
            "skipped": self.skipped,
            "warnings": self.warnings,
            "baseline": self.baseline,
            "policy": self.policy,
            "suggested_fixes": self.fixes,
            "fix_diff": self.fix_diff,
        }

    def category_summary(self) -> list[dict]:
        out = []
        for cat, label in CATEGORIES.items():
            items = [f for f in self.findings if f.category == cat]
            counts = {s: sum(1 for f in items if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            out.append({"category": cat, "label": label, "total": len(items), **{k.lower(): v for k, v in counts.items()}})
        return out


def attach_rule_meta(rf: RawFinding) -> Finding:
    rule = RULES_BY_ID[rf.rule_id]
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        category=rule.category,
        severity=rf.severity or rule.severity,
        path="",
        line=max(1, int(rf.line)),
        column=max(1, int(rf.column)),
        evidence=rf.evidence,
        remediation=rule.remediation,
        kind="",
        meta=rf.meta,
        fix=rf.fix,
    )


def build_counts(findings: list[Finding]) -> dict:
    by_cat: dict[str, dict] = {}
    for cat in CATEGORIES:
        items = [f for f in findings if f.category == cat]
        by_cat[cat] = {
            "total": len(items),
            "CRITICAL": sum(1 for f in items if f.severity == "CRITICAL"),
            "HIGH": sum(1 for f in items if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in items if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in items if f.severity == "LOW"),
        }
    by_rule: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    return {"by_category": by_cat, "by_rule": by_rule}


def all_rules_json(category: str | None = None) -> list[dict]:
    rules = [r for r in RULES if not category or r.category == category]
    return [
        {
            "id": r.id,
            "title": r.title,
            "category": r.category,
            "category_label": CATEGORIES.get(r.category, r.category),
            "severity": r.severity,
            "description": r.description,
            "remediation": r.remediation,
            "type": "analyzer" if r.analyzer else "regex",
            "tags": list(r.tags),
            "fix_hint": r.fix_hint,
        }
        for r in rules
    ]
