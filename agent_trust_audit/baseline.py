"""Baseline / allow-list for CI regression gating.

A baseline file (``.trust-audit-baseline.json``) lists accepted findings by
fingerprint (rule + file + normalized line text, independent of line numbers).
With a baseline active only *new* findings at or above ``--fail-on`` fail the
policy gate; baselined findings stay visible (and can carry an expiry date so
accepted risk has to be re-reviewed).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .models import Finding, utc_now

BASELINE_FILENAME = ".trust-audit-baseline.json"
BASELINE_VERSION = 1


class BaselineError(Exception):
    pass


@dataclass
class Baseline:
    path: str
    entries: list[dict] = field(default_factory=list)
    generated_at: str = ""
    scan: str = ""
    tool_version: str = ""
    raw: dict = field(default_factory=dict)

    def index(self) -> dict[str, dict]:
        idx: dict[str, dict] = {}
        for e in self.entries:
            if isinstance(e, dict) and isinstance(e.get("fingerprint"), str):
                idx[e["fingerprint"]] = e
        return idx

    @classmethod
    def from_dict(cls, data: dict, path: str = "<memory>") -> "Baseline":
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise BaselineError("baseline file must be a JSON object with an 'entries' list")
        entries = [e for e in data["entries"] if isinstance(e, dict) and isinstance(e.get("fingerprint"), str)]
        return cls(
            path=path,
            entries=entries,
            generated_at=str(data.get("generated_at", "")),
            scan=str(data.get("scan", "")),
            tool_version=str(data.get("tool_version", "")),
            raw=data,
        )

    @classmethod
    def load(cls, path: str | Path) -> "Baseline":
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise BaselineError(f"baseline file not found: {p}") from None
        except (OSError, json.JSONDecodeError) as exc:
            raise BaselineError(f"cannot read baseline file {p}: {exc}") from None
        base = cls.from_dict(data, str(p))
        base.path = str(p)
        return base


def default_baseline_path(scan_path: str | Path) -> Path:
    p = Path(scan_path)
    return (p / BASELINE_FILENAME) if p.is_dir() else (p.parent / BASELINE_FILENAME)


def auto_discover_baseline(scan_path: str | Path) -> Path | None:
    p = default_baseline_path(scan_path)
    return p if p.exists() else None


def is_expired(expires: Any, today: date) -> bool:
    if expires in (None, ""):
        return False
    try:
        d = date.fromisoformat(str(expires)[:10])
    except ValueError:
        return True  # malformed expiry -> treat as expired (fail safe)
    return today > d


def build_baseline_dict(
    findings: list[Finding],
    *,
    scan: str = ".",
    reason: str | None = None,
    expires: str | None = None,
    existing: Baseline | None = None,
) -> dict:
    """Create a baseline document from the current findings (accepted risk)."""
    if expires:
        try:
            date.fromisoformat(expires[:10])
        except ValueError:
            raise BaselineError(f"expires must be YYYY-MM-DD, got {expires!r}") from None
    existing_idx = existing.index() if existing is not None else {}
    now = utc_now()
    entries: list[dict] = []
    for f in findings:
        prev = existing_idx.get(f.fingerprint, {})
        entry = {
            "fingerprint": f.fingerprint,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "file": f.path,
            "line": f.line,
            "title": f.title,
            "evidence_preview": f.evidence[:120],
            "reason": reason if reason else prev.get("reason", ""),
            "expires": expires if expires else prev.get("expires"),
            "first_seen": prev.get("first_seen") or now,
        }
        entries.append(entry)
    entries.sort(key=lambda e: (e["file"], e["rule_id"], e["fingerprint"]))
    return {
        "version": BASELINE_VERSION,
        "tool": "agent-trust-audit",
        "tool_version": raw_tool_version(),
        "generated_at": now,
        "scan": scan,
        "note": (
            "Accepted findings (baseline). CI gates with: "
            "agent-trust-audit scan . --baseline .trust-audit-baseline.json --fail-on high — "
            "only NEW findings at or above the threshold fail. Add an 'expires' (YYYY-MM-DD) "
            "to an entry to force re-review."
        ),
        "entries": entries,
    }


def raw_tool_version() -> str:
    from . import __version__

    return __version__


def save_baseline_dict(data: dict, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def apply_baseline(findings: list[Finding], baseline: Baseline | None, *, today: date | None = None) -> dict:
    """Mark every finding as ``new`` or ``baselined`` and return a summary."""
    today = today or date.today()
    idx = baseline.index() if baseline is not None else {}
    accepted = 0
    new_count = 0
    expired: list[dict] = []
    matched: set[str] = set()
    for f in findings:
        e = idx.get(f.fingerprint)
        if e is None:
            f.baseline_status = "new"
            new_count += 1
            continue
        matched.add(f.fingerprint)
        exp = e.get("expires")
        if is_expired(exp, today):
            f.baseline_status = "new"
            new_count += 1
            expired.append({"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file": f.path, "line": f.line, "expires": exp})
            continue
        f.baseline_status = "baselined"
        accepted += 1
    stale = [e for fp, e in idx.items() if fp not in matched]
    return {
        "path": baseline.path if baseline is not None else None,
        "total_entries": len(idx),
        "baselined": accepted,
        "new": new_count,
        "expired": expired,
        "expired_count": len(expired),
        "stale_entries": len(stale),
        "stale": [{"fingerprint": e.get("fingerprint"), "rule_id": e.get("rule_id"), "file": e.get("file")} for e in stale[:20]],
    }
