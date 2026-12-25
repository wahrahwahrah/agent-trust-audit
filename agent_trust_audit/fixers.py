"""Suggested-fix generator: unified diffs for mechanically fixable findings.

Fixable rules:
* OB-001/002/003/007 — strip invisible Unicode characters (zero-width, BiDi
  controls, tag characters) and their \\uXXXX escape forms.
* SC-006 — upgrade remote http:// (ws://) MCP URLs to https:// (wss://).
* SC-001/SC-002 — add an explicit ``@<PIN_VERSION>`` / ``==<PIN_VERSION>``
  placeholder to unpinned npx/uvx/docker arguments (the user fills in the
  audited version).
* EX-006 — replace hardcoded secret assignments with ``<REDACTED_SECRET>``.

Nothing is written to disk: ``build_fixes`` only returns a diff and a structured
list of operations.
"""

from __future__ import annotations

import difflib
import json
import re

from .models import Finding
from .obfuscation import BIDI_MARK, BIDI_OVERRIDE, ZERO_WIDTH, strip_chars
from .rules import RULES_BY_ID

INVISIBLE_RULES = {"OB-001", "OB-002", "OB-003", "OB-007"}
_ESCAPED_INVISIBLE_RE = re.compile(r"\\u(?:200[b-f]|202[a-e]|206[6-9]|feff|ad|180e|e00[0-7])|\\U000e00[0-7][0-9a-f]{2}", re.IGNORECASE)


def _strip_tag_chars(text: str) -> tuple[str, int]:
    out: list[str] = []
    removed = 0
    for ch in text:
        if 0xE0000 <= ord(ch) <= 0xE007F:
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def _redact_generic_secrets(text: str) -> tuple[str, int]:
    rule = RULES_BY_ID["EX-006"]
    rx = rule.compiled()[0]
    spans: list[tuple[int, int]] = []
    for m in rx.finditer(text):
        core = m.group(0)
        vm = re.search(r"([A-Za-z0-9_\-\/+.@!#$%^&*]{12,})['\"]?$", core)
        if not vm:
            continue
        value = vm.group(1)
        end = m.end() - (1 if core.endswith(("'", '"')) else 0)
        start = end - len(value)
        if start >= 0:
            spans.append((start, end))
    if not spans:
        return text, 0
    out = text
    for start, end in sorted(spans, reverse=True):
        out = out[:start] + "<REDACTED_SECRET>" + out[end:]
    return out, len(spans)


def build_fixes(findings: list[Finding], raw_texts: dict[str, str]) -> tuple[str | None, list[dict]]:
    """Return (unified diff text or None, list of per-file fix summaries)."""
    candidate_paths = sorted(
        {
            f.path
            for f in findings
            if f.path in raw_texts
            and (f.fix is not None or f.rule_id in INVISIBLE_RULES or f.rule_id == "EX-006")
        }
    )
    diffs: list[str] = []
    fixes: list[dict] = []
    for path in candidate_paths:
        orig = raw_texts.get(path)
        if orig is None:
            continue
        new = orig
        file_findings = [f for f in findings if f.path == path]
        operations: list[dict] = []
        rules_fixed: set[str] = set()

        # 1) invisible Unicode (raw characters + \uXXXX escape forms)
        inv_rules = sorted(INVISIBLE_RULES & {f.rule_id for f in file_findings})
        if inv_rules:
            working = new
            removed_total = 0
            # remove escaped forms first (JSON/code files)
            working, n_esc = _ESCAPED_INVISIBLE_RE.subn("", working)
            removed_total += n_esc
            working, n_raw = strip_chars(working, ZERO_WIDTH | BIDI_OVERRIDE | BIDI_MARK)
            removed_total += n_raw
            working, n_tag = _strip_tag_chars(working)
            removed_total += n_tag
            if working != new:
                operations.append({"rules": inv_rules, "description": f"Remove invisible Unicode characters / escapes ({removed_total} removed)"})
                rules_fixed.update(inv_rules)
                new = working

        # 2) https upgrade for SC-006
        for f in file_findings:
            fx = f.fix or {}
            if fx.get("type") == "https":
                old, new_val = str(fx.get("old", "")), str(fx.get("new", ""))
                if old and old in new and old != new_val:
                    quoted_old = json.dumps(old, ensure_ascii=False)
                    quoted_new = json.dumps(new_val, ensure_ascii=False)
                    if quoted_old in new:
                        new = new.replace(quoted_old, quoted_new, 1)
                    else:
                        new = new.replace(old, new_val, 1)
                    operations.append({"rules": ["SC-006"], "description": f"Upgrade transport: {old} -> {new_val}"})
                    rules_fixed.add("SC-006")

        # 3) version pins for SC-001 / SC-002
        for f in file_findings:
            fx = f.fix or {}
            if fx.get("type") in ("pin", "pin_docker"):
                old, new_val = str(fx.get("old", "")), str(fx.get("new", ""))
                if not old or old == new_val:
                    continue
                quoted_old = json.dumps(old, ensure_ascii=False)
                quoted_new = json.dumps(new_val, ensure_ascii=False)
                if quoted_old in new:
                    new = new.replace(quoted_old, quoted_new, 1)
                elif old in new:
                    new = new.replace(old, new_val, 1)
                else:
                    continue
                operations.append({"rules": [f.rule_id], "description": f"Pin version: {old} -> {new_val} (replace <PIN_VERSION> with the audited version)"})
                rules_fixed.add(f.rule_id)

        # 4) redact generic hardcoded secrets
        if any(f.rule_id == "EX-006" for f in file_findings):
            new, n_red = _redact_generic_secrets(new)
            if n_red:
                operations.append({"rules": ["EX-006"], "description": f"Replace {n_red} hardcoded secret literal(s) with <REDACTED_SECRET> and rotate the value"})
                rules_fixed.add("EX-006")

        if new == orig:
            continue
        # Diffs are always rendered with a trailing newline so hunk lines stay well-formed
        # (a file without a final newline gains one when the patch is applied).
        orig_cmp = orig if (orig.endswith("\n") or orig == "") else orig + "\n"
        new_cmp = new if (new.endswith("\n") or new == "") else new + "\n"
        diff = "".join(
            difflib.unified_diff(
                orig_cmp.splitlines(keepends=True),
                new_cmp.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                n=2,
            )
        )
        if diff and not diff.endswith("\n"):
            diff += "\n"
        if diff:
            diffs.append(diff)
            fixes.append({"file": path, "rules": sorted(rules_fixed), "operations": operations})

    if not diffs:
        return None, []
    return "\n".join(diffs), fixes
