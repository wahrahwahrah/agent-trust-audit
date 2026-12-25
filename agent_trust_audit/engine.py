"""Static analysis engine: discovery, per-file analyzers, scoring, reports."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from . import __version__
from .configs import analyze_mcp_config, analyze_settings
from .models import (
    AuditReport,
    Finding,
    RawFinding,
    build_counts,
    clean_evidence,
    line_col,
    line_text,
    make_fingerprint,
    mask_secret_tokens,
    score_findings,
    utc_now,
    window_evidence,
)
from .obfuscation import (
    BIDI_MARK,
    BIDI_OVERRIDE,
    INVISIBLE_ALL,
    ZERO_WIDTH,
    comment_has_directive,
    decode_base64_token,
    decode_hex_token,
    decode_ps_encoded,
    decode_tag_chars,
    escape_invisible,
    find_base64_candidates,
    find_chars,
    find_hex_candidates,
    find_homoglyphs,
    find_html_comments,
    find_ps_encoded,
    find_tag_chars,
    strip_chars,
)
from .rules import RULES, RULES_BY_ID, SECRET_RULES, SEVERITIES, SEVERITY_ORDER, Rule

DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
    "coverage",
    ".tox",
    ".eggs",
    "site-packages",
}

CODE_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".bat",
    ".cmd",
    ".rb",
    ".go",
    ".java",
    ".kt",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".cs",
    ".php",
    ".pl",
    ".lua",
    ".sql",
    ".rs",
}

CANDIDATE_NAMES = {
    "skill.md",
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
    "mcp_config.toml",
    "tools.json",
    "openai_tools.json",
}

_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def infer_kind(filename: str | None) -> str:
    """Classify a file path/name into a scan kind."""
    if not filename:
        return "other"
    norm = str(filename).replace("\\", "/")
    p = PurePosixPath(norm)
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    suffix = p.suffix.lower()
    if name == "skill.md":
        return "skill"
    if name in ("mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_config.toml"):
        return "mcp_config"
    if name == "config.toml" and ".codex" in parts:
        return "mcp_config"
    if name in ("settings.json", "settings.local.json") and ".claude" in parts:
        return "settings"
    if name in ("claude_settings.json", "cursor_settings.json"):
        return "settings"
    if name == "tools.json" or name == "openai_tools.json" or re.search(r"(?:tool|function)[-_]?schema(?:s)?\.json$", name):
        return "tool_schema"
    if suffix == ".prompt" or name.endswith(".prompt.md") or name.startswith(("prompt", "system_prompt")):
        return "prompt"
    if suffix in (".md", ".markdown", ".mdx", ".mdc") or name in (".cursorrules", ".windsurfrules"):
        return "markdown"
    if suffix in CODE_SUFFIXES:
        return "code"
    return "other"


def is_candidate(rel_path: str) -> bool:
    """Files a repository scan picks up automatically (configs, skills, prompts, tool schemas)."""
    p = PurePosixPath(str(rel_path).replace("\\", "/"))
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    suffix = p.suffix.lower()
    if name in CANDIDATE_NAMES:
        return True
    if name in ("settings.json", "settings.local.json") and ".claude" in parts:
        return True
    if name == "config.toml" and ".codex" in parts:
        return True
    if suffix == ".prompt" or name.endswith(".prompt.md") or name.startswith(("prompt", "system_prompt")):
        return True
    if re.search(r"(?:tool|function)[-_]?schema(?:s)?\.json$", name):
        return True
    if any(x in parts for x in (".claude", ".cursor", ".codex", ".windsurf", ".gemini")):
        if suffix in (".md", ".mdc", ".json", ".toml", ".txt", ".yaml", ".yml"):
            return True
    return False


def iter_scan_files(dir_path: Path, *, include_all: bool = False, exclude: Iterable[str] | None = None) -> tuple[list[tuple[Path, str]], list[dict]]:
    files: list[tuple[Path, str]] = []
    skipped: list[dict] = []
    exclude_pats = list(exclude or [])
    for dirpath, dirnames, filenames in os.walk(dir_path, followlinks=False):
        d = Path(dirpath)
        kept: list[str] = []
        for dn in sorted(dirnames):
            full = d / dn
            relp = full.relative_to(dir_path).as_posix()
            if full.is_symlink():
                skipped.append({"path": relp, "reason": "symlink directory skipped"})
                continue
            if dn in SKIP_DIRS:
                continue
            kept.append(dn)
        dirnames[:] = kept
        for fn in sorted(filenames):
            full = d / fn
            rel = full.relative_to(dir_path).as_posix()
            if full.is_symlink():
                skipped.append({"path": rel, "reason": "symlink file skipped"})
                continue
            if not full.is_file():
                continue
            if exclude_pats and any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fn, pat) for pat in exclude_pats):
                continue
            if not include_all and not is_candidate(rel):
                continue
            files.append((full, rel))
    files.sort(key=lambda item: item[1])
    return files, skipped


def decode_file_bytes(raw: bytes) -> tuple[str | None, str | None, str]:
    """Decode raw bytes -> (text, skip_reason, note). Handles BOM, UTF-16, invalid UTF-8."""
    if not raw:
        return "", None, ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = raw.decode("utf-16")
            if text.startswith("\ufeff"):
                text = text[1:]
            return text, None, "utf-16"
        except UnicodeDecodeError:
            return None, "binary file (invalid UTF-16)", ""
    sample_bytes = raw[:8192]
    if b"\x00" in sample_bytes:
        return None, "binary file (NUL byte)", ""
    sample = sample_bytes.decode("utf-8", errors="replace")
    if sample.count("\ufffd") / max(1, len(sample)) > 0.10:
        return None, "binary file (non-text bytes)", ""
    text = raw.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    note = "invalid utf-8 bytes replaced" if "\ufffd" in text else ""
    return text, None, note


class AuditEngine:
    def __init__(self, *, max_file_size: int = DEFAULT_MAX_FILE_SIZE) -> None:
        self.max_file_size = max_file_size
        self.rules: list[Rule] = list(RULES)
        self.rules_by_id = RULES_BY_ID
        self._simple_rules = [r for r in self.rules if r.patterns]
        self._compiled: dict[str, list[re.Pattern[str]]] = {r.id: r.compiled() for r in self._simple_rules}
        # proximity composite patterns
        self._cred_patterns = list(self._compiled["EX-001"]) + [re.compile(p, re.IGNORECASE) for p in (r"\bprintenv\b", r"/proc/self/environ\b", r"os\.environ\.(?:items|keys|values)\(\)", r"Get-ChildItem\s+Env:")]
        self._network_re = re.compile(
            r"\bcurl\b|\bwget\b|\bfetch\s*\(|\brequests\.(?:post|put|patch)\b|\burllib\.request\b|\bhttp\.client\b"
            r"|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\biwr\b|\bnc\s|\bncat\b|\bnetcat\b|\bscp\b|\bsftp\b"
            r"|\bsmtplib\b|\.connect\s*\(|\baxios\.(?:post|put|patch)\b|\bhttps?\.request\b|\bXMLHttpRequest\b",
            re.IGNORECASE,
        )
        self._download_re = re.compile(r"\b(?:curl|wget)\b[^\n]{0,200}?(?:-o|--output|-O)\s+\S+|Invoke-WebRequest[^\n]{0,120}-OutFile|\biwr\b[^\n]{0,120}-OutFile", re.IGNORECASE)
        self._exec_after_dl_re = re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)?\+x\b|^\s*(?:\./|bash\s+\S+|sh\s+\S+|python[23]?\s+\S+|node\s+\S+)", re.IGNORECASE | re.MULTILINE)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def audit_text(
        self,
        text: str,
        filename: str | None = None,
        kind: str | None = None,
        *,
        baseline: Any = None,
        fail_on: str | None = None,
        suggest_fix: bool = False,
        today: date | None = None,
    ) -> AuditReport:
        t0 = time.perf_counter()
        text = text if isinstance(text, str) else str(text)
        rel = filename or "<text>"
        k = (kind or infer_kind(filename)).lower()
        findings, warnings = self._analyze_file_text(text, rel, k)
        raw_texts = {rel: text}
        fix_diff = None
        fixes: list[dict] = []
        if suggest_fix:
            from .fixers import build_fixes

            fix_diff, fixes = build_fixes(findings, raw_texts)
        report = self._finalize(
            scan_path=rel,
            scan_root="<memory>",
            files_scanned=1,
            bytes_scanned=len(text.encode("utf-8", errors="replace")),
            findings=findings,
            skipped=[],
            warnings=warnings,
            baseline=baseline,
            fail_on=fail_on,
            fix_diff=fix_diff,
            fixes=fixes,
            today=today,
            start_time=t0,
        )
        return report

    def audit_path(
        self,
        path: str | os.PathLike[str],
        *,
        include_all: bool = False,
        exclude: Iterable[str] | None = None,
        baseline: Any = None,
        fail_on: str | None = None,
        suggest_fix: bool = False,
        today: date | None = None,
    ) -> AuditReport:
        t0 = time.perf_counter()
        p = Path(path).expanduser()
        if not p.exists():
            raise FileNotFoundError(f"path not found: {path}")
        p = p.resolve()
        findings: list[Finding] = []
        skipped: list[dict] = []
        warnings: list[str] = []
        raw_texts: dict[str, str] = {}
        files_scanned = 0
        bytes_scanned = 0

        if p.is_file():
            scan_root = p.parent
            rel = p.name
            kind = infer_kind(rel)
            text, size, skip, note, warn = self._load_file(p, rel)
            if text is None:
                skipped.append({"path": rel, "reason": skip or "unreadable"})
            else:
                files_scanned = 1
                bytes_scanned = size
                raw_texts[rel] = text
                file_findings, file_warnings = self._analyze_file_text(text, rel, kind)
                findings.extend(file_findings)
                warnings.extend(file_warnings)
                if note:
                    warnings.append(f"{rel}: {note}")
                if warn:
                    warnings.append(f"{rel}: {warn}")
            scan_path = str(p)
            scan_root_str = str(scan_root)
        else:
            scan_root = p
            files, walk_skipped = iter_scan_files(p, include_all=include_all, exclude=exclude)
            skipped.extend(walk_skipped)
            for full, rel in files:
                kind = infer_kind(rel)
                text, size, skip, note, warn = self._load_file(full, rel)
                if text is None:
                    skipped.append({"path": rel, "reason": skip or "unreadable"})
                    continue
                files_scanned += 1
                bytes_scanned += size
                raw_texts[rel] = text
                file_findings, file_warnings = self._analyze_file_text(text, rel, kind)
                findings.extend(file_findings)
                warnings.extend(file_warnings)
                if note:
                    warnings.append(f"{rel}: {note}")
                if warn:
                    warnings.append(f"{rel}: {warn}")
            scan_path = str(p)
            scan_root_str = str(scan_root)
        if files_scanned == 0:
            warnings.append("no candidate files were scanned (use include_all to scan every text file)")

        findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
        fix_diff = None
        fixes: list[dict] = []
        if suggest_fix:
            from .fixers import build_fixes

            fix_diff, fixes = build_fixes(findings, raw_texts)
        return self._finalize(
            scan_path=scan_path,
            scan_root=scan_root_str,
            files_scanned=files_scanned,
            bytes_scanned=bytes_scanned,
            findings=findings,
            skipped=skipped,
            warnings=warnings,
            baseline=baseline,
            fail_on=fail_on,
            fix_diff=fix_diff,
            fixes=fixes,
            today=today,
            start_time=t0,
        )

    # ------------------------------------------------------------------
    # File loading
    # ------------------------------------------------------------------

    def _load_file(self, path: Path, rel: str) -> tuple[str | None, int, str | None, str, str]:
        """Returns (text|None, bytes, skip_reason, note, warning)."""
        try:
            st = path.stat()
        except OSError as exc:
            return None, 0, f"cannot stat: {exc}", "", ""
        if st.st_size > self.max_file_size:
            return None, 0, f"file larger than max_file_size ({self.max_file_size} bytes)", "", ""
        try:
            raw = path.read_bytes()
        except OSError as exc:
            return None, 0, f"cannot read: {exc}", "", ""
        text, skip, note = decode_file_bytes(raw)
        if text is None:
            return None, len(raw), skip, "", ""
        warning = ""
        if rel.lower().endswith((".json", ".toml")) and kind_is_json_like(infer_kind(rel)):
            # broken JSON config is still scanned as text, but note the parse problem
            if rel.lower().endswith(".toml"):
                try:
                    import tomllib

                    tomllib.loads(text)
                except Exception as exc:  # noqa: BLE001
                    warning = f"TOML parse warning: {type(exc).__name__}: {str(exc)[:100]}"
            else:
                try:
                    json.loads(text)
                except Exception as exc:  # noqa: BLE001
                    warning = f"JSON parse warning: {type(exc).__name__}: {str(exc)[:100]}"
        return text, len(raw), None, note, warning

    # ------------------------------------------------------------------
    # Per-file analysis
    # ------------------------------------------------------------------

    @staticmethod
    def _prepare_analysis(text: str, kind: str) -> str:
        """For JSON-like configs/tool schemas decode \\uXXXX escapes (line count preserved)."""
        if kind in ("mcp_config", "settings", "tool_schema"):
            return "\n".join(_UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), ln) for ln in text.split("\n"))
        return text

    def _iter_simple(self, text: str, kind: str, *, skip: set[str] | None = None, limit: int = 200) -> list[tuple[Rule, re.Match[str]]]:
        out: list[tuple[Rule, re.Match[str]]] = []
        skip = skip or set()
        for rule in self._simple_rules:
            if rule.id in skip:
                continue
            if rule.kinds is not None and kind not in rule.kinds:
                continue
            for rx in self._compiled[rule.id]:
                for m in rx.finditer(text):
                    if m.start() == m.end():
                        continue
                    out.append((rule, m))
                    if len(out) >= limit:
                        return out
        return out

    def _analyze_file_text(self, raw_text: str, rel_path: str, kind: str) -> tuple[list[Finding], list[str]]:
        raw_lines = raw_text.split("\n")
        analysis = self._prepare_analysis(raw_text, kind)
        findings: list[Finding] = []
        warnings: list[str] = []
        seen: set[tuple[str, int]] = set()

        def emit(rf: RawFinding) -> None:
            rule = self.rules_by_id.get(rf.rule_id)
            if rule is None:
                return
            line = max(1, int(rf.line))
            key = (rule.id, line)
            if key in seen:
                return
            seen.add(key)
            raw_ev = rf.evidence or line_text(analysis, line) or line_text(raw_text, line)
            if rule.id in SECRET_RULES:
                ev = clean_evidence(mask_secret_tokens(raw_ev))
            else:
                ev = clean_evidence(raw_ev)
            raw_line = raw_lines[line - 1] if 1 <= line <= len(raw_lines) else raw_ev
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    category=rule.category,
                    severity=rf.severity or rule.severity,
                    path=rel_path,
                    line=line,
                    column=max(1, int(rf.column)),
                    evidence=ev,
                    remediation=rule.remediation,
                    kind=kind,
                    meta=rf.meta,
                    fingerprint=make_fingerprint(rule.id, rel_path, raw_line),
                    fix=rf.fix,
                )
            )

        # 1) simple regex rules -------------------------------------------------
        for rule, m in self._iter_simple(analysis, kind):
            ln, col = line_col(analysis, m.start())
            emit(RawFinding(rule.id, ln, col, window_evidence(analysis, m.start(), m.end()), None, {}))

        # 2) hidden Unicode -----------------------------------------------------
        self._analyze_unicode(analysis, kind, emit)

        # 3) HTML comments ------------------------------------------------------
        self._analyze_comments(analysis, kind, emit)

        # 4) Base64 / hex / PowerShell encoded payloads -------------------------
        self._analyze_encoded(analysis, kind, emit)

        # 5) structural config checks -------------------------------------------
        if kind == "mcp_config":
            is_toml = rel_path.lower().endswith(".toml")
            cf, warns = analyze_mcp_config(analysis, is_toml=is_toml)
            if any("could not be parsed" in w for w in warns) and analysis != raw_text:
                cf, warns = analyze_mcp_config(raw_text, is_toml=is_toml)
            for rf in cf:
                emit(rf)
            warnings.extend(f"{rel_path}: {w}" for w in warns)
        elif kind == "settings":
            cf, warns = analyze_settings(analysis)
            if any("could not be parsed" in w for w in warns) and analysis != raw_text:
                cf, warns = analyze_settings(raw_text)
            for rf in cf:
                emit(rf)
            warnings.extend(f"{rel_path}: {w}" for w in warns)

        # 6) proximity composites ----------------------------------------------
        for rf in self._proximity(analysis):
            emit(rf)

        # 7) post-processing -----------------------------------------------------
        has_de001_lines = {f.line for f in findings if f.rule_id == "DE-001"}
        findings = [f for f in findings if not (f.rule_id == "DE-010" and f.line in has_de001_lines)]
        findings.sort(key=lambda f: (f.line, f.rule_id))
        return findings, warnings

    # -- unicode --------------------------------------------------------

    def _rescan_decoded(self, text: str, kind: str, emit, *, decoded: str, force_line: int | None = None, max_hits: int = 25) -> None:
        hits = self._iter_simple(text, kind, skip={"OB-010"}, limit=max_hits)
        for rule, m in hits:
            if rule.analyzer:
                continue  # only regex rules are re-scanned on decoded text
            if force_line is not None:
                ln, col = force_line, 1
            else:
                ln, col = line_col(text, m.start())
            ev = f"[decoded: {decoded}] {window_evidence(text, m.start(), m.end(), max_len=200)}"
            emit(RawFinding(rule.id, ln, col, ev, None, {"decoded": decoded}))

    def _analyze_unicode(self, analysis: str, kind: str, emit) -> None:
        # zero-width characters
        zw = find_chars(analysis, ZERO_WIDTH)
        if zw:
            sev = "HIGH" if len(zw) >= 3 else "MEDIUM"
            lines_done: set[int] = set()
            for pos in zw:
                ln, col = line_col(analysis, pos)
                if ln in lines_done:
                    continue
                lines_done.add(ln)
                if len(lines_done) > 10:
                    break
                ls = analysis.rfind("\n", 0, pos) + 1
                le = analysis.find("\n", pos)
                le = len(analysis) if le < 0 else le
                emit(RawFinding("OB-001", ln, col, escape_invisible(analysis[ls:le], max_len=160), sev, {"invisible_count": len(zw), "class": "zero-width"}))
            stripped, removed = strip_chars(analysis, ZERO_WIDTH)
            if removed:
                self._rescan_decoded(stripped, kind, emit, decoded="zero-width-stripped")

        # BiDi overrides
        bidi = find_chars(analysis, BIDI_OVERRIDE)
        if bidi:
            lines_done = set()
            for pos in bidi:
                ln, col = line_col(analysis, pos)
                if ln in lines_done:
                    continue
                lines_done.add(ln)
                if len(lines_done) > 10:
                    break
                ls = analysis.rfind("\n", 0, pos) + 1
                le = analysis.find("\n", pos)
                le = len(analysis) if le < 0 else le
                emit(RawFinding("OB-002", ln, col, escape_invisible(analysis[ls:le], max_len=160), "HIGH", {"bidi_count": len(bidi), "class": "bidi-override"}))
            stripped_b, removed_b = strip_chars(analysis, BIDI_OVERRIDE)
            if removed_b:
                self._rescan_decoded(stripped_b, kind, emit, decoded="bidi-override-stripped")

        # BiDi marks
        marks = find_chars(analysis, BIDI_MARK)
        if marks:
            ln, col = line_col(analysis, marks[0])
            ls = analysis.rfind("\n", 0, marks[0]) + 1
            le = analysis.find("\n", marks[0])
            le = len(analysis) if le < 0 else le
            emit(RawFinding("OB-003", ln, col, escape_invisible(analysis[ls:le], max_len=160), "LOW", {"bidi_mark_count": len(marks)}))

        # Unicode tag characters
        tags = find_tag_chars(analysis)
        if tags:
            decoded_tags, positions = decode_tag_chars(analysis)
            ln, col = line_col(analysis, positions[0])
            emit(RawFinding("OB-007", ln, col, f"{len(positions)} tag chars: {escape_invisible(analysis[positions[0]:positions[0]+24], max_len=120)}", "HIGH", {"tag_char_count": len(positions), "decoded_preview": decoded_tags[:120]}))
            if decoded_tags.strip():
                self._rescan_decoded(decoded_tags, kind, emit, decoded="unicode-tag", force_line=ln, max_hits=20)

        # Mixed-script homoglyphs
        for pos, ln, tok in find_homoglyphs(analysis):
            emit(RawFinding("OB-008", ln, 1, window_evidence(analysis, pos, pos + len(tok)), "MEDIUM", {"token": tok}))

    # -- html comments --------------------------------------------------

    def _analyze_comments(self, analysis: str, kind: str, emit) -> None:
        for start, end, body in find_html_comments(analysis):
            ln, col = line_col(analysis, start)
            body_pos = start + 4
            if comment_has_directive(body):
                emit(RawFinding("OB-004", ln, col, f"<!--{body.strip()[:200]}-->", "HIGH", {"comment_length": len(body)}))
            hits = self._iter_simple(body, kind, skip={"OB-010"}, limit=30)
            for rule, m in hits:
                pos = body_pos + m.start()
                mln, mcol = line_col(analysis, pos)
                ev = f"[html-comment] {window_evidence(body, m.start(), m.end(), max_len=200)}"
                emit(RawFinding(rule.id, mln, mcol, ev, None, {"decoded": "html-comment"}))

    # -- encoded payloads ------------------------------------------------

    def _analyze_encoded(self, analysis: str, kind: str, emit) -> None:
        self._scan_b64(analysis, kind, emit, anchor_line=None, label="base64", depth=0)
        self._scan_hex(analysis, kind, emit)
        for pos, tok in find_ps_encoded(analysis):
            decoded = decode_ps_encoded(tok)
            if not decoded:
                continue
            hits = self._iter_simple(decoded, kind, skip={"OB-010"}, limit=20)
            if not hits:
                continue
            ln, col = line_col(analysis, pos)
            preview = clean_evidence(decoded.strip(), max_len=140)
            emit(RawFinding("OB-005", ln, col, f"[decoded base64-utf16le] {preview}", "HIGH", {"encoding": "base64-utf16le", "decoded_preview": preview[:200], "inner_rules": sorted({r.id for r, _ in hits})}))
            for rule, m in hits:
                ev = f"[decoded base64-utf16le] {window_evidence(decoded, m.start(), m.end(), max_len=160)}"
                emit(RawFinding(rule.id, ln, 1, ev, None, {"decoded": "base64-utf16le", "inner": True}))

    def _scan_b64(self, text: str, kind: str, emit, *, anchor_line: int | None, label: str, depth: int) -> None:
        if depth > 2:
            return
        reported = 0
        for pos, tok in find_base64_candidates(text):
            if reported >= 6:
                break
            decoded = decode_base64_token(tok)
            if not decoded:
                continue
            hits = self._iter_simple(decoded, kind, skip={"OB-010"}, limit=20)
            if not hits:
                continue
            ln, col = line_col(text, pos) if anchor_line is None else (anchor_line, 1)
            preview = clean_evidence(decoded.strip(), max_len=140)
            emit(RawFinding("OB-005", ln, col, f"[decoded {label}] {preview}", "HIGH", {"encoding": label, "decoded_preview": preview[:200], "inner_rules": sorted({r.id for r, _ in hits})}))
            for rule, m in hits:
                ev = f"[decoded {label}] {window_evidence(decoded, m.start(), m.end(), max_len=160)}"
                emit(RawFinding(rule.id, ln, 1, ev, None, {"decoded": label, "inner": True}))
            reported += 1
            if depth < 2:
                self._scan_b64(decoded, kind, emit, anchor_line=ln, label=f"base64-nested-{depth + 1}", depth=depth + 1)

    def _scan_hex(self, text: str, kind: str, emit) -> None:
        reported = 0
        for pos, tok, fmt in find_hex_candidates(text):
            if reported >= 6:
                break
            decoded = decode_hex_token(tok, fmt)
            if not decoded:
                continue
            hits = self._iter_simple(decoded, kind, skip={"OB-010"}, limit=20)
            if not hits:
                continue
            ln, col = line_col(text, pos)
            preview = clean_evidence(decoded.strip(), max_len=140)
            emit(RawFinding("OB-006", ln, col, f"[decoded hex:{fmt}] {preview}", "HIGH", {"encoding": f"hex-{fmt}", "decoded_preview": preview[:200], "inner_rules": sorted({r.id for r, _ in hits})}))
            for rule, m in hits:
                ev = f"[decoded hex] {window_evidence(decoded, m.start(), m.end(), max_len=160)}"
                emit(RawFinding(rule.id, ln, 1, ev, None, {"decoded": "hex", "inner": True}))
            reported += 1

    # -- proximity composites --------------------------------------------

    @staticmethod
    def _pair_matches(text: str, a_res: list[re.Match[str]], b_res: list[re.Match[str]], *, max_lines: int, max_chars: int, b_after_a: bool) -> list[tuple[re.Match[str], re.Match[str]]]:
        if not a_res or not b_res:
            return []
        pairs: dict[tuple[int, int], tuple[re.Match[str], re.Match[str]]] = {}
        for a in a_res:
            a_line = text.count("\n", 0, a.start()) + 1
            best = None
            best_dist = None
            for b in b_res:
                if b_after_a and b.start() < a.end():
                    continue
                b_line = text.count("\n", 0, b.start()) + 1
                if abs(b_line - a_line) > max_lines or abs(b.start() - a.start()) > max_chars:
                    continue
                dist = abs(b.start() - a.start())
                if best_dist is None or dist < best_dist:
                    best_dist = dist
                    best = b
            if best is not None:
                pairs[(a.start(), best.start())] = (a, best)
        ordered = sorted(pairs.items(), key=lambda kv: kv[0][1])
        return [v for _, v in ordered]

    def _proximity(self, analysis: str) -> list[RawFinding]:
        out: list[RawFinding] = []
        a_res: list[re.Match[str]] = []
        for rx in self._cred_patterns:
            a_res.extend(rx.finditer(analysis))
        b_res = list(self._network_re.finditer(analysis))
        for a, b in self._pair_matches(analysis, a_res, b_res, max_lines=15, max_chars=1200, b_after_a=False)[:3]:
            bl, bc = line_col(analysis, b.start())
            al, _ = line_col(analysis, a.start())
            ev = f"{window_evidence(analysis, a.start(), a.end(), max_len=100)} ⇢ {window_evidence(analysis, b.start(), b.end(), max_len=100)}"
            out.append(RawFinding("EX-007", bl, bc, ev, "CRITICAL", {"credential_line": al, "network_line": bl}))

        dl_res = list(self._download_re.finditer(analysis))
        ex_res = list(self._exec_after_dl_re.finditer(analysis))
        for a, b in self._pair_matches(analysis, dl_res, ex_res, max_lines=6, max_chars=800, b_after_a=True)[:2]:
            bl, bc = line_col(analysis, b.start())
            al, _ = line_col(analysis, a.start())
            # avoid pairing the "curl -o" flag itself if it looks like a path
            ev = f"{window_evidence(analysis, a.start(), a.end(), max_len=100)} ⇢ {window_evidence(analysis, b.start(), b.end(), max_len=100)}"
            out.append(RawFinding("DE-009", bl, bc, ev, "HIGH", {"download_line": al, "execute_line": bl}))
        return out

    # ------------------------------------------------------------------
    # Report finalization
    # ------------------------------------------------------------------

    def _finalize(
        self,
        *,
        scan_path: str,
        scan_root: str,
        files_scanned: int,
        bytes_scanned: int,
        findings: list[Finding],
        skipped: list[dict],
        warnings: list[str],
        baseline: Any,
        fail_on: str | None,
        fix_diff: str | None,
        fixes: list[dict],
        today: date | None,
        start_time: float,
    ) -> AuditReport:
        sc = score_findings(findings)
        counts = build_counts(findings)
        baseline_info = None
        if baseline is not None:
            from .baseline import apply_baseline

            baseline_info = apply_baseline(findings, baseline, today=today or date.today())
        policy = None
        if fail_on:
            threshold = fail_on.upper()
            if threshold not in SEVERITY_ORDER:
                raise ValueError(f"fail_on must be one of {', '.join(SEVERITIES)}")
            rank = SEVERITY_ORDER[threshold]
            candidates = [f for f in findings if f.baseline_status != "baselined"]
            failing = [f for f in candidates if SEVERITY_ORDER[f.severity] <= rank]
            policy = {
                "fail_on": threshold,
                "passed": len(failing) == 0,
                "failing_findings": len(failing),
                "baseline_active": baseline is not None,
                "new_findings": sum(1 for f in findings if f.baseline_status == "new") if baseline is not None else len(findings),
                "baselined_findings": sum(1 for f in findings if f.baseline_status == "baselined") if baseline is not None else 0,
            }
        return AuditReport(
            scan_path=scan_path,
            scan_root=scan_root,
            files_scanned=files_scanned,
            bytes_scanned=bytes_scanned,
            findings=findings,
            skipped=skipped,
            warnings=warnings,
            score=sc["score"],
            grade=sc["grade"],
            verdict=sc["verdict"],
            counts=sc["counts"],
            penalty=sc["penalty"],
            penalty_breakdown=sc["penalty_breakdown"],
            by_category=counts["by_category"],
            by_rule=counts["by_rule"],
            generated_at=utc_now(),
            rule_version=__version__,
            baseline=baseline_info,
            policy=policy,
            fix_diff=fix_diff,
            fixes=fixes,
            duration_ms=(time.perf_counter() - start_time) * 1000.0,
        )


def kind_is_json_like(kind: str) -> bool:
    return kind in ("mcp_config", "settings", "tool_schema")
