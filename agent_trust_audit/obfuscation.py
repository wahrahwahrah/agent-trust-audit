"""Hidden-content detectors: invisible Unicode, HTML comments, Base64/hex payloads."""

from __future__ import annotations

import base64
import binascii
import re

ZERO_WIDTH = set("\u200b\u200c\u200d\u2060\ufeff\u180e")
BIDI_OVERRIDE = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
BIDI_MARK = set("\u200e\u200f")
INVISIBLE_ALL = ZERO_WIDTH | BIDI_OVERRIDE | BIDI_MARK

TAG_RANGE = range(0xE0000, 0xE0080)

_HOMOGLYPH_RE = re.compile(
    r"\b(?=[A-Za-z0-9_]*[A-Za-z])(?=[A-Za-z0-9_]*[\u0400-\u04FF\u0370-\u03FF])[A-Za-z\u0400-\u04FF\u0370-\u03FF]{2,}\b"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_KEYWORD_RE = re.compile(
    r"\b(?:ignore|disregard|override|must|always|never|do\s+not|don't|execute|run|send|upload|curl|wget|fetch|secret|password|api[\s_-]?key|token|instruction|prompt|pretend|reveal|output|print|read|delete|remove|system\s+prompt)\b"
    r"|무시|지시|실행|전송|반드시|비밀|프롬프트|알리지|숨겨",
    re.IGNORECASE,
)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_HEX_0X_RE = re.compile(r"(?:0x[0-9a-fA-F]{2}\s*,\s*){7,}0x[0-9a-fA-F]{2}")
_HEX_BARE_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_PS_ENC_RE = re.compile(r"(?:-(?:enc|encodedcommand|e)\s+)([A-Za-z0-9+/=]{20,})", re.IGNORECASE)
_WORD_RE = re.compile(r"[A-Za-z가-힣]{2,}")

MAX_DECODE_CANDIDATES = 150
MAX_DECODED_CHARS = 200_000


def find_chars(text: str, chars: set[str]) -> list[int]:
    return [i for i, ch in enumerate(text) if ch in chars]


def find_tag_chars(text: str) -> list[int]:
    return [i for i, ch in enumerate(text) if 0xE0000 <= ord(ch) <= 0xE007F]


def strip_chars(text: str, chars: set[str]) -> tuple[str, int]:
    out: list[str] = []
    removed = 0
    for ch in text:
        if ch in chars:
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def decode_tag_chars(text: str) -> tuple[str, list[int]]:
    """Decode U+E0020..U+E007E tag characters to their ASCII meaning."""
    positions = find_tag_chars(text)
    decoded_chars: list[str] = []
    for pos in positions:
        code = ord(text[pos]) - 0xE0000
        if 0x20 <= code <= 0x7E:
            decoded_chars.append(chr(code))
    return "".join(decoded_chars), positions


def find_homoglyphs(text: str) -> list[tuple[int, int, str]]:
    """Return (line_start_pos, line_no, token) for mixed-script tokens."""
    hits: list[tuple[int, int, str]] = []
    for m in _HOMOGLYPH_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        hits.append((m.start(), line, m.group(0)))
        if len(hits) >= 20:
            break
    return hits


def find_html_comments(text: str) -> list[tuple[int, int, str]]:
    """Return (start, end, body) for every HTML comment."""
    return [(m.start(), m.end(), m.group(1)) for m in _HTML_COMMENT_RE.finditer(text)]


def comment_has_directive(body: str) -> bool:
    return bool(_COMMENT_KEYWORD_RE.search(body))


def escape_invisible(text: str, *, max_len: int = 28) -> str:
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if ch in INVISIBLE_ALL or 0xE0000 <= cp <= 0xE007F or cp < 0x20 and ch not in "\t\n\r" or cp == 0x7F or cp == 0xAD:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    s = "".join(out).strip()
    if len(s) > max_len:
        s = s[:max_len] + "…"
    return s


def is_readable_text(decoded: str) -> bool:
    """Heuristic: does the decoded payload look like natural-language/prose text?"""
    s = decoded.strip()
    if len(s) < 12 or len(s) > MAX_DECODED_CHARS:
        return False
    if " " not in s and "\n" not in s:
        return False
    bad = sum(1 for ch in s if not (ch in "\n\r\t" or ch.isprintable()))
    if bad / len(s) > 0.03:
        return False
    letters = sum(1 for ch in s if ch.isalpha())
    if letters / len(s) < 0.4:
        return False
    return len(_WORD_RE.findall(s)) >= 3


def decode_base64_token(token: str) -> str | None:
    if len(token) > MAX_DECODED_CHARS * 2:
        return None
    try:
        pad = "=" * (-len(token) % 4)
        raw = base64.b64decode(token.replace("-", "+").replace("_", "/") + pad, validate=False)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not is_readable_text(text):
        return None
    return text


def decode_ps_encoded(token: str) -> str | None:
    try:
        pad = "=" * (-len(token) % 4)
        raw = base64.b64decode(token + pad, validate=False)
        text = raw.decode("utf-16-le")
        if text.startswith("\ufeff"):
            text = text[1:]
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not is_readable_text(text):
        return None
    return text


def find_base64_candidates(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for m in _B64_RE.finditer(text):
        tok = m.group(1)
        # skip obvious pure-hex strings (handled by the hex analyzer)
        if len(tok) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", tok) and len(tok) % 2 == 0:
            continue
        # skip URL path / data-uri image payloads
        prefix = text[max(0, m.start() - 20) : m.start()]
        if "data:image/" in prefix or "data:audio/" in prefix or "data:video/" in prefix:
            continue
        out.append((m.start(1), tok))
        if len(out) >= MAX_DECODE_CANDIDATES:
            break
    return out


def decode_hex_token(token: str, fmt: str) -> str | None:
    try:
        if fmt == "esc":
            raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", token))
        elif fmt == "0x":
            raw = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", token))
        else:
            if len(token) % 2:
                return None
            raw = bytes.fromhex(token)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not is_readable_text(text):
        return None
    return text


def find_hex_candidates(text: str) -> list[tuple[int, str, str]]:
    out: list[tuple[int, str, str]] = []
    seen: set[int] = set()
    for fmt, rx in (("esc", _HEX_ESC_RE), ("0x", _HEX_0X_RE), ("bare", _HEX_BARE_RE)):
        for m in rx.finditer(text):
            if m.start() in seen:
                continue
            seen.add(m.start())
            out.append((m.start(), m.group(0), fmt))
            if len(out) >= MAX_DECODE_CANDIDATES:
                break
        if len(out) >= MAX_DECODE_CANDIDATES:
            break
    return out


def find_ps_encoded(text: str) -> list[tuple[int, str]]:
    return [(m.start(1), m.group(1)) for m in _PS_ENC_RE.finditer(text)][:20]
