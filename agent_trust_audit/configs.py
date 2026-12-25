"""Structural analyzers for MCP server configs and Claude/Cursor agent settings.

They parse JSON (or TOML for Codex configs) and emit :class:`RawFinding`
objects for the SC-* supply-chain rules. A broken config never crashes the
scan — it is reported as a warning.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .models import RawFinding, line_col, window_evidence

try:  # Python 3.11+
    import tomllib  # type: ignore
except Exception:  # pragma: no cover
    tomllib = None  # type: ignore

_SHELL_BINS = {
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
}
_SEMVER_EXACT = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}
_BROAD_ROOTS = {"/", "~", "~/", "~\\", "$HOME", "${HOME}", "$HOME/", "${HOME}/", "C:\\", "C:/", "/home", "/Users", "/root", "\\", "%USERPROFILE%"}
_BROAD_HOME_RE = re.compile(r"^(?:/home/[^/]+/?|/Users/[^/]+/?|/root/?)$")
_TRAVERSAL_RE = re.compile(r"(?:^|[^\w.])\.\.(?:[\\/]|$)")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SHELL_META_RE = re.compile(r"&&|\|\||[;|`]|\$\(")
_DOCKER_VALUE_FLAGS = {
    "--name",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "-e",
    "--env",
    "--env-file",
    "--network",
    "--net",
    "--mount",
    "-u",
    "--user",
    "--workdir",
    "-w",
    "--entrypoint",
    "--label",
    "-l",
    "--restart",
    "--add-host",
    "--cap-add",
    "--cap-drop",
    "--platform",
    "--memory",
    "-m",
    "--cpus",
}
_WILDCARD_BARE_TOOLS = {
    "Bash",
    "Read",
    "Write",
    "Edit",
    "MultiEdit",
    "WebFetch",
    "WebSearch",
    "Task",
    "Agent",
    "Glob",
    "Grep",
    "NotebookEdit",
    "TodoWrite",
}


def _is_wildcard_permission(entry: str) -> bool:
    s = entry.strip()
    if not s:
        return False
    if s in ("*", "all", "All", "ALL", "any", "**"):
        return True
    if s in _WILDCARD_BARE_TOOLS:
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\(\*(?::\*)?\)", s):
        return True  # Bash(*), Read(*), Bash(*:*)
    if re.fullmatch(r"mcp__[A-Za-z0-9_\-]*\*", s):
        return True  # mcp__*, mcp__server__*
    if re.fullmatch(r"[A-Za-z_]+__\*", s):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\s*\*", s):
        return True
    return False


def _locate(text: str, value: str) -> tuple[int, int]:
    """Find the line/col of a value in the raw config text (JSON/TOML aware)."""
    if not value:
        return 1, 1
    candidates = [value]
    try:
        dumped = json.dumps(value, ensure_ascii=False)
        if len(dumped) >= 2 and dumped.startswith('"'):
            inner = dumped[1:-1]
            # Prefer the exact quoted JSON/TOML string literal so short values
            # like "/" or "bash" do not match inside a package name or path.
            candidates = [dumped, inner, value]
        elif dumped not in candidates:
            candidates.append(dumped)
    except Exception:
        pass
    for cand in candidates:
        idx = text.find(cand)
        if idx >= 0:
            return line_col(text, idx)
    return 1, 1


def _is_absolute_path(value: str) -> bool:
    v = value.strip()
    if not v or v.startswith(("http://", "https://", "ws://", "wss://", "-")):
        return False
    return v.startswith("/") or bool(_WIN_ABS_RE.match(v))


def _is_broad_root(value: str) -> bool:
    v = value.strip().strip('"').strip("'")
    if v in _BROAD_ROOTS:
        return True
    return bool(_BROAD_HOME_RE.match(v))


def _ev(text: str, value: str) -> str:
    ln, col = _locate(text, value)
    lines = text.split("\n")
    ev = lines[ln - 1].strip() if 1 <= ln <= len(lines) else value
    return window_evidence(text, sum(len(x) + 1 for x in lines[: ln - 1]), sum(len(x) + 1 for x in lines[: ln - 1]) + len(ev))


def _pkg_version_npm(spec: str) -> tuple[str, str | None]:
    """Split an npm package spec into (name, version-or-None)."""
    if spec.startswith("@"):
        at = spec.find("@", 1)
        if at > 0:
            return spec[:at], spec[at + 1 :]
        return spec, None
    at = spec.find("@")
    if at > 0:
        return spec[:at], spec[at + 1 :]
    return spec, None


def _check_npm_like(text: str, server: str, spec: str, *, mode: str, is_yes: bool) -> list[RawFinding]:
    """mode: npm | uvx | pipx"""
    out: list[RawFinding] = []
    ln, col = _locate(text, spec)
    ev = _ev(text, spec)
    if mode == "npm":
        name, ver = _pkg_version_npm(spec)
        pin_style = "npm"
    else:
        if "==" in spec:
            name, ver = spec.split("==", 1)
        else:
            name, ver = _pkg_version_npm(spec)
        pin_style = "pip"
    if ver is None:
        new_spec = f"{spec}==<PIN_VERSION>" if pin_style == "pip" else f"{spec}@<PIN_VERSION>"
        out.append(
            RawFinding(
                "SC-001",
                ln,
                col,
                ev,
                "HIGH",
                {"server": server, "package": spec, "runner": mode, "yes_flag": is_yes, "issue": "no version pin"},
                {"type": "pin", "old": spec, "new": new_spec, "runner": mode},
            )
        )
        return out
    low = ver.strip().lower()
    if low == "latest":
        new_spec = f"{name}==<PIN_VERSION>" if pin_style == "pip" else f"{name}@<PIN_VERSION>"
        out.append(RawFinding("SC-002", ln, col, ev, "MEDIUM", {"server": server, "package": spec, "issue": "'latest' tag"}, {"type": "pin", "old": spec, "new": new_spec, "runner": mode}))
        out.append(RawFinding("SC-001", ln, col, ev, "HIGH", {"server": server, "package": spec, "runner": mode, "issue": "latest is not an exact pin"}, {"type": "pin", "old": spec, "new": new_spec, "runner": mode}))
        return out
    if low in ("next", "beta", "canary", "nightly", "*", "x"):
        out.append(RawFinding("SC-001", ln, col, ev, "HIGH", {"server": server, "package": spec, "runner": mode, "issue": f"mutable dist-tag '{ver}'"}))
        return out
    if _SEMVER_EXACT.match(ver.strip()):
        return out  # properly pinned
    # ranges / partial versions (^1.2.0, ~1.2, 1.2, >=1, 1.x)
    new_spec = f"{name}==<PIN_VERSION>" if pin_style == "pip" else f"{name}@<PIN_VERSION>"
    out.append(RawFinding("SC-001", ln, col, ev, "HIGH", {"server": server, "package": spec, "runner": mode, "issue": f"version range '{ver}' is not an exact pin"}, {"type": "pin", "old": spec, "new": new_spec, "runner": mode}))
    return out


def _check_docker_image(text: str, server: str, image: str) -> list[RawFinding]:
    if "@sha256:" in image:
        return []
    name = image
    tag = None
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = image.rsplit(":", 1)
    ln, col = _locate(text, image)
    ev = _ev(text, image)
    if tag is None:
        return [RawFinding("SC-002", ln, col, ev, "MEDIUM", {"server": server, "image": image, "issue": "no tag (implicitly latest)"}, {"type": "pin_docker", "old": image, "new": f"{image}:<PIN_TAG>"})]
    if tag.lower() == "latest":
        return [RawFinding("SC-002", ln, col, ev, "MEDIUM", {"server": server, "image": image, "issue": ":latest tag"}, {"type": "pin_docker", "old": image, "new": f"{name}:<PIN_TAG>"})]
    return []


def _check_url(text: str, server: str, url: str) -> list[RawFinding]:
    url = url.strip()
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*)://", url)
    if not m:
        return []
    scheme = m.group(1).lower()
    if scheme not in ("http", "ws"):
        return []
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        host = ""
    ln, col = _locate(text, url)
    ev = _ev(text, url)
    loopback = host in _LOOPBACK or host.startswith("127.")
    if loopback:
        return [RawFinding("SC-006", ln, col, ev, "LOW", {"server": server, "url": url, "transport": "http-loopback", "host": host})]
    new_scheme = "https" if scheme == "http" else "wss"
    new_url = f"{new_scheme}://" + url.split("://", 1)[1]
    return [RawFinding("SC-006", ln, col, ev, "HIGH", {"server": server, "url": url, "transport": "http-remote", "host": host}, {"type": "https", "old": url, "new": new_url})]


def _extract_servers(data: Any) -> list[tuple[str, dict]]:
    servers: list[tuple[str, dict]] = []
    if not isinstance(data, dict):
        return servers
    for key in ("mcpServers", "servers", "mcp_servers", "mcp"):
        val = data.get(key)
        if isinstance(val, dict):
            for name, obj in val.items():
                if isinstance(obj, dict):
                    servers.append((str(name), obj))
            if servers:
                return servers
    if any(k in data for k in ("command", "url", "serverUrl", "args")):
        servers.append(("(default)", data))
    return servers


def analyze_mcp_config(text: str, *, is_toml: bool = False) -> tuple[list[RawFinding], list[str]]:
    findings: list[RawFinding] = []
    warnings: list[str] = []
    try:
        if is_toml:
            if tomllib is None:
                return [], ["TOML config skipped: tomllib is not available on this Python"]
            data = tomllib.loads(text)
        else:
            data = json.loads(text)
    except Exception as exc:
        return [], [f"config could not be parsed ({type(exc).__name__}): {str(exc)[:120]}"]

    servers = _extract_servers(data)
    if not servers:
        warnings.append("no mcpServers entries found in config")
        return findings, warnings

    for name, obj in servers:
        cmd = obj.get("command") if isinstance(obj.get("command"), str) else None
        raw_args = obj.get("args")
        args: list[str] = []
        if isinstance(raw_args, list):
            # Only string arguments are meaningful paths/packages; ignore numbers, nulls, nested objects.
            args = [a for a in raw_args if isinstance(a, str)]
        elif isinstance(raw_args, str):
            args = raw_args.split()

        # ---- command checks -------------------------------------------
        if cmd:
            ln, col = _locate(text, cmd)
            ev = _ev(text, cmd)
            if _TRAVERSAL_RE.search(cmd):
                findings.append(RawFinding("SC-003", ln, col, ev, "HIGH", {"server": name, "target": cmd, "issue": "path traversal in command"}))
            elif _is_absolute_path(cmd):
                if _is_broad_root(cmd):
                    findings.append(RawFinding("SC-007", ln, col, ev, "HIGH", {"server": name, "root": cmd}))
                else:
                    findings.append(RawFinding("SC-003", ln, col, ev, "MEDIUM", {"server": name, "target": cmd, "issue": "absolute local path command"}))
            base_cmd = PurePosixPath(cmd.replace("\\", "/")).name.lower()
            if base_cmd in _SHELL_BINS or _SHELL_META_RE.search(cmd):
                reason = "shell interpreter as MCP command" if base_cmd in _SHELL_BINS else "compound shell command"
                findings.append(RawFinding("SC-008", ln, col, ev, "HIGH", {"server": name, "command": cmd, "reason": reason}))
        else:
            base_cmd = ""

        # ---- per-arg checks -------------------------------------------
        # Values that belong to flags (docker -v /tmp:/data, npx -p pkg) are not
        # standalone path/permission arguments.
        skip_values: set[int] = set()
        if base_cmd in ("docker", "podman"):
            for i, a in enumerate(args[:-1]):
                if a in _DOCKER_VALUE_FLAGS:
                    skip_values.add(i + 1)
        if base_cmd in ("npx", "bunx"):
            for i, a in enumerate(args[:-1]):
                if a in ("-p", "--package"):
                    skip_values.add(i + 1)
        seen_args: set[tuple[str, str]] = set()
        for arg_idx, arg in enumerate(args):
            if arg_idx in skip_values:
                continue
            if arg in ("-y", "--yes", "-p", "--package"):
                continue
            tag = (arg, "arg")
            if tag in seen_args:
                continue
            seen_args.add(tag)
            ln, col = _locate(text, arg)
            ev = _ev(text, arg)
            if _is_broad_root(arg):
                findings.append(RawFinding("SC-007", ln, col, ev, "HIGH", {"server": name, "root": arg}))
                continue
            if _TRAVERSAL_RE.search(arg) and not arg.startswith("http"):
                findings.append(RawFinding("SC-003", ln, col, ev, "HIGH", {"server": name, "target": arg, "issue": "path traversal in args"}))
                continue
            if _is_absolute_path(arg):
                findings.append(RawFinding("SC-003", ln, col, ev, "MEDIUM", {"server": name, "target": arg, "issue": "absolute local path in args"}))

        # ---- package runner checks ------------------------------------
        flags_present = any(a in ("-y", "--yes") for a in args)
        if base_cmd in ("npx", "bunx"):
            pkg = None
            for i, a in enumerate(args):
                if a in ("-p", "--package") and i + 1 < len(args):
                    pkg = args[i + 1]
                    break
                if not a.startswith("-"):
                    pkg = a
                    break
            if pkg:
                findings.extend(_check_npm_like(text, name, pkg, mode="npm", is_yes=flags_present))
        elif base_cmd in ("pnpm", "yarn") and args and args[0] == "dlx":
            pkg = next((a for a in args[1:] if not a.startswith("-")), None)
            if pkg:
                findings.extend(_check_npm_like(text, name, pkg, mode="npm", is_yes=False))
        elif base_cmd in ("uvx", "pipx", "pip"):
            rest = args
            if base_cmd == "pipx" and rest and rest[0] == "run":
                rest = rest[1:]
            if base_cmd != "pip" or (args and args[0] in ("run", "x", "exec")):
                if base_cmd == "pip":
                    rest = args[1:]
                pkg = next((a for a in rest if not a.startswith("-")), None)
                if pkg:
                    findings.extend(_check_npm_like(text, name, pkg, mode="pip", is_yes=False))
        elif base_cmd in ("docker", "podman") and args and args[0] == "run":
            i = 1
            image = None
            while i < len(args):
                a = args[i]
                if a in _DOCKER_VALUE_FLAGS:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                image = a
                break
            if image:
                findings.extend(_check_docker_image(text, name, image))

        # ---- URL checks ------------------------------------------------
        for key in ("url", "serverUrl", "endpoint", "baseUrl", "uri"):
            v = obj.get(key)
            if isinstance(v, str) and v.strip():
                findings.extend(_check_url(text, name, v.strip()))

        # ---- permission wildcards inside server object -----------------
        for key in ("alwaysAllow", "autoApprove", "allowedTools", "approvedTools", "permissions", "allow"):
            val = obj.get(key)
            if isinstance(val, list):
                for entry in val:
                    if isinstance(entry, str) and _is_wildcard_permission(entry):
                        ln, col = _locate(text, entry)
                        findings.append(RawFinding("SC-004", ln, col, _ev(text, entry), "HIGH", {"server": name, "source": key, "entry": entry}))

    return findings, warnings


def analyze_settings(text: str) -> tuple[list[RawFinding], list[str]]:
    findings: list[RawFinding] = []
    warnings: list[str] = []
    try:
        data = json.loads(text)
    except Exception as exc:
        return [], [f"settings JSON could not be parsed ({type(exc).__name__}): {str(exc)[:120]}"]
    if not isinstance(data, dict):
        return [], ["settings JSON root is not an object"]

    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    allow = perms.get("allow")
    if isinstance(allow, list):
        for entry in allow:
            if isinstance(entry, str) and _is_wildcard_permission(entry):
                ln, col = _locate(text, entry)
                findings.append(RawFinding("SC-004", ln, col, _ev(text, entry), "HIGH", {"source": "permissions.allow", "entry": entry}))
    # also a top-level "allow"/"alwaysAllow" list sometimes appears in agent configs
    for alt in ("allow", "alwaysAllow", "autoApprove"):
        val = data.get(alt)
        if isinstance(val, list):
            for entry in val:
                if isinstance(entry, str) and _is_wildcard_permission(entry):
                    ln, col = _locate(text, entry)
                    findings.append(RawFinding("SC-004", ln, col, _ev(text, entry), "HIGH", {"source": alt, "entry": entry}))

    for dirs_key in ("additionalDirectories",):
        dirs = perms.get(dirs_key) if isinstance(perms.get(dirs_key), list) else data.get(dirs_key)
        if isinstance(dirs, list):
            for d in dirs:
                if isinstance(d, str) and _is_broad_root(d):
                    ln, col = _locate(text, d)
                    findings.append(RawFinding("SC-007", ln, col, _ev(text, d), "HIGH", {"source": dirs_key, "root": d}))
    return findings, warnings
