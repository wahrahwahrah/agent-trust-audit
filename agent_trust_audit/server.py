"""MCP stdio server (JSON-RPC 2.0) exposing the trust audit to agents.

Tools: ``audit_path``, ``audit_text``, ``list_rules``. The server only reads
files (static analysis, no code execution, no network).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any, BinaryIO, Callable

from . import __version__
from .baseline import Baseline, BaselineError
from .engine import AuditEngine, DEFAULT_MAX_FILE_SIZE
from .models import all_rules_json
from .report import render_text
from .rules import CATEGORIES, SEVERITIES

SERVER_NAME = "agent-trust-audit"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

PARSE_ERROR = object()
EOF = object()

KINDS = ["skill", "markdown", "mcp_config", "settings", "tool_schema", "prompt", "code", "other"]


class JsonRpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


@dataclass
class ToolResult:
    payload: dict | None = None
    text: str | None = None
    is_error: bool = False


@dataclass
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    handler: Callable[[dict], ToolResult]
    read_only: bool = True
    destructive: bool = False
    idempotent: bool = True
    open_world: bool = False

    def describe(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": self.idempotent,
                "openWorldHint": self.open_world,
            },
        }


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------


def read_message(stream: BinaryIO) -> Any:
    while True:
        line = stream.readline()
        if not line:
            return EOF
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except (ValueError, IndexError):
                return PARSE_ERROR
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if len(body) < length:
                return PARSE_ERROR
            try:
                return json.loads(body.decode("utf-8", errors="replace"))
            except (json.JSONDecodeError, ValueError):
                return PARSE_ERROR
        text = stripped.decode("utf-8", errors="replace")
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return PARSE_ERROR


def write_message(stream: BinaryIO, message: Any) -> None:
    stream.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    stream.flush()


def _validate_args(schema: dict, args: dict) -> dict:
    if not isinstance(args, dict):
        raise JsonRpcError(-32602, "Invalid params: arguments must be an object")
    out = dict(args)
    for req in schema.get("required", []):
        if req not in out:
            raise JsonRpcError(-32602, f"Invalid params: missing required argument '{req}'")
    props = schema.get("properties", {})
    for key, value in list(out.items()):
        spec = props.get(key)
        if not isinstance(spec, dict):
            continue
        t = spec.get("type")
        if t == "string" and not isinstance(value, str):
            raise JsonRpcError(-32602, f"Invalid params: '{key}' must be a string")
        if t == "integer":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise JsonRpcError(-32602, f"Invalid params: '{key}' must be an integer")
            if isinstance(value, float):
                if not value.is_integer():
                    raise JsonRpcError(-32602, f"Invalid params: '{key}' must be an integer")
                out[key] = int(value)
        if t == "boolean" and not isinstance(value, bool):
            raise JsonRpcError(-32602, f"Invalid params: '{key}' must be a boolean")
        if t == "array" and not isinstance(value, list):
            raise JsonRpcError(-32602, f"Invalid params: '{key}' must be an array")
        if "enum" in spec and value not in spec["enum"]:
            raise JsonRpcError(-32602, f"Invalid params: '{key}' must be one of {spec['enum']}")
    return out


class McpServer:
    def __init__(self, name: str, version: str, tools: list[Tool], *, instructions: str = "", title: str | None = None) -> None:
        self.name = name
        self.version = version
        self.title = title or name
        self.tools = {t.name: t for t in tools}
        self.tool_order = [t.name for t in tools]
        self.instructions = instructions

    def handle(self, message: Any) -> Any | None:
        if isinstance(message, list):
            if not message:
                return self._error(None, -32600, "Invalid Request: empty batch")
            responses = [self._handle_single(item) for item in message]
            responses = [r for r in responses if r is not None]
            return responses if responses else None
        return self._handle_single(message)

    def _error(self, req_id: Any, code: int, message: str, data: Any = None) -> dict:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _handle_single(self, msg: Any) -> dict | None:
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request: message must be an object")
        has_id = "id" in msg
        req_id = msg.get("id") if has_id else None
        if has_id and not (req_id is None or isinstance(req_id, (str, int))):
            return self._error(None, -32600, "Invalid Request: id must be a string, number or null")
        if msg.get("jsonrpc") != "2.0":
            return self._error(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'")
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: method must be a non-empty string")
        params = msg.get("params", {})
        if not has_id:
            return None
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._error(req_id, -32602, "Invalid params: params must be an object")
        try:
            result = self._dispatch(method, params)
        except JsonRpcError as exc:
            return self._error(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # pragma: no cover - defensive
            print(f"[{self.name}] internal error handling {method}: {exc!r}", file=sys.stderr)
            return self._error(req_id, -32603, f"Internal error: {exc}")
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _dispatch(self, method: str, params: dict) -> dict:
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
            return {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": self.name, "version": self.version, "title": self.title},
                "instructions": self.instructions,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [self.tools[name].describe() for name in self.tool_order]}
        if method == "tools/call":
            return self._call_tool(params)
        raise JsonRpcError(-32601, f"Method not found: {method}")

    def _call_tool(self, params: dict) -> dict:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise JsonRpcError(-32602, "Invalid params: tool name is required")
        tool = self.tools.get(name)
        if tool is None:
            raise JsonRpcError(-32602, f"Unknown tool: {name}")
        raw_args = params.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        args = _validate_args(tool.input_schema, raw_args)
        try:
            result = tool.handler(args)
        except JsonRpcError:
            raise
        except Exception as exc:  # tool-level error: keep the server alive
            return {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True}
        if result.is_error:
            return {"content": [{"type": "text", "text": result.text or "Tool error"}], "isError": True}
        payload = result.payload if result.payload is not None else {}
        text = result.text if result.text is not None else json.dumps(payload, ensure_ascii=False, indent=2)
        out: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
        if isinstance(payload, dict):
            out["structuredContent"] = payload
        return out

    def serve_stdio(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
        stdin = stdin or sys.stdin.buffer
        stdout = stdout or sys.stdout.buffer
        while True:
            msg = read_message(stdin)
            if msg is EOF:
                return 0
            if msg is PARSE_ERROR:
                write_message(stdout, self._error(None, -32700, "Parse error: invalid JSON"))
                continue
            response = self.handle(msg)
            if response is not None:
                write_message(stdout, response)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

_AUDIT_PATH_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "File or directory to scan (directory scans pick agent configs, SKILL.md files, prompts and tool schemas; set include_all for every text file)."},
        "include_all": {"type": "boolean", "default": False},
        "exclude": {"type": "array", "items": {"type": "string"}, "description": "Glob patterns (file name or relative path) to skip."},
        "fail_on": {"type": "string", "enum": [s.lower() for s in SEVERITIES], "description": "Policy threshold: pass/fail against findings at or above this severity."},
        "baseline": {"type": "string", "description": "Path to a .trust-audit-baseline.json file; when given only NEW findings count toward the policy gate."},
        "suggest_fix": {"type": "boolean", "default": False, "description": "Also return a unified-diff suggestion for mechanically fixable findings."},
    },
    "required": ["path"],
}

_AUDIT_TEXT_SCHEMA = {
    "type": "object",
    "properties": {
        "text": {"type": "string", "description": "Text content to scan (e.g. a SKILL.md or tool description snippet)."},
        "filename": {"type": "string", "description": "Optional file name; its extension/name selects the scan kind (SKILL.md, mcp.json, settings.json, tools.json, *.prompt, *.md, *.py …)."},
        "kind": {"type": "string", "enum": KINDS, "description": "Force the scan kind instead of inferring it from filename."},
        "fail_on": {"type": "string", "enum": [s.lower() for s in SEVERITIES]},
        "suggest_fix": {"type": "boolean", "default": False},
    },
    "required": ["text"],
}

_LIST_RULES_SCHEMA = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "enum": list(CATEGORIES.keys())},
    },
}


def build_audit_server(engine: AuditEngine | None = None) -> McpServer:
    engine = engine or AuditEngine()

    def t_audit_path(args: dict) -> ToolResult:
        baseline = None
        if args.get("baseline"):
            try:
                baseline = Baseline.load(args["baseline"])
            except BaselineError as exc:
                return ToolResult(is_error=True, text=f"Error: {exc}")
        try:
            report = engine.audit_path(
                args["path"],
                include_all=bool(args.get("include_all", False)),
                exclude=args.get("exclude"),
                baseline=baseline,
                fail_on=args.get("fail_on"),
                suggest_fix=bool(args.get("suggest_fix", False)),
            )
        except (FileNotFoundError, ValueError, BaselineError) as exc:
            return ToolResult(is_error=True, text=f"Error: {exc}")
        payload = report.to_dict()
        return ToolResult(payload=payload, text=render_text(report, color=False))

    def t_audit_text(args: dict) -> ToolResult:
        text = args["text"]
        if len(text) > engine.max_file_size:
            return ToolResult(is_error=True, text=f"Error: text exceeds max_file_size ({engine.max_file_size} bytes)")
        report = engine.audit_text(
            text,
            filename=args.get("filename"),
            kind=args.get("kind"),
            fail_on=args.get("fail_on"),
            suggest_fix=bool(args.get("suggest_fix", False)),
        )
        payload = report.to_dict()
        return ToolResult(payload=payload, text=render_text(report, color=False))

    def t_list_rules(args: dict) -> ToolResult:
        rules = all_rules_json(args.get("category"))
        payload = {"count": len(rules), "rules": rules}
        lines = [f"{r['id']}  [{r['severity']:8s}] {r['category']:20s} {r['title']}" for r in rules]
        return ToolResult(payload=payload, text="\n".join(lines))

    tools = [
        Tool(
            name="audit_path",
            title="Audit a file or directory for agent-security risks",
            description=(
                "Statically scan SKILL.md, mcp.json/.mcp.json, Claude/Cursor/Codex settings, tool schemas and prompt files "
                "for prompt injection, hidden/obfuscated content, credential exfiltration, dangerous commands and MCP "
                "supply-chain / over-privilege issues. Returns a trust score (0-100), severity-ranked findings with "
                "line numbers, evidence and remediation, and optional baseline-gated policy result and fix diff."
            ),
            input_schema=_AUDIT_PATH_SCHEMA,
            handler=t_audit_path,
            read_only=True,
            destructive=False,
            open_world=False,
        ),
        Tool(
            name="audit_text",
            title="Audit a text snippet",
            description="Audit an in-memory text snippet (filename/kind infer the file type). Same rules and scoring as audit_path.",
            input_schema=_AUDIT_TEXT_SCHEMA,
            handler=t_audit_text,
            read_only=True,
            destructive=False,
            open_world=False,
        ),
        Tool(
            name="list_rules",
            title="List detection rules",
            description="List every detection rule with id, category, default severity, description, remediation and type (regex/analyzer).",
            input_schema=_LIST_RULES_SCHEMA,
            handler=t_list_rules,
            read_only=True,
            destructive=False,
            open_world=False,
        ),
    ]
    instructions = (
        "agent-trust-audit statically reviews agent-facing files (SKILL.md, MCP configs, Claude/Cursor/Codex settings, "
        "tool schemas, prompts) for prompt injection, hidden Unicode/HTML-comment/Base64 payloads, credential access & "
        "exfiltration, dangerous execution/persistence and MCP supply-chain issues. Call audit_path on a repo or file to "
        "get a trust score and cited findings; use audit_text for a snippet; list_rules explains the rule catalog. "
        "baseline + fail_on implement CI regression gating (only new findings fail). No files are modified and nothing is executed."
    )
    return McpServer(SERVER_NAME, __version__, tools, instructions=instructions, title="Agent Trust Audit MCP")
