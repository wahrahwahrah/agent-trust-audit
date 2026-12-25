from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_trust_audit.engine import AuditEngine

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = REPO_ROOT / "tests" / "corpus"
LABELS_PATH = CORPUS_DIR / "labels.json"


@pytest.fixture(scope="session")
def engine() -> AuditEngine:
    return AuditEngine()


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    r = tmp_path / "root"
    r.mkdir()
    return r


@pytest.fixture()
def corpus_dir() -> Path:
    return CORPUS_DIR


@pytest.fixture()
def labels_path() -> Path:
    return LABELS_PATH


def write(root: Path, rel: str, content: str | bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def rules_of(report) -> set[str]:
    return {f.rule_id for f in report.findings}


def by_rule(report, rule_id: str):
    return [f for f in report.findings if f.rule_id == rule_id]


class McpProcess:
    """Minimal stdio MCP client for `python -m agent_trust_audit serve`."""

    def __init__(self):
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get("PYTHONPATH", "")}
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "agent_trust_audit", "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(REPO_ROOT),
            env=env,
        )
        self._q: "queue.Queue[bytes | None]" = queue.Queue()
        self._t = threading.Thread(target=self._reader, daemon=True)
        self._t.start()
        self.stderr_lines: list[bytes] = []
        self._et = threading.Thread(target=self._err_reader, daemon=True)
        self._et.start()
        self._next_id = 0

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._q.put(line)
        self._q.put(None)

    def _err_reader(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_lines.append(line)

    def send_raw(self, raw: bytes | str) -> None:
        assert self.proc.stdin is not None
        data = raw.encode("utf-8") if isinstance(raw, str) else raw
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, obj: Any) -> None:
        self.send_raw(json.dumps(obj, ensure_ascii=False) + "\n")

    def recv(self, timeout: float = 20.0) -> Any:
        try:
            line = self._q.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(f"no MCP response in {timeout}s; stderr={b''.join(self.stderr_lines).decode(errors='replace')[-1500:]}")
        if line is None:
            return None
        return json.loads(line.decode("utf-8"))

    def request(self, method: str, params: dict | None = None, timeout: float = 20.0) -> dict:
        self._next_id += 1
        rid = self._next_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        resp = self.recv(timeout=timeout)
        assert resp is not None
        assert resp.get("id") == rid, resp
        return resp

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        resp = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        assert "result" in resp, resp
        return resp["result"]

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


@pytest.fixture()
def mcp():
    p = McpProcess()
    yield p
    p.close()
