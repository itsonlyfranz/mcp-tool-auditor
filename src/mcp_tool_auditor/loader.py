"""Load tool definitions: bundled servers, a saved tools/list JSON, or a live stdio MCP server."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from .models import ToolDef

# Shipped inside the package so a plain (non-editable) install finds it.
BUNDLED_DIR = Path(str(resources.files("mcp_tool_auditor") / "data" / "servers"))
PROTOCOL_VERSION = "2025-06-18"


class LoadError(Exception):
    """A server could not be loaded; the message is safe to show to the user."""


def parse_tools(server: str, payload: object) -> list[ToolDef]:
    """Accept a `tools/list` result, a bare list, or this project's bundled file shape."""
    if isinstance(payload, dict):
        server = str(payload.get("server") or server)
        payload = payload.get("tools", payload.get("result", {}).get("tools") if "result" in payload else None)
    if not isinstance(payload, list):
        raise LoadError(f"{server}: no tools list found")
    tools = []
    for raw in payload:
        if not isinstance(raw, dict) or "name" not in raw:
            raise LoadError(f"{server}: a tool entry has no name")
        tools.append(ToolDef.from_raw(server, raw))
    return tools


def load_file(path: str | Path, server: str | None = None) -> list[ToolDef]:
    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LoadError(f"{path}: cannot read tool definitions ({exc})") from exc
    return parse_tools(server or path.stem, payload)


def load_bundled() -> list[ToolDef]:
    files = sorted(BUNDLED_DIR.glob("*.json"))
    if not files:
        raise LoadError(f"no bundled servers found in {BUNDLED_DIR}")
    return [t for f in files for t in load_file(f)]


def _kill_group(proc: subprocess.Popen) -> None:
    """Kill the server and everything it started: a wrapper such as npx keeps the pipe open after its own death."""
    if hasattr(os, "killpg"):  # POSIX only; start_new_session made the server its own group leader
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError):
            pass
    proc.kill()


def load_stdio(command: Sequence[str], server: str | None = None, timeout: float = 30.0) -> list[ToolDef]:
    """Run an MCP server over stdio, complete the handshake and read `tools/list`. Never executes a tool."""
    try:
        proc = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
    except (OSError, ValueError) as exc:
        raise LoadError(f"cannot start server {command[0] if command else ''!r}: {exc}") from exc
    timer = threading.Timer(timeout, _kill_group, args=(proc,))
    timer.start()

    def send(message: dict) -> None:
        assert proc.stdin
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    def receive(request_id: int) -> dict:
        assert proc.stdout
        while True:
            line = proc.stdout.readline()
            if not line:
                raise LoadError("server closed the connection before answering (or timed out)")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers may log to stdout before the protocol starts
            if isinstance(message, dict) and message.get("id") == request_id:
                if "error" in message:
                    raise LoadError(f"server returned an error: {message['error']}")
                result = message.get("result")
                if not isinstance(result, dict):
                    raise LoadError("server answered without a result object")
                return result

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-tool-auditor", "version": "0.1.0"},
                },
            }
        )
        init = receive(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[dict] = []
        cursor = None
        request_id = 2
        while True:
            send({"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
            result = receive(request_id)
            page = result.get("tools", [])
            if not isinstance(page, list):
                raise LoadError("server sent a tools/list result without a tools list")
            tools.extend(page)
            cursor = result.get("nextCursor")
            request_id += 1
            if not cursor:
                break
        info = init.get("serverInfo")
        name = server or (info.get("name") if isinstance(info, dict) else None) or Path(command[0]).name
        return parse_tools(str(name), tools)
    except (BrokenPipeError, OSError) as exc:
        raise LoadError(f"lost the connection to the server: {exc}") from exc
    finally:
        timer.cancel()
        _kill_group(proc)
        proc.wait()
