"""Read-only Progressive Clarity tools over newline-delimited JSON-RPC."""

from __future__ import annotations

import json
import sys
from contextlib import closing
from pathlib import Path
from typing import Literal, TextIO

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from stonechisel import __version__
from stonechisel.clarity import ProgressiveClarityEngine


class _Arguments(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    scope: str | None = None


class _Route(_Arguments):
    """Find topics, opaque handles and mandatory policies for a task."""

    query: str
    max_bytes: int = Field(default=8192, ge=0)
    max_results: int = Field(default=8, ge=0)

    def run(self, engine: ProgressiveClarityEngine) -> str:
        return engine.route(
            self.query, scope=self.scope, max_bytes=self.max_bytes, max_results=self.max_results
        ).model_dump_json()


class _Pull(_Arguments):
    """Resolve handles to slices or full documents with provenance."""

    handles: list[str]
    depth: Literal["slice", "full"] = "slice"
    max_bytes: int = Field(default=5000, ge=0)

    def run(self, engine: ProgressiveClarityEngine) -> str:
        return engine.pull(
            self.handles, depth=self.depth, scope=self.scope, max_bytes=self.max_bytes
        ).model_dump_json()


_TOOLS: dict[str, type[_Route] | type[_Pull]] = {"route": _Route, "pull": _Pull}


def _error(request_id: object, code: int, message: str) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _respond(engine: ProgressiveClarityEngine, line: str) -> dict[str, object] | None:
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):
        return _error(None, -32700, "Parse error")

    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request")
    method = request.get("method")
    request_id = request.get("id")
    if (
        not isinstance(method, str)
        or not isinstance(request_id, str | int | None)
        or isinstance(request_id, bool)
    ):
        return _error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None  # Notifications have no reply.
    params = request.get("params", {})
    if not isinstance(params, dict):
        return _error(request_id, -32602, "Invalid params")

    result: dict[str, object]
    if method == "initialize":
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "stonechisel", "version": __version__},
        }
    elif method == "tools/list":
        result = {
            "tools": [
                {
                    "name": name,
                    "description": tool.__doc__,
                    "inputSchema": tool.model_json_schema(),
                }
                for name, tool in _TOOLS.items()
            ]
        }
    elif method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or name not in _TOOLS:
            return _error(request_id, -32602, "Unknown tool")
        try:
            arguments = _TOOLS[name].model_validate(params.get("arguments", {}))
        except ValidationError:
            return _error(request_id, -32602, "Invalid tool arguments")
        try:
            payload = arguments.run(engine)
        except Exception:
            # Keep the session alive without exposing local paths or database errors.
            return _error(request_id, -32603, "Internal error")
        result = {"content": [{"type": "text", "text": payload}]}
    else:
        return _error(request_id, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def run_mcp_stdio(
    root: Path,
    *,
    role: str = "worker",
    domain: str = "work",
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Serve a single domain until EOF, leaving ownership of both streams to the caller."""
    source = sys.stdin if stdin is None else stdin
    target = sys.stdout if stdout is None else stdout
    with closing(ProgressiveClarityEngine(root, role=role, domain=domain)) as engine:
        for line in source:
            if not line.strip():
                continue
            response = _respond(engine, line)
            if response is not None:
                print(json.dumps(response), file=target, flush=True)
