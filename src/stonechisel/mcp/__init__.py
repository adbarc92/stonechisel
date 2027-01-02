"""Read-only Progressive Clarity tools over newline-delimited JSON-RPC."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable
from contextlib import ExitStack
from functools import cache
from pathlib import Path
from typing import BinaryIO, Literal, TextIO

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from stonechisel import __version__
from stonechisel.clarity import ProgressiveClarityEngine

MAX_LINE_BYTES = 1_048_576

# Refuse reflected host paths in request IDs without rejecting REST routes (/api/v1) in docs.
_HOST_PATH = re.compile(
    r"(?i)\b[a-z]:[\\/]|\\\\[\w.-]+\\|file://|(?<![\w./])/(?:users|home|root)/"
)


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


def _respond(
    get_engine: Callable[[], ProgressiveClarityEngine],
    line: bytes,
    root_markers: tuple[str, ...] = (),
) -> dict[str, object] | None:
    try:
        request = json.loads(line.decode("utf-8"))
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
        or (isinstance(request_id, str) and _HOST_PATH.search(request_id))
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
            payload = arguments.run(get_engine())
            normalized = payload.replace("\\\\", "\\")
            if any(marker and marker in normalized for marker in root_markers):
                return _error(request_id, -32603, "Internal error")
        except Exception:
            # Keep the session alive without exposing local paths or database errors.
            return _error(request_id, -32603, "Internal error")
        result = {"content": [{"type": "text", "text": payload}]}
    else:
        return _error(request_id, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _read_chunk(source: BinaryIO | TextIO) -> bytes:
    # Leave room for CRLF. Real stdio is bounded before UTF-8 decoding.
    chunk = source.readline(MAX_LINE_BYTES + 2)
    return chunk.encode("utf-8", "surrogatepass") if isinstance(chunk, str) else chunk


def run_mcp_stdio(
    root: Path,
    *,
    role: str = "worker",
    domain: str = "work",
    record_gaps: bool = False,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Serve a single domain until EOF, leaving ownership of both streams to the caller."""
    source: BinaryIO | TextIO = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    target = sys.stdout if stdout is None else stdout
    resolved_root = root.resolve()
    root_markers = tuple(
        marker for marker in (str(resolved_root), resolved_root.as_posix()) if len(marker) > 3
    )
    with ExitStack() as stack:
        # Open the store inside the tool error boundary so startup failures
        # cannot leak a traceback and non-tool requests need no disk access.
        @cache
        def get_engine() -> ProgressiveClarityEngine:
            engine = ProgressiveClarityEngine(
                root, role=role, domain=domain, record_gaps=record_gaps
            )
            stack.callback(engine.close)
            return engine

        while line := _read_chunk(source):
            response: dict[str, object] | None
            if len(line.removesuffix(b"\n").removesuffix(b"\r")) > MAX_LINE_BYTES:
                while line and not line.endswith(b"\n"):
                    line = _read_chunk(source)
                response = _error(None, -32600, "Request too large")
            elif not line.strip():
                continue
            else:
                response = _respond(get_engine, line, root_markers)
            if response is not None:
                print(json.dumps(response), file=target, flush=True)
