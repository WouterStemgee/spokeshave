"""A Model Context Protocol server over stdio (SPEC §12.6, ADR 0011).

The protocol is small for a tools-only server, so it is implemented here directly: newline-delimited
JSON-RPC 2.0 on stdin and stdout, logs on stderr.
"""

from __future__ import annotations

import json
import re
import sys
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from spokeshave import __version__
from spokeshave.config import ConfigError

MODERN_VERSIONS = ("2026-07-28",)
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_VERSION = -32022

Handler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class Tool:
    """A tool: its public definition and the function that answers it."""

    name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    handler: Handler
    read_only: bool = True

    def definition(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": False,
                "openWorldHint": False,
            },
        }


class ToolError(Exception):
    """A tool failed in a way the agent should see (returned with ``isError``)."""


class Server:
    """Dispatches JSON-RPC messages to tools, for legacy and stateless protocol versions."""

    def __init__(self, tools: list[Tool], instructions: str = "") -> None:
        self.tools = {tool.name: tool for tool in tools}
        self.instructions = instructions
        self.client = "mcp"  # the client's name, recorded as `agent:<runtime>` in triage

    def _note_client(self, info: Any) -> None:
        if isinstance(info, dict) and isinstance(info.get("name"), str) and info["name"].strip():
            self.client = _CLIENT_NAME.sub("-", info["name"].strip())[:40]

    def handle(self, message: Mapping[str, Any]) -> dict[str, Any] | None:
        """Answer one message; notifications get no answer, and nothing makes the server exit."""
        if "id" not in message:
            return None
        request_id = message["id"]
        method = message.get("method")
        params = message.get("params") or {}
        if not isinstance(method, str) or not isinstance(params, dict):
            return _error(request_id, INVALID_REQUEST, "invalid request")
        methods: dict[str, Handler] = {
            "initialize": self._initialize,
            "ping": lambda _: {},
            "server/discover": self._discover,
            "tools/list": self._list,
            "tools/call": self._call,
        }
        if method not in methods:
            return _error(request_id, METHOD_NOT_FOUND, f"method not found: {method}")
        return self._run(request_id, methods[method], params, modern=_is_modern(method, params))

    def _run(
        self, request_id: Any, method: Handler, params: dict[str, Any], *, modern: bool
    ) -> dict[str, Any]:
        try:
            if modern:
                _check_modern(params)
                meta = params.get("_meta")
                self._note_client(meta.get(_META_CLIENT_INFO) if isinstance(meta, dict) else None)
            result = method(params)
        except _InvalidParamsError as error:
            return _error(request_id, INVALID_PARAMS, str(error))
        except _UnsupportedVersionError as error:
            return _error(
                request_id, UNSUPPORTED_VERSION, "Unsupported protocol version", error.data
            )
        if modern:
            result = {
                **result,
                "resultType": "complete",
                "_meta": {_META_SERVER_INFO: self._server_info()},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def _server_info(self) -> dict[str, Any]:
        return {"name": "spokeshave", "title": "Spokeshave", "version": __version__}

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        self._note_client(params.get("clientInfo"))
        requested = params.get("protocolVersion")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        result: dict[str, Any] = {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": self._server_info(),
        }
        if self.instructions:
            result["instructions"] = self.instructions
        return result

    def _discover(self, params: dict[str, Any]) -> dict[str, Any]:
        del params
        result: dict[str, Any] = {
            "supportedVersions": list(MODERN_VERSIONS),
            "capabilities": {"tools": {}},
            **_CACHE_HINTS,
        }
        if self.instructions:
            result["instructions"] = self.instructions
        return result

    def _list(self, params: dict[str, Any]) -> dict[str, Any]:
        tools = {"tools": [tool.definition() for tool in self.tools.values()]}
        return {**tools, **_CACHE_HINTS} if _META in params else tools

    def _call(self, params: dict[str, Any]) -> dict[str, Any]:
        tool = self.tools.get(str(params.get("name")))
        if tool is None:
            raise _InvalidParamsError(f"unknown tool: {params.get('name')}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise _InvalidParamsError("arguments must be an object")
        try:
            return _tool_result(tool.handler(arguments), is_error=False)
        except (ToolError, ConfigError) as error:
            return _tool_result({"error": str(error)}, is_error=True)
        except Exception as error:
            traceback.print_exc(file=sys.stderr)
            message = f"internal error: {type(error).__name__}: {error}"
            return _tool_result({"error": message}, is_error=True)


_META = "_meta"
_META_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
_META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
_CLIENT_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_CACHE_HINTS = {"ttlMs": 300_000, "cacheScope": "public"}


def _is_modern(method: str, params: dict[str, Any]) -> bool:
    meta = params.get(_META)
    return method == "server/discover" or (isinstance(meta, dict) and _META_VERSION in meta)


def _check_modern(params: dict[str, Any]) -> None:
    """Validate the per-request metadata of the stateless protocol versions."""
    meta = params.get(_META)
    if not isinstance(meta, dict):
        raise _InvalidParamsError("missing _meta")
    version = meta.get(_META_VERSION)
    if version not in MODERN_VERSIONS:
        raise _UnsupportedVersionError(
            {"supported": [*MODERN_VERSIONS, *PROTOCOL_VERSIONS], "requested": version}
        )
    if not isinstance(meta.get(_META_CAPABILITIES), dict):
        raise _InvalidParamsError(f"missing _meta.{_META_CAPABILITIES}")


class _UnsupportedVersionError(Exception):
    def __init__(self, data: dict[str, Any]) -> None:
        super().__init__("unsupported protocol version")
        self.data = data


class _InvalidParamsError(Exception):
    pass


def _tool_result(payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _error(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def serve(server: Server, stdin: IO[str], stdout: IO[str]) -> None:
    """Read messages until end of input, one JSON object per line."""
    for line in stdin:
        if not line.strip():
            continue
        response = _respond(server, line)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def _respond(server: Server, line: str) -> dict[str, Any] | None:
    """Answer one line; the server never exits on bad input (SPEC §12.6)."""
    try:
        message = json.loads(line)
    except (ValueError, RecursionError):  # also over-long numbers and deep nesting
        return _error(None, PARSE_ERROR, "parse error")
    if not isinstance(message, dict):
        return _error(None, INVALID_REQUEST, "invalid request")
    try:
        return server.handle(message)
    except Exception as error:  # one bad request must not end the session
        request_id = message.get("id")
        if request_id is None:
            return None  # a notification gets no response, not even an error
        return _error(request_id, INTERNAL_ERROR, f"internal error: {type(error).__name__}")


def repository_server(repo: Path | None, allowed: set[str] | None = None) -> Server:
    """The Spokeshave tools for one repository, optionally restricted (``--tools``). Outside a
    git repository the server still starts, without tools, so the agent sees why."""
    from spokeshave.mcp_tools import tools_for  # noqa: PLC0415 - avoid an import cycle

    if repo is None:
        return Server(
            [],
            "Spokeshave: the working directory is not a git repository, so there is nothing "
            "to measure.",
        )

    instructions = (
        "Spokeshave measures code quality locally. Tools describe the working tree of this "
        "repository. A missing dependency edge means not measured, not independent."
    )
    server = Server([], instructions)
    tools = tools_for(repo, client=lambda: server.client)
    server.tools = {tool.name: tool for tool in tools if allowed is None or tool.name in allowed}
    return server
