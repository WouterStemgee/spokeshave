"""The architecture MCP tools of SPEC §12.6."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from spokeshave.architecture import ArchitectureResult, external_view, internal_view, worst_view
from spokeshave.architecture_rules import FINDINGS_LIMIT, findings_view
from spokeshave.config import Config, load_config
from spokeshave.mcp import Tool, ToolError
from spokeshave.model import load_model
from spokeshave.system import analyse_architecture, architecture_rules_of, working_snapshot

_STRING = {"type": "string"}
_DIRECTIONS = ("incoming", "outgoing", "all")
_NOTE = (
    " A missing dependency means not measured, not independent: the graph leaves out references "
    "it cannot resolve to exactly one module."
)


def _schema(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


class _Analysis:
    """Loads configuration per call, so edits to spokeshave.toml apply immediately."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo

    def run(self, *, ratings: bool = False) -> tuple[Config, Any, ArchitectureResult]:
        """Analyse the working tree; the git history is read only when ratings are needed."""
        config = load_config(self.repo)
        model = load_model(
            str(config.get("model", "name")), config.get("model", "thresholds") or None
        )
        snapshot = working_snapshot(self.repo, config, model)
        result = analyse_architecture(self.repo, config, snapshot, process=ratings)
        return config, snapshot, result


def architecture_tools(repo: Path) -> list[Tool]:
    """The four architecture tools bound to one repository."""
    analysis = _Analysis(repo)
    return [
        _internal(analysis),
        _external(analysis),
        _worst(analysis),
        _findings(analysis),
    ]


def _relative(repo: Path, value: Any, *, required: bool = False) -> str | None:
    if value is None or value == "":
        if required:
            raise ToolError("path is required")
        return None
    if not isinstance(value, str):
        raise ToolError("path must be a string")
    path = Path(value)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(repo.resolve())
        except ValueError as error:
            raise ToolError(f"{value} is outside the repository") from error
    if ".." in path.parts:
        raise ToolError(f"{value} is outside the repository")
    return path.as_posix()


Handler = Callable[[dict[str, Any]], dict[str, Any]]


def _tool(
    names: tuple[str, str], description: str, schema: dict[str, Any], handler: Handler
) -> Tool:
    name, title = names
    return Tool(name, title, description + _NOTE, schema, handler)


def _internal(analysis: _Analysis) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        path = _relative(analysis.repo, arguments.get("path"))
        _, snapshot, result = analysis.run()
        return internal_view(result, snapshot.graph(), path)

    return _tool(
        ("architecture_get_internal", "Architecture: inside a directory"),
        "The subcomponents of a directory, defined component or group (default: the top-level "
        "components), their kind and LOC, and the dependencies among them with reference counts.",
        _schema({"path": _STRING}),
        handler,
    )


def _external(analysis: _Analysis) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        path = _relative(analysis.repo, arguments.get("path"), required=True)
        direction = arguments.get("direction") or "all"
        if direction not in _DIRECTIONS:
            raise ToolError("direction must be incoming, outgoing or all")
        _, snapshot, result = analysis.run()
        return external_view(result, snapshot.graph(), path or ".", direction)

    return _tool(
        ("architecture_get_external_deps", "Architecture: dependencies across a boundary"),
        "One-hop dependencies across the boundary of a file, directory, defined component or "
        "group, grouped by the directory at the other end, with counts and example files; at "
        "most 50, with truncated.",
        _schema(
            {
                "path": _STRING,
                "direction": {"type": "string", "enum": ["incoming", "outgoing", "all"]},
            },
            ("path",),
        ),
        handler,
    )


def _worst(analysis: _Analysis) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        path = _relative(analysis.repo, arguments.get("path"))
        min_volume = arguments.get("min_volume", 1.0)
        count = arguments.get("count", 10)
        if not isinstance(min_volume, int | float) or not isinstance(count, int):
            raise ToolError("min_volume must be a number and count an integer")
        _, _, result = analysis.run(ratings=True)
        return worst_view(result, path, float(min_volume), count)

    return _tool(
        ("architecture_get_worst_dirs", "Architecture: worst directories"),
        "Components (directories, defined components and groups) ranked by structure rating, "
        "worst first, with their property values and ratings; components below min_volume "
        "percent of the system's LOC are left out.",
        _schema(
            {
                "path": _STRING,
                "min_volume": {"type": "number", "minimum": 0, "default": 1.0},
                "count": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
            }
        ),
        handler,
    )


def _findings(analysis: _Analysis) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        path = _relative(analysis.repo, arguments.get("path"))
        limit = arguments.get("limit", FINDINGS_LIMIT)
        if not isinstance(limit, int):
            raise ToolError("limit must be an integer")
        config, snapshot, _ = analysis.run()
        rules = architecture_rules_of(config)
        return findings_view(snapshot.graph(), rules, snapshot.component_of, path=path, limit=limit)

    return _tool(
        ("architecture_get_findings", "Architecture: undesirable and cyclic dependencies"),
        "Module dependencies that an architecture rule forbids or that are part of a cycle "
        "between top-level components, with the components they connect and the call-site lines.",
        _schema({"path": _STRING, "limit": {"type": "integer", "minimum": 1, "default": 25}}),
        handler,
    )
