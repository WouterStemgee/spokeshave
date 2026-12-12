"""The `spokeshave architecture` commands (SPEC §13)."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from spokeshave import datastores
from spokeshave.analysis import (
    Snapshot,
)
from spokeshave.architecture import (
    PathNotFoundError,
    external_view,
    internal_view,
    worst_view,
)
from spokeshave.architecture_rules import findings_view
from spokeshave.cli_agent import CommandError
from spokeshave.components import communication_lines
from spokeshave.config import Config, load_config
from spokeshave.dependencies import DependencyGraph
from spokeshave.model import load_model
from spokeshave.report import star_text
from spokeshave.system import analyse_architecture, architecture_rules_of, working_snapshot

EXIT_OK = 0


def add_parsers(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register `architecture` and its subcommands."""
    architecture = commands.add_parser(
        "architecture", help="dependency graph and architecture views"
    )
    views = architecture.add_subparsers(dest="view", metavar="view", required=True)
    graph = views.add_parser("graph", help="export the dependency graph")
    graph.add_argument("--format", choices=("json", "csv", "dot"), default="json")
    graph.add_argument(
        "--level",
        choices=("module", "component"),
        default="module",
        help="modules, or top-level components with their communication lines",
    )
    internal = views.add_parser(
        "internal",
        help="the subcomponents of a directory, defined component or group, and the "
        "dependencies among them",
    )
    internal.add_argument(
        "path", nargs="?", help="component path or name (default: the top-level components)"
    )
    deps = views.add_parser(
        "deps",
        help="dependencies across the boundary of a file, directory, defined component or group",
    )
    deps.add_argument("path")
    deps.add_argument("--direction", choices=("incoming", "outgoing", "all"), default="all")
    worst = views.add_parser("worst", help="components ranked by structure rating, worst first")
    worst.add_argument("--path", help="only components at or below this directory or component")
    worst.add_argument("--min-volume", type=float, default=1.0, help="minimum share of LOC, in %%")
    worst.add_argument("--count", type=int, default=10)
    worst.add_argument("--format", choices=("text", "json"), default="text")
    worst.add_argument(
        "--show-authors",
        action="store_true",
        help="list who changed each component, with git author identities (SPEC §16.7)",
    )
    findings = views.add_parser("findings", help="undesirable and cyclic dependencies")
    findings.add_argument("--path", help="only dependencies with an end in this path")
    findings.add_argument("--limit", type=int, default=25)


def run(args: argparse.Namespace) -> int:
    """Run an `architecture` subcommand."""
    try:
        return _run(args)
    except PathNotFoundError as error:
        raise CommandError(str(error)) from error


def _run(args: argparse.Namespace) -> int:
    repo = args.repo.resolve()
    config = load_config(repo)
    snapshot = _snapshot(repo, config)
    if args.view == "graph":
        sys.stdout.write(_RENDERERS[args.format](snapshot, args.level))
        return EXIT_OK
    if args.view == "findings":
        rules = architecture_rules_of(config)
        view = findings_view(
            snapshot.graph(), rules, snapshot.component_of, path=args.path, limit=args.limit
        )
        return _print_json(view)
    identities: dict[str, str] | None = {} if getattr(args, "show_authors", False) else None
    result = analyse_architecture(
        repo, config, snapshot, process=args.view == "worst", identities=identities
    )
    if args.view == "internal":
        return _print_json(internal_view(result, snapshot.graph(), args.path))
    if args.view == "deps":
        return _print_json(external_view(result, snapshot.graph(), args.path, args.direction))
    view = worst_view(result, args.path, args.min_volume, args.count, identities=identities)
    if args.format == "json":
        return _print_json(view)
    sys.stdout.write(_worst_text(view))
    return EXIT_OK


def _print_json(data: object) -> int:
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))
    return EXIT_OK


def _worst_text(view: dict[str, Any]) -> str:
    rows = view["components"]
    lines = ["structure  architecture  LOC      component"]
    for row in rows:
        lines.append(
            f"{star_text(row['structure']):<10} {star_text(row['architecture']):<13} "
            f"{row['loc']:<8} {row['path']}"
        )
        lines += [
            f"{'':<33}{author['share']:>5.1f}%  {author['author']}"
            for author in row.get("authors", [])
        ]
    return "\n".join(lines) + "\n"


def _snapshot(repo: Path, config: Config) -> Snapshot:
    model = load_model(
        str(config.get("model", "name")), dict(config.get("model", "thresholds")) or None
    )
    return working_snapshot(repo, config, model)


def _rows(snapshot: Snapshot, level: str) -> list[tuple[str, str, str, int, bool]]:
    graph: DependencyGraph = snapshot.graph()
    if level == "component":
        lines = communication_lines(graph, snapshot.component_of)
        return [
            (source, target, "CODE_CALL", weight, False)
            for (source, target), weight in sorted(lines.items())
        ]
    edges = [edge for _, edge in sorted(graph.edges.items())]
    edges += [edge for _, edge in sorted(snapshot.data_model().access.items())]
    return [(edge.source, edge.target, edge.kind, edge.weight, edge.manual) for edge in edges]


def _json(snapshot: Snapshot, level: str) -> str:
    if level == "module":
        data = snapshot.graph().to_dict() | datastores.export(snapshot.data_model())
        data["edges"] += data.pop("data_access")
    else:
        data = {
            "components": sorted(
                {snapshot.component_of(path) for path in snapshot.graph().modules}
            ),
            "lines": [
                {"source": source, "target": target, "weight": weight}
                for source, target, _, weight, _ in _rows(snapshot, level)
            ],
        }
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _csv(snapshot: Snapshot, level: str) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["source", "target", "type", "weight", "manual"])
    for source, target, kind, weight, manual in _rows(snapshot, level):
        writer.writerow([source, target, kind, weight, str(manual).lower()])
    return buffer.getvalue()


def _dot(snapshot: Snapshot, level: str) -> str:
    lines = ["digraph spokeshave {", "  rankdir=LR;", "  node [shape=box];"]
    for source, target, _, weight, manual in _rows(snapshot, level):
        style = ", style=dashed" if manual else ""
        lines.append(f"  {_quote(source)} -> {_quote(target)} [label={weight}{style}];")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


_RENDERERS: dict[str, Callable[[Snapshot, str], str]] = {"json": _json, "csv": _csv, "dot": _dot}
COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {"architecture": run}
