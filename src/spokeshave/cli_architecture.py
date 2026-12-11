"""The `spokeshave architecture` commands (SPEC §13)."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections.abc import Callable

from spokeshave.analysis import (
    Snapshot,
    analyse_sources,
    corrections,
    scope_rules,
    working_tree_sources,
)
from spokeshave.components import communication_lines
from spokeshave.config import load_config
from spokeshave.dependencies import DependencyGraph
from spokeshave.model import load_model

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


def run(args: argparse.Namespace) -> int:
    """Run an `architecture` subcommand."""
    snapshot = _snapshot(args)
    if args.view == "graph":
        sys.stdout.write(_RENDERERS[args.format](snapshot, args.level))
    return EXIT_OK


def _snapshot(args: argparse.Namespace) -> Snapshot:
    repo = args.repo.resolve()
    config = load_config(repo)
    model = load_model(
        str(config.get("model", "name")), dict(config.get("model", "thresholds")) or None
    )
    depth = int(config.get("maintainability", "component_depth"))
    return analyse_sources(
        working_tree_sources(repo),
        scope_rules(config),
        model,
        depth,
        corrections=corrections(config),
    )


def _rows(snapshot: Snapshot, level: str) -> list[tuple[str, str, str, int, bool]]:
    graph: DependencyGraph = snapshot.graph()
    if level == "component":
        lines = communication_lines(graph, snapshot.component_of)
        return [
            (source, target, "CODE_CALL", weight, False)
            for (source, target), weight in sorted(lines.items())
        ]
    return [
        (edge.source, edge.target, edge.kind, edge.weight, edge.manual)
        for _, edge in sorted(graph.edges.items())
    ]


def _json(snapshot: Snapshot, level: str) -> str:
    if level == "module":
        data = snapshot.graph().to_dict()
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
