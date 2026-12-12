"""The dependency graph between production modules (SPEC §9.2.1)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

CODE_CALL = "CODE_CALL"
INTERFACE_CALL = "INTERFACE_CALL"
DATA_ACCESS = "DATA_ACCESS"
GRAPH_EDGE_TYPES = (CODE_CALL, INTERFACE_CALL)


@dataclass(frozen=True)
class Reference:
    """A statement in one module that refers to a definition in another."""

    line: int
    target: str
    target_line: int | None = None


@dataclass
class Edge:
    """All references from one module to another of one type.

    Its weight is the number of referencing statements: the distinct lines of the source module that
    refer to the target. A manual edge from configuration has an explicit weight instead.
    """

    source: str
    target: str
    kind: str = CODE_CALL
    lines: set[tuple[int, int]] = field(default_factory=set)
    manual_weight: int | None = None

    @property
    def weight(self) -> int:
        if self.manual_weight is not None:
            return self.manual_weight
        return len({source_line for source_line, _ in self.lines})

    @property
    def manual(self) -> bool:
        return self.manual_weight is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "type": self.kind,
            "weight": self.weight,
            "manual": self.manual,
            "lines": [
                {"source": source, "target": target or None}
                for source, target in sorted(self.lines)
            ],
        }


@dataclass
class DependencyGraph:
    """Production modules, the edges between them, and their external dependencies.

    `modules` holds every production module whose language has a dependency resolver; `partial`
    holds the production modules whose language has none, which are measured as `partial`.
    """

    modules: dict[str, str] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], Edge] = field(default_factory=dict)
    external: dict[str, set[str]] = field(default_factory=dict)
    partial: dict[str, str] = field(default_factory=dict)

    def add(self, source: str, reference: Reference, kind: str = CODE_CALL) -> None:
        """Record a reference; references within a module are not dependencies."""
        if reference.target == source or reference.target not in self.modules:
            return
        key = (source, reference.target, kind)
        edge = self.edges.get(key)
        if edge is None:
            edge = self.edges[key] = Edge(source, reference.target, kind)
        edge.lines.add((reference.line, reference.target_line or 0))

    def graph_edges(self) -> Iterable[Edge]:
        """The edges that count for coupling: `CODE_CALL` and `INTERFACE_CALL` (SPEC §9.2.4)."""
        return (edge for edge in self.edges.values() if edge.kind in GRAPH_EDGE_TYPES)

    def fan_in(self) -> dict[str, int]:
        """References into each module from other production modules (SPEC §9.1.4)."""
        totals: dict[str, int] = dict.fromkeys(self.modules, 0)
        for edge in self.graph_edges():
            totals[edge.target] += edge.weight
        return totals

    def incoming(self) -> dict[str, list[Edge]]:
        result: dict[str, list[Edge]] = defaultdict(list)
        for edge in self.graph_edges():
            result[edge.target].append(edge)
        return result

    def outgoing(self) -> dict[str, list[Edge]]:
        result: dict[str, list[Edge]] = defaultdict(list)
        for edge in self.graph_edges():
            result[edge.source].append(edge)
        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "modules": [
                {"path": path, "language": language}
                for path, language in sorted(self.modules.items())
            ],
            "partial": [
                {"path": path, "language": language}
                for path, language in sorted(self.partial.items())
            ],
            "edges": [self.edges[key].to_dict() for key in sorted(self.edges)],
            "external": {
                path: sorted(packages)
                for path, packages in sorted(self.external.items())
                if packages
            },
        }
