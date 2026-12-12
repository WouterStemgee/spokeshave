"""Intended architecture: rules, layers and cycles between components (SPEC §9.2.7, §10.2).

Rules come from `architecture.rules` and `architecture.layers`; their regular expressions are
matched against repository-relative module paths. A finding is raised per pair of top-level
components and rule; its related locations list the module dependencies behind it.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from spokeshave.components import communication_lines, lines_on_cycles
from spokeshave.config import ConfigError
from spokeshave.dependencies.graph import CODE_CALL, DependencyGraph, Edge
from spokeshave.findings import Finding, Location, Measure, fingerprint

UNDESIRABLE = "architecture/undesirable-dependency"
CYCLIC = "architecture/cyclic-dependency"
RELATED_LIMIT = 10


@dataclass(frozen=True)
class Rule:
    """A forbidden dependency: modules matching `source` must not depend on modules matching
    `target` (also the other way round when `bidirectional`)."""

    source: re.Pattern[str]
    target: re.Pattern[str]
    kind: str = CODE_CALL
    bidirectional: bool = False
    label: str = ""

    def forbids(self, edge: Edge) -> bool:
        if edge.kind != self.kind:
            return False
        forward = bool(self.source.search(edge.source) and self.target.search(edge.target))
        backward = self.bidirectional and bool(
            self.source.search(edge.target) and self.target.search(edge.source)
        )
        return forward or backward


def rules_from(entries: Iterable[Mapping[str, Any]], layers: Iterable[str]) -> list[Rule]:
    """Rules from configuration; layers become rules against depending on a higher layer."""
    rules = [_rule(index, entry) for index, entry in enumerate(entries, start=1)]
    patterns = [_compile(layer, f"architecture.layers[{n}]") for n, layer in enumerate(layers)]
    for lower_index, lower in enumerate(patterns):
        for upper in patterns[:lower_index]:
            label = f"layer {lower_index + 1} may not depend on layer {patterns.index(upper) + 1}"
            rules.append(Rule(lower, upper, label=label))
    return rules


def _rule(index: int, entry: Mapping[str, Any]) -> Rule:
    where = f"architecture.rules[{index - 1}]"
    source, target = entry.get("from"), entry.get("to")
    if not isinstance(source, str) or not isinstance(target, str):
        raise ConfigError(f"{where}: needs a `from` and a `to` regular expression")
    kind = entry.get("type", CODE_CALL)
    if kind != CODE_CALL:
        raise ConfigError(
            f"{where}: dependency type {kind!r} is not measured yet; rules apply to {CODE_CALL}"
        )
    bidirectional = entry.get("bidirectional", False)
    if not isinstance(bidirectional, bool):
        raise ConfigError(f"{where}: bidirectional must be true or false")
    return Rule(
        _compile(source, where),
        _compile(target, where),
        str(kind),
        bidirectional,
        f"architecture rule {index}",
    )


def _compile(pattern: str, where: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as error:
        raise ConfigError(f"{where}: invalid regular expression {pattern!r}: {error}") from error


def violations(graph: DependencyGraph, rules: list[Rule]) -> list[tuple[Edge, Rule]]:
    """Every module dependency that a rule forbids, with the first rule that forbids it."""
    found = []
    for edge in sorted(graph.edges.values(), key=lambda edge: (edge.source, edge.target)):
        rule = next((rule for rule in rules if rule.forbids(edge)), None)
        if rule is not None:
            found.append((edge, rule))
    return found


def cyclic_edges(graph: DependencyGraph, component_of: Callable[[str], str]) -> list[Edge]:
    """Module dependencies on a cycle between top-level components."""
    on_cycle = set(lines_on_cycles(communication_lines(graph, component_of)))
    return [
        edge
        for edge in sorted(graph.graph_edges(), key=lambda edge: (edge.source, edge.target))
        if (component_of(edge.source), component_of(edge.target)) in on_cycle
    ]


def findings(
    graph: DependencyGraph, rules: list[Rule], component_of: Callable[[str], str]
) -> list[Finding]:
    """Undesirable and cyclic dependencies, one finding per rule and component pair."""
    undesirable = [(edge, rule.label) for edge, rule in violations(graph, rules)]
    cyclic = [(edge, "") for edge in cyclic_edges(graph, component_of)]
    return [
        *_grouped(UNDESIRABLE, undesirable, component_of),
        *_grouped(CYCLIC, cyclic, component_of),
    ]


def _grouped(
    rule_id: str, edges: list[tuple[Edge, str]], component_of: Callable[[str], str]
) -> list[Finding]:
    groups: dict[tuple[str, str], list[Edge]] = defaultdict(list)
    labels: dict[tuple[str, str], str] = {}
    for edge, label in edges:
        key = (component_of(edge.source), component_of(edge.target))
        groups[key].append(edge)
        labels.setdefault(key, label)
    return [
        edge_finding(rule_id, source, target, group, label=labels[(source, target)])
        for (source, target), group in sorted(groups.items())
    ]


def edge_finding(
    rule_id: str, source: str, target: str, edges: list[Edge], *, label: str = ""
) -> Finding:
    """A finding for the dependencies from component `source` to component `target`."""
    ranked = sorted(edges, key=lambda edge: (-edge.weight, edge.source, edge.target))
    heaviest = ranked[0]
    line = min((source_line for source_line, _ in heaviest.lines), default=1)
    references = sum(edge.weight for edge in edges)
    what = "matches an undesirable dependency" if rule_id == UNDESIRABLE else "is part of a cycle"
    detail = f" ({label})" if label else ""
    return Finding(
        fingerprint=fingerprint(rule_id, source, target),
        rule=rule_id,
        model="architecture",
        prop=None,
        severity="medium",
        location=Location(heaviest.source, line, line, None, source),
        related=tuple(
            Location(edge.target, _target_line(edge), _target_line(edge), None, target)
            for edge in ranked[:RELATED_LIMIT]
        ),
        measure=Measure("references", references, 0),
        message=(
            f"The dependency of component {source} on {target} ({references} references in "
            f"{len(edges)} module dependencies) {what}{detail}."
        ),
    )


def _target_line(edge: Edge) -> int:
    lines = [target for _, target in edge.lines if target]
    return min(lines) if lines else 1


FINDINGS_LIMIT = 25


def findings_view(
    graph: DependencyGraph,
    rules: list[Rule],
    component_of: Callable[[str], str],
    *,
    path: str | None = None,
    limit: int = FINDINGS_LIMIT,
) -> dict[str, Any]:
    """Undesirable and cyclic module dependencies with their components and call-site lines,
    optionally only those with an end in `path` (SPEC §12.6)."""
    entries = [(UNDESIRABLE, edge) for edge, _ in violations(graph, rules)]
    entries += [(CYCLIC, edge) for edge in cyclic_edges(graph, component_of)]
    if path and path.strip("/") not in ("", "."):
        prefix = path.strip("/").removeprefix("./")
        entries = [
            (rule, edge)
            for rule, edge in entries
            if any(
                end == prefix or end.startswith(f"{prefix}/") for end in (edge.source, edge.target)
            )
        ]
    shown = [
        {
            "rule": rule,
            "source": edge.source,
            "target": edge.target,
            "source_component": component_of(edge.source),
            "target_component": component_of(edge.target),
            "references": edge.weight,
            "lines": sorted({line for line, _ in edge.lines}),
        }
        for rule, edge in entries[: max(1, limit)]
    ]
    return {"total": len(entries), "truncated": len(entries) > len(shown), "dependencies": shown}
