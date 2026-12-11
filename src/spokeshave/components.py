"""Component independence and component entanglement (SPEC §9.1.5, §9.1.6)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from spokeshave.dependencies.graph import DependencyGraph
from spokeshave.rating import PERCENT

CYCLIC = "cyclic"
INDIRECT_CYCLIC = "indirect cyclic"
TRANSITIVE = "transitive"

Line = tuple[str, str]  # (source component, target component)


@dataclass(frozen=True)
class Independence:
    """Hidden and exposed production code, and who uses each exposed module."""

    hidden_loc: int
    total_loc: int
    users: dict[str, set[str]]  # exposed module -> components that depend on it

    @property
    def percentage(self) -> float | None:
        return PERCENT * self.hidden_loc / self.total_loc if self.total_loc else None


@dataclass(frozen=True)
class Violation:
    """A communication line marked by the entanglement algorithm."""

    source: str
    target: str
    kind: str
    weight: int


@dataclass(frozen=True)
class Entanglement:
    """Communication lines between top-level components and their violations."""

    lines: dict[Line, int]
    violations: tuple[Violation, ...]

    @property
    def total_weight(self) -> int:
        return sum(self.lines.values())

    @property
    def degree(self) -> float | None:
        """The violation degree, in percent; ``None`` without communication lines."""
        total = self.total_weight
        if not total:
            return None
        return PERCENT * sum(violation.weight for violation in self.violations) / total

    @property
    def density(self) -> float | None:
        """Communication lines per component that has any (reported, not rated)."""
        components = {component for line in self.lines for component in line}
        return len(self.lines) / len(components) if components else None


def independence(
    graph: DependencyGraph, component_of: Callable[[str], str], loc: Mapping[str, int]
) -> Independence:
    """The share of production LOC in modules no other top-level component uses (SPEC §9.1.5)."""
    users: dict[str, set[str]] = defaultdict(set)
    for edge in graph.graph_edges():
        source, target = component_of(edge.source), component_of(edge.target)
        if source != target:
            users[edge.target].add(source)
    total = sum(loc.get(path, 0) for path in graph.modules)
    exposed = sum(loc.get(path, 0) for path in users)
    return Independence(total - exposed, total, dict(users))


def communication_lines(
    graph: DependencyGraph, component_of: Callable[[str], str]
) -> dict[Line, int]:
    """Weighted dependencies between top-level components."""
    lines: dict[Line, int] = defaultdict(int)
    for edge in graph.graph_edges():
        source, target = component_of(edge.source), component_of(edge.target)
        if source != target:
            lines[(source, target)] += edge.weight
    return dict(lines)


def entanglement(lines: Mapping[Line, int]) -> Entanglement:
    """Mark cyclic and transitive communication lines (SPEC §9.1.6)."""
    remaining = dict(lines)
    violations: list[Violation] = []
    while True:
        on_cycle = _lines_on_cycles(remaining)
        if not on_cycle:
            break
        source, target = min(on_cycle, key=lambda line: (remaining[line], line[0], line[1]))
        kind = CYCLIC if (target, source) in lines else INDIRECT_CYCLIC
        violations.append(Violation(source, target, kind, remaining.pop((source, target))))
    violations += [
        Violation(source, target, TRANSITIVE, weight)
        for (source, target), weight in sorted(remaining.items())
        if _is_transitive(remaining, source, target)
    ]
    return Entanglement(dict(lines), tuple(violations))


def _lines_on_cycles(lines: Mapping[Line, int]) -> list[Line]:
    """Lines whose target can reach their source again."""
    successors: dict[str, set[str]] = defaultdict(set)
    for source, target in lines:
        successors[source].add(target)
    return sorted(line for line in lines if line[0] in _reachable(successors, line[1]))


def _reachable(successors: Mapping[str, set[str]], start: str) -> set[str]:
    seen = {start}
    frontier = [start]
    while frontier:
        for successor in successors.get(frontier.pop(), set()):
            if successor not in seen:
                seen.add(successor)
                frontier.append(successor)
    return seen


def _is_transitive(lines: Mapping[Line, int], source: str, target: str) -> bool:
    """Whether another path of at least two lines, each heavier, leads from source to target."""
    if not any(line[0] == target for line in lines):
        return False  # a component without outgoing lines is a library
    weight = lines[(source, target)]
    heavier: dict[str, set[str]] = defaultdict(set)
    for (start, end), other in lines.items():
        if other > weight and (start, end) != (source, target):
            heavier[start].add(end)
    return target in _reachable(heavier, source) - {source}
