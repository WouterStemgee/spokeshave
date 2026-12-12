"""Component independence and component entanglement (SPEC §9.1.5, §9.1.6)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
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
    """Mark cyclic and transitive communication lines (SPEC §9.1.6).

    Cycles are broken one strongly connected component at a time: removing a line only changes
    the component it was in, so the marked lines are the same as when the whole graph is searched
    again after every removal.
    """
    remaining = dict(lines)
    violations: list[Violation] = []
    work = [group for group in _components_of(remaining) if len(group) > 1]
    while work:
        group = work.pop()
        inside = {
            line: weight
            for line, weight in remaining.items()
            if line[0] in group and line[1] in group
        }
        source, target = min(inside, key=lambda line: (inside[line], line[0], line[1]))
        kind = CYCLIC if (target, source) in lines else INDIRECT_CYCLIC
        violations.append(Violation(source, target, kind, remaining.pop((source, target))))
        del inside[(source, target)]
        work += [part for part in _components_of(inside) if len(part) > 1]
    violations.sort(key=lambda violation: (violation.source, violation.target))
    violations += [
        Violation(source, target, TRANSITIVE, remaining[(source, target)])
        for source, target in _transitive(remaining)
    ]
    return Entanglement(dict(lines), tuple(violations))


def lines_on_cycles(lines: Mapping[Line, int]) -> list[Line]:
    """Lines whose two ends are in the same strongly connected component."""
    component: dict[str, int] = {}
    for index, group in enumerate(_components_of(lines)):
        for node in group:
            component[node] = index
    return sorted(line for line in lines if component[line[0]] == component[line[1]])


def _components_of(lines: Iterable[Line]) -> list[set[str]]:
    """Strongly connected components (Tarjan's algorithm, iterative)."""
    successors: dict[str, list[str]] = defaultdict(list)
    nodes: set[str] = set()
    for source, target in sorted(lines):
        successors[source].append(target)
        nodes |= {source, target}
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    groups: list[set[str]] = []
    for start in sorted(nodes):
        if start in index:
            continue
        _visit(start, successors, (index, low, stack, on_stack), groups)
    return groups


def _visit(
    start: str,
    successors: Mapping[str, list[str]],
    state: tuple[dict[str, int], dict[str, int], list[str], set[str]],
    groups: list[set[str]],
) -> None:
    index, low, stack, on_stack = state
    frames = [(start, iter(successors.get(start, ())))]
    index[start] = low[start] = len(index)
    stack.append(start)
    on_stack.add(start)
    while frames:
        node, children = frames[-1]
        child = next(children, None)
        if child is not None:
            if child not in index:
                index[child] = low[child] = len(index)
                stack.append(child)
                on_stack.add(child)
                frames.append((child, iter(successors.get(child, ()))))
            elif child in on_stack:
                low[node] = min(low[node], index[child])
            continue
        frames.pop()
        if frames:
            parent = frames[-1][0]
            low[parent] = min(low[parent], low[node])
        if low[node] == index[node]:
            groups.append(_pop_group(node, stack, on_stack))


def _pop_group(root: str, stack: list[str], on_stack: set[str]) -> set[str]:
    group = set()
    while True:
        member = stack.pop()
        on_stack.discard(member)
        group.add(member)
        if member == root:
            return group


def _transitive(lines: Mapping[Line, int]) -> list[Line]:
    """Lines B → D where D has outgoing lines (components without are libraries) and another
    path of at least two lines, each heavier than B → D, leads from B to D."""
    successors: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for (start, end), weight in lines.items():
        successors[start].append((weight, end))
    found = []
    for (source, target), weight in sorted(lines.items()):
        if target in successors and _heavier_path(successors, source, target, weight):
            found.append((source, target))
    return found


def _heavier_path(
    successors: Mapping[str, list[tuple[int, str]]], source: str, target: str, weight: int
) -> bool:
    seen = {source}
    frontier = [source]
    while frontier:
        node = frontier.pop()
        for other, end in successors.get(node, ()):
            if other <= weight or (node, end) == (source, target):
                continue
            if end == target:
                return True
            if end not in seen:
                seen.add(end)
                frontier.append(end)
    return False
