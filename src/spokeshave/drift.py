"""Architecture drift: what a change does to the dependencies between components (SPEC §9.2.7).

Every module dependency between components gets a qualification, in this order of precedence:
`UNDESIRABLE` (a rule forbids it), `CYCLIC` (its components are on a cycle), `BYPASSED_GATEWAY`
(it skips the few entry modules through which the target component is otherwise used) and `NEW`
(the two components had no dependency in that direction at the base revision). A dependency that
matches an existing component dependency is normal evolution and has none.

The change check compares, for every pair of components that a changed module depends across,
the weight of each qualification at the base revision and in the working version. A pair whose
weight grew is `introduced` (from nothing) or `worsened`; one whose weight shrank is `fixed` (to
nothing) or `improved`. Each qualification and pair gives one finding, so a fingerprint (rule,
source component, target component) never appears twice. Components are taken from each version's
own paths, so moving a file between components shows as drift.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property

from spokeshave.analysis import Snapshot
from spokeshave.architecture_rules import Rule
from spokeshave.components import communication_lines, lines_on_cycles
from spokeshave.dependencies.graph import Edge
from spokeshave.findings import Finding, Location, Measure, fingerprint

UNDESIRABLE = "UNDESIRABLE"
CYCLIC = "CYCLIC"
BYPASSED_GATEWAY = "BYPASSED_GATEWAY"
NEW = "NEW"
RULE_OF = {
    UNDESIRABLE: "architecture/undesirable-dependency",
    CYCLIC: "architecture/cyclic-dependency",
    BYPASSED_GATEWAY: "architecture/bypassed-gateway",
    NEW: "architecture/new-dependency",
}
SEVERITY_OF = {UNDESIRABLE: "medium", CYCLIC: "medium", BYPASSED_GATEWAY: "low", NEW: "information"}
_DESCRIPTION = {
    UNDESIRABLE: "a dependency an architecture rule forbids",
    CYCLIC: "a dependency on a cycle between components",
    BYPASSED_GATEWAY: "a dependency that bypasses the component's entry modules",
    NEW: "a dependency between components that had none",
}
GATEWAY_SHARE = 0.8
GATEWAY_ENTRIES = 3
GATEWAY_EVIDENCE = 5  # fewer incoming references do not establish a gateway
RELATED_LIMIT = 10
BASE, WORK = "base", "work"
Pair = tuple[str, str]


@dataclass(frozen=True)
class Sides:
    """The base and working analyses of a change, with the architecture rules."""

    base: Snapshot
    work: Snapshot
    rules: list[Rule]


@dataclass
class Drift:
    """The weight of one qualification on one pair of components, before and after."""

    qualification: str
    pair: Pair
    before: int = 0
    after: int = 0
    edges: dict[str, list[Edge]] = field(default_factory=lambda: {BASE: [], WORK: []})
    entries: tuple[str, ...] = ()  # for a bypassed gateway: the modules to go through


class _Context:
    """What drift needs about both versions, computed once per check."""

    def __init__(self, sides: Sides, renames: Mapping[str, str]) -> None:
        self.sides = sides
        self.to_work = {old: new for new, old in renames.items()}

    def snapshot(self, side: str) -> Snapshot:
        return self.sides.base if side == BASE else self.sides.work

    @cached_property
    def base_lines(self) -> dict[Pair, int]:
        return communication_lines(self.sides.base.graph(), self.sides.base.component_of)

    @cached_property
    def cycles(self) -> dict[str, set[Pair]]:
        work = communication_lines(self.sides.work.graph(), self.sides.work.component_of)
        return {BASE: set(lines_on_cycles(self.base_lines)), WORK: set(lines_on_cycles(work))}

    @cached_property
    def incoming(self) -> dict[str, dict[str, int]]:
        """References into each module of each component from other components, at base."""
        counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for (source, target), edges in self.sides.base.edges_between().items():
            if source != target:
                for edge in edges:
                    counts[target][edge.target] += edge.weight
        return counts

    def entries(self, component: str, side: str) -> set[str]:
        """A component's entry modules at base, in the given version's paths; empty when the
        component has no gateway (SPEC §9.2.7)."""
        counts = self.incoming.get(component, {})
        total = sum(counts.values())
        ranked = sorted(counts, key=lambda module: (-counts[module], module))[:GATEWAY_ENTRIES]
        if total < GATEWAY_EVIDENCE or sum(counts[m] for m in ranked) < GATEWAY_SHARE * total:
            return set()
        if side == WORK:
            return {self.to_work.get(module, module) for module in ranked}
        return set(ranked)

    def qualify(self, edge: Edge, side: str) -> str | None:
        if any(rule.forbids(edge) for rule in self.sides.rules):
            return UNDESIRABLE
        snapshot = self.snapshot(side)
        pair = (snapshot.component_of(edge.source), snapshot.component_of(edge.target))
        if pair[0] == pair[1]:
            return None
        if pair in self.cycles[side]:
            return CYCLIC
        entries = self.entries(pair[1], side)
        if entries and edge.target not in entries:
            return BYPASSED_GATEWAY
        if side == WORK and pair not in self.base_lines:
            return NEW
        return None


def drift(renames: Mapping[str, str], changed: set[str], sides: Sides) -> list[Drift]:
    """The qualifications whose weight changed on pairs that changed modules depend across.

    `renames` maps working paths to base paths; `changed` holds the working paths and the base
    paths of the change's files.
    """
    context = _Context(sides, renames)
    pairs = _pairs(sides.base, changed) | _pairs(sides.work, changed)
    drifts: dict[tuple[str, Pair], Drift] = {}
    for side in (BASE, WORK):
        edges_between = context.snapshot(side).edges_between()
        for pair in pairs:
            for edge in edges_between.get(pair, []):
                qualification = context.qualify(edge, side)
                if qualification is not None:
                    item = drifts.setdefault((qualification, pair), Drift(qualification, pair))
                    _add(item, edge, side)
    for (qualification, pair), item in drifts.items():
        if qualification == BYPASSED_GATEWAY:
            item.entries = tuple(sorted(context.entries(pair[1], WORK)))
    return [item for _, item in sorted(drifts.items()) if item.before != item.after]


def _add(item: Drift, edge: Edge, side: str) -> None:
    item.edges[side].append(edge)
    if side == BASE:
        item.before += edge.weight
    else:
        item.after += edge.weight


def _pairs(snapshot: Snapshot, changed: set[str]) -> set[Pair]:
    """Component pairs that changed modules depend across in one version."""
    return {
        pair
        for pair, edges in snapshot.edges_between().items()
        if any(edge.source in changed for edge in edges)  # within a component: rules only
    }


def findings(drifts: list[Drift]) -> tuple[list[Finding], list[Finding]]:
    """Findings the change made worse and findings it improved."""
    worse: list[Finding] = []
    better: list[Finding] = []
    for item in drifts:
        (worse if item.after > item.before else better).append(_finding(item))
    return worse, better


def _finding(item: Drift) -> Finding:
    grew = item.after > item.before
    if grew:
        change = "introduced" if not item.before else "worsened"
    else:
        change = "fixed" if not item.after else "improved"
    edges = sorted(
        item.edges[WORK] if grew else item.edges[BASE],
        key=lambda edge: (-edge.weight, edge.source, edge.target),
    )
    first = edges[0]
    line = min((source_line for source_line, _ in first.lines), default=1)
    source, target = item.pair
    files = ", ".join(sorted({edge.source for edge in edges})[:3])
    related = item.entries or tuple(edge.target for edge in edges)
    return Finding(
        fingerprint=fingerprint(RULE_OF[item.qualification], source, target),
        rule=RULE_OF[item.qualification],
        model="architecture",
        prop=None,
        severity=SEVERITY_OF[item.qualification],
        location=Location(first.source, line, line, None, source),
        related=tuple(Location(path, 1, 1, None, target) for path in related[:RELATED_LIMIT]),
        measure=Measure("references", item.after, 0, base_value=item.before),
        change=change,
        message=(
            f"{_DESCRIPTION[item.qualification].capitalize()}: component {source} on {target}, "
            f"{item.before} → {item.after} references (from {files})."
        ),
    )
