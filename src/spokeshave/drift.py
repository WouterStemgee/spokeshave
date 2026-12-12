"""Architecture drift: what a change does to the dependencies between components (SPEC §9.2.7).

The change check compares the outgoing dependencies of changed modules at the base revision and in
the working version. Every dependency whose weight changed gets an activity (`INTRODUCED`,
`REMOVED`, `INCREASED`, `DECREASED`) and, when it matters, a qualification, in this order of
precedence: `UNDESIRABLE` (a rule forbids it), `CYCLIC` (it is on a cycle between top-level
components), `BYPASSED_GATEWAY` (it skips the few entry modules through which the target component
is otherwise used) and `NEW` (the two components had no dependency in that direction). A new
dependency that matches an existing component dependency is normal evolution and not reported.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from spokeshave.analysis import Snapshot
from spokeshave.architecture_rules import Rule
from spokeshave.components import communication_lines, lines_on_cycles
from spokeshave.dependencies.graph import CODE_CALL, Edge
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

INTRODUCED = "INTRODUCED"
REMOVED = "REMOVED"
INCREASED = "INCREASED"
DECREASED = "DECREASED"
_WORSE = (INTRODUCED, INCREASED)


@dataclass(frozen=True)
class Drift:
    """One module dependency whose weight the change altered, with its qualification."""

    source: str  # paths in the working version
    target: str
    before: int
    after: int
    activity: str
    qualification: str
    source_component: str
    target_component: str
    lines: tuple[int, ...]  # source lines (working version; base version for removals)


@dataclass(frozen=True)
class Sides:
    """The base and working analyses of a change, with the architecture rules."""

    base: Snapshot
    work: Snapshot
    rules: list[Rule]


def drift(renames: Mapping[str, str], changed: set[str], sides: Sides) -> list[Drift]:
    """Classify the dependencies of changed modules whose weight changed.

    `renames` maps working paths to base paths; `changed` holds the working paths (and base paths
    of deleted files) of the change.
    """
    base, work = sides.base, sides.work
    to_work = {old: new for new, old in renames.items()}
    before = _outgoing(base, {renames.get(path, path) for path in changed}, to_work)
    after = _outgoing(work, changed, {})
    result = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        weight_before = old.weight if old else 0
        weight_after = new.weight if new else 0
        if weight_before == weight_after:
            continue
        activity = _activity(weight_before, weight_after)
        qualification = _qualify(sides, key, activity)
        if qualification is not None:
            shown = new if activity in _WORSE else old
            lines = tuple(sorted({line for line, _ in shown.lines})) if shown else ()
            result.append(
                Drift(
                    key[0],
                    key[1],
                    weight_before,
                    weight_after,
                    activity,
                    qualification,
                    work.component_of(key[0]),
                    work.component_of(key[1]),
                    lines,
                )
            )
    return result


def _outgoing(
    snapshot: Snapshot, sources: set[str], rename: Mapping[str, str]
) -> dict[tuple[str, str], Edge]:
    """Dependencies from the given modules, keyed by working paths."""
    edges: dict[tuple[str, str], Edge] = {}
    for edge in snapshot.graph().graph_edges():
        if edge.source in sources:
            key = (rename.get(edge.source, edge.source), rename.get(edge.target, edge.target))
            if key in edges:
                edges[key] = Edge(*key, edge.kind, edges[key].lines | edge.lines)
            else:
                edges[key] = Edge(*key, edge.kind, set(edge.lines), edge.manual_weight)
    return edges


def _activity(before: int, after: int) -> str:
    if not before:
        return INTRODUCED
    if not after:
        return REMOVED
    return INCREASED if after > before else DECREASED


def _qualify(sides: Sides, key: tuple[str, str], activity: str) -> str | None:
    probe = Edge(key[0], key[1], CODE_CALL)
    if any(rule.forbids(probe) for rule in sides.rules):
        return UNDESIRABLE
    source, target = sides.work.component_of(key[0]), sides.work.component_of(key[1])
    if source == target:
        return None
    graph = sides.work if activity in _WORSE else sides.base
    lines = communication_lines(graph.graph(), sides.work.component_of)
    if (source, target) in set(lines_on_cycles(lines)):
        return CYCLIC
    return _structural(sides, key, (source, target)) if activity in _WORSE else None


def _structural(sides: Sides, key: tuple[str, str], pair: tuple[str, str]) -> str | None:
    """A gateway bypassed, or a component dependency the base revision did not have."""
    if key[1] not in _entries(sides.base, pair[1]) and _has_gateway(sides.base, pair[1]):
        return BYPASSED_GATEWAY
    if pair not in communication_lines(sides.base.graph(), sides.base.component_of):
        return NEW
    return None


def _incoming(snapshot: Snapshot, component: str) -> dict[str, int]:
    """References into each module of a component from other components."""
    counts: dict[str, int] = defaultdict(int)
    for edge in snapshot.graph().graph_edges():
        if (
            snapshot.component_of(edge.target) == component
            and snapshot.component_of(edge.source) != component
        ):
            counts[edge.target] += edge.weight
    return counts


def _entries(snapshot: Snapshot, component: str) -> set[str]:
    counts = _incoming(snapshot, component)
    ranked = sorted(counts, key=lambda module: (-counts[module], module))
    return set(ranked[:GATEWAY_ENTRIES])


def _has_gateway(snapshot: Snapshot, component: str) -> bool:
    """Whether a component receives at least 80% of its incoming references through at most
    three entry modules, with at least five references as evidence (SPEC §9.2.7)."""
    counts = _incoming(snapshot, component)
    total = sum(counts.values())
    if total < GATEWAY_EVIDENCE:
        return False
    top = sorted(counts.values(), reverse=True)[:GATEWAY_ENTRIES]
    return sum(top) >= GATEWAY_SHARE * total


def findings(drifts: list[Drift]) -> tuple[list[Finding], list[Finding]]:
    """Findings that the change made worse, and findings it improved, one per qualification and
    pair of components."""
    groups: dict[tuple[str, str, str, bool], list[Drift]] = defaultdict(list)
    for item in drifts:
        worse = item.activity in _WORSE
        groups[(item.qualification, item.source_component, item.target_component, worse)].append(
            item
        )
    worse_findings: list[Finding] = []
    better_findings: list[Finding] = []
    for (qualification, source, target, worse), items in sorted(groups.items()):
        finding = _finding(qualification, source, target, items, worse=worse)
        (worse_findings if worse else better_findings).append(finding)
    return worse_findings, better_findings


def _finding(
    qualification: str, source: str, target: str, items: list[Drift], *, worse: bool
) -> Finding:
    first = items[0]
    line = first.lines[0] if first.lines else 1
    before = sum(item.before for item in items)
    after = sum(item.after for item in items)
    if worse:
        change = "introduced" if any(item.activity == INTRODUCED for item in items) else "worsened"
    else:
        change = "fixed" if all(item.activity == REMOVED for item in items) else "improved"
    files = ", ".join(sorted({item.source for item in items})[:3])
    return Finding(
        fingerprint=fingerprint(RULE_OF[qualification], source, target),
        rule=RULE_OF[qualification],
        model="architecture",
        prop=None,
        severity=SEVERITY_OF[qualification],
        location=Location(first.source, line, line, None, source),
        related=tuple(Location(item.target, 1, 1, None, target) for item in items[:RELATED_LIMIT]),
        measure=Measure("references", after, 0, base_value=before),
        change=change,
        message=(
            f"{_DESCRIPTION[qualification].capitalize()}: component {source} on {target}, "
            f"{before} → {after} references (from {files})."
        ),
    )
