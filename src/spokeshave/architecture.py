"""The architecture model: components, their properties and ratings (SPEC §9.2.2-§9.2.6).

Every directory that holds production modules with dependency support is a component, and
components nest. A component's own properties are measured on the component as a whole. Its rating
per property is the mean of its own rating and the LOC-weighted mean of its subcomponents' ratings,
applied bottom-up; sub-characteristic, architecture and structure ratings follow from those.
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

from spokeshave.dependencies.graph import DependencyGraph
from spokeshave.history import Commit
from spokeshave.model import Model
from spokeshave.rating import PERCENT, geometric_mean, mean
from spokeshave.scope import source_root_of

ROOT = "."
GRAPH_PROPERTIES = (
    "code_breakdown",
    "component_coupling",
    "component_adjacency",
    "component_cohesion",
    "communication_centralization",
)
PROCESS_PROPERTIES = ("bounded_evolution", "knowledge_distribution", "component_freshness")
PROPERTIES = (*GRAPH_PROPERTIES, "data_coupling", *PROCESS_PROPERTIES)
SIGNIFICANT_SHARE = 0.05  # an author with at least 5% of a component's changed lines counts
KLOC = 1000
MONTHS_PER_YEAR = 12


@dataclass
class Component:
    """A directory with production modules, and what is measured on it."""

    path: str
    files: list[str] = field(default_factory=list)  # modules directly in the directory
    children: set[str] = field(default_factory=set)
    loc: int = 0
    utility: bool = False
    values: dict[str, float | None] = field(default_factory=dict)
    own: dict[str, float] = field(default_factory=dict)  # ratings of the component as a whole
    ratings: dict[str, float] = field(default_factory=dict)  # with subcomponents taken in
    sub_characteristics: dict[str, float] = field(default_factory=dict)
    architecture: float | None = None
    structure: float | None = None
    # Changed lines per opaque author key in the history period, kept in memory only.
    authors: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ArchitectureResult:
    """Components by path, the source roots, the module chains and the system rating."""

    components: dict[str, Component]
    roots: tuple[str, ...]
    chains: dict[str, list[str]]
    system: float | None
    process_metrics: bool

    def top_level(self) -> list[Component]:
        """The children of the source roots' components (a root without children stands in)."""
        result = []
        for root in self.roots:
            component = self.components.get(root)
            if component is not None:
                children = [self.components[child] for child in sorted(component.children)]
                result += children or [component]
        return result

    def worst(self, min_share: float, count: int) -> list[Component]:
        """Components ranked by structure rating, leaving out small ones (SPEC §9.2.6)."""
        total = sum(self.components[root].loc for root in self.roots if root in self.components)
        candidates = [
            component
            for component in self.components.values()
            if component.structure is not None and component.loc >= min_share * total
        ]
        candidates.sort(key=lambda component: (component.structure or 0.0, component.path))
        return candidates[:count]


# -- the component tree ------------------------------------------------------------------------


def chain(path: str, roots: tuple[str, ...]) -> list[str]:
    """The components containing a module, from its source root down to its directory."""
    root = source_root_of(path, roots) or ROOT
    directory = posixpath.dirname(path)
    relative = directory if root == ROOT else directory[len(root) :]
    components = [root]
    for part in (part for part in relative.split("/") if part):
        components.append(part if components[-1] == ROOT else f"{components[-1]}/{part}")
    return components


def _components(
    loc: Mapping[str, int], roots: tuple[str, ...], utility: list[re.Pattern[str]]
) -> tuple[dict[str, Component], dict[str, list[str]]]:
    components: dict[str, Component] = {}
    chains: dict[str, list[str]] = {}
    for module in sorted(loc):
        path_chain = chains[module] = chain(module, roots)
        for parent, child in pairwise(path_chain):
            components.setdefault(parent, Component(parent)).children.add(child)
        for name in path_chain:
            components.setdefault(name, Component(name)).loc += loc[module]
        components[path_chain[-1]].files.append(module)
    for path_chain in chains.values():
        _mark_utility(components, path_chain, utility)
    return components, chains


def _mark_utility(
    components: Mapping[str, Component], path_chain: list[str], utility: list[re.Pattern[str]]
) -> None:
    """A component is a utility when its path below the source root matches a utility pattern,
    or when an ancestor is a utility. The source root itself never is (SPEC §9.2.2)."""
    root = path_chain[0]
    inherited = False
    for name in path_chain[1:]:
        relative = name if root == ROOT else name[len(root) + 1 :]
        inherited = inherited or any(pattern.search(relative) for pattern in utility)
        components[name].utility = inherited


# -- graph properties (SPEC §9.2.4) ------------------------------------------------------------


@dataclass
class _Traffic:
    internal: int = 0
    external: int = 0  # all edges across the boundary
    coupled: int = 0  # edges across the boundary, except those with a utility component
    neighbours: set[str] = field(default_factory=set)
    communicating: set[str] = field(default_factory=set)  # own modules with an external edge


def module_weights(graph: DependencyGraph) -> dict[tuple[str, str], int]:
    """Weights of `CODE_CALL` and `INTERFACE_CALL` dependencies per module pair."""
    weights: dict[tuple[str, str], int] = defaultdict(int)
    for edge in graph.graph_edges():
        weights[(edge.source, edge.target)] += edge.weight
    return dict(weights)


def _shared(first: list[str], second: list[str]) -> int:
    """The number of leading components two chains share."""
    count = 0
    for left, right in zip(first, second, strict=False):
        if left != right:
            break
        count += 1
    return count


@dataclass(frozen=True)
class _Side:
    """One end of a module dependency, seen from that end."""

    module: str
    chain: list[str]
    other: list[str]  # the chain of the other end
    shared: int  # leading components the two chains share
    weight: int


def _traffic(
    weights: Mapping[tuple[str, str], int],
    chains: Mapping[str, list[str]],
    components: Mapping[str, Component],
) -> dict[str, _Traffic]:
    traffic: dict[str, _Traffic] = defaultdict(_Traffic)
    for (source, target), weight in weights.items():
        shared = _shared(chains[source], chains[target])
        for component in chains[source][:shared]:
            traffic[component].internal += weight
        for inside, outside in ((source, target), (target, source)):
            side = _Side(inside, chains[inside], chains[outside], shared, weight)
            _cross(traffic, components, side)
    return traffic


def _cross(traffic: dict[str, _Traffic], components: Mapping[str, Component], side: _Side) -> None:
    """Record an edge for each component that contains this end but not the other one. Edges
    with a utility component count for cohesion and centralization, not for coupling or adjacency
    (SPEC §9.2.2)."""
    to_utility = components[side.other[-1]].utility
    # The far component: the other end's component just below the lowest common ancestor. When
    # the other module sits directly in that ancestor, the far end is an ancestor: no neighbour.
    far = side.other[side.shared] if len(side.other) > side.shared else None
    for component in side.chain[side.shared :]:
        record = traffic[component]
        record.external += side.weight
        record.communicating.add(side.module)
        if not to_utility:
            record.coupled += side.weight
            if far is not None:
                record.neighbours.add(far)


def _graph_values(
    component: Component, record: _Traffic, loc: Mapping[str, int]
) -> dict[str, float | None]:
    total = record.internal + record.external
    quiet = component.loc - sum(loc.get(module, 0) for module in record.communicating)
    return {
        "code_breakdown": float(len(component.files)) if component.children else 0.0,
        "component_coupling": None if component.utility else float(record.coupled),
        "component_adjacency": None if component.utility else float(len(record.neighbours)),
        "component_cohesion": PERCENT * record.internal / total if total else None,
        "communication_centralization": PERCENT * quiet / component.loc if component.loc else None,
    }


# -- process properties (SPEC §9.2.5) ----------------------------------------------------------


def _process_values(
    components: Mapping[str, Component],
    chains: Mapping[str, list[str]],
    commits: list[Commit],
    months: int,
) -> dict[str, dict[str, float | None]]:
    """Process properties of every component in one pass over the history (SPEC §9.2.4).

    A component without commits in the period has freshness 0 and knowledge distribution 0;
    its bounded evolution is not measured.
    """
    own: dict[str, int] = defaultdict(int)
    crossing: dict[str, int] = defaultdict(int)
    lines: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for commit in commits:
        touched = [file for file in commit.files if file in chains]
        inside: dict[str, int] = defaultdict(int)
        for file in touched:
            for component in chains[file]:
                inside[component] += 1
                lines[component][commit.author] += commit.files[file]
        for component, count in inside.items():
            own[component] += 1
            crossing[component] += count < len(touched)
    for path, measured in components.items():
        measured.authors = dict(lines[path])
    return {
        path: _process_of(component.loc, own[path], crossing[path], lines[path], months=months)
        for path, component in components.items()
    }


def _process_of(
    loc: int, own: int, crossing: int, authors: Mapping[str, int], *, months: int
) -> dict[str, float | None]:
    if not loc:
        return dict.fromkeys(PROCESS_PROPERTIES)
    changed = sum(authors.values())
    threshold = SIGNIFICANT_SHARE * changed
    significant = sum(1 for count in authors.values() if changed and count >= threshold)
    return {
        "bounded_evolution": PERCENT * crossing / own if own else None,
        "knowledge_distribution": significant / (loc / KLOC),
        "component_freshness": PERCENT * changed * MONTHS_PER_YEAR / months / loc,
    }


# -- ratings (SPEC §9.2.6) ---------------------------------------------------------------------


def _rate(component: Component, model: Model, components: Mapping[str, Component]) -> None:
    component.own = {
        prop: model.rate_architecture(prop, value)
        for prop, value in component.values.items()
        if value is not None and prop in model.architecture_limits
    }
    children = [components[child] for child in sorted(component.children)]
    for prop in PROPERTIES:
        weighted = [(child.ratings[prop], child.loc) for child in children if prop in child.ratings]
        internal = _weighted(weighted)
        parts = [value for value in (component.own.get(prop), internal) if value is not None]
        if parts:
            component.ratings[prop] = sum(parts) / len(parts)
    component.sub_characteristics = {
        name: rating
        for name, members in model.architecture_sub_characteristics.items()
        if (rating := mean([component.ratings[p] for p in members if p in component.ratings]))
        is not None
    }
    component.architecture = geometric_mean(list(component.sub_characteristics.values()))
    component.structure = geometric_mean(
        [component.ratings[prop] for prop in GRAPH_PROPERTIES if prop in component.ratings]
    )


def _weighted(pairs: list[tuple[float, int]]) -> float | None:
    total = sum(weight for _, weight in pairs)
    return sum(value * weight for value, weight in pairs) / total if total else None


def _bottom_up(components: Mapping[str, Component]) -> list[Component]:
    """Children before parents: deepest first (the repository root has depth 0)."""
    return sorted(components.values(), key=lambda component: -_depth(component.path))


def _depth(path: str) -> int:
    return 0 if path == ROOT else path.count("/") + 1


@dataclass(frozen=True)
class Settings:
    """The architecture configuration a run needs."""

    roots: tuple[str, ...] = (ROOT,)
    utility: tuple[str, ...] = ()
    process_metrics: bool = True
    history_months: int = 12


def analyse(
    graph: DependencyGraph,
    loc: Mapping[str, int],
    model: Model,
    settings: Settings,
    *,
    commits: list[Commit] | None = None,
) -> ArchitectureResult:
    """Measure and rate every component (SPEC §9.2.4-§9.2.6)."""
    utility = [re.compile(pattern) for pattern in settings.utility]
    modules = {path: loc.get(path, 0) for path in graph.modules}
    components, chains = _components(modules, settings.roots, utility)
    traffic = _traffic(module_weights(graph), chains, components)
    process = settings.process_metrics and commits is not None
    history = (
        _process_values(components, chains, commits, settings.history_months)
        if process and commits is not None
        else {}
    )
    for component in components.values():
        component.values = _graph_values(component, traffic[component.path], modules)
        component.values["data_coupling"] = None  # data stores are not detected yet
        component.values |= history.get(component.path, {})
    for component in _bottom_up(components):
        _rate(component, model, components)
    roots = tuple(root for root in settings.roots if root in components) or (
        (ROOT,) if ROOT in components else ()
    )
    system = _weighted(
        [
            (rating, components[root].loc)
            for root in roots
            if (rating := components[root].architecture) is not None
        ]
    )
    return ArchitectureResult(components, roots, chains, system, process)


class PathNotFoundError(ValueError):
    """A path that holds no production module with dependency support."""


def _normalised(path: str | None) -> str:
    return posixpath.normpath(path).removeprefix("./") if path else ROOT


def modules_under(result: ArchitectureResult, path: str | None) -> set[str]:
    """The modules at or below a file or directory path (all of them for `.`)."""
    prefix = _normalised(path)
    if prefix == ROOT:
        return set(result.chains)
    return {
        module for module in result.chains if module == prefix or module.startswith(f"{prefix}/")
    }


def component_at(result: ArchitectureResult, path: str) -> Component | None:
    """The component for a directory path (`.` or empty for the repository root)."""
    return result.components.get(_normalised(path))


def _children_at(result: ArchitectureResult, path: str) -> list[Component]:
    """A component's children; for a directory that is no component (for example a directory
    above the source roots), the outermost components below it."""
    parent = component_at(result, path)
    if parent is not None:
        return [result.components[child] for child in sorted(parent.children)] or [parent]
    prefix = _normalised(path)
    found = {
        next(
            name
            for name in result.chains[module]
            if name == prefix or name.startswith(f"{prefix}/")
        )
        for module in modules_under(result, prefix)
        if any(name == prefix or name.startswith(f"{prefix}/") for name in result.chains[module])
    }
    if not found:
        raise PathNotFoundError(f"{path}: no production module with dependency support here")
    return [result.components[name] for name in sorted(found)]


def internal_view(
    result: ArchitectureResult, graph: DependencyGraph, path: str | None
) -> dict[str, Any]:
    """The children of a component, their LOC, and the dependencies among them (SPEC §12.6)."""
    children = (
        _children_at(result, path) if path and _normalised(path) != ROOT else result.top_level()
    )
    names = {child.path for child in children}
    lines: dict[tuple[str, str], int] = defaultdict(int)
    for (source, target), weight in module_weights(graph).items():
        source_child = next((c for c in result.chains[source] if c in names), None)
        target_child = next((c for c in result.chains[target] if c in names), None)
        if source_child and target_child and source_child != target_child:
            lines[(source_child, target_child)] += weight
    return {
        "components": [
            {"path": child.path, "loc": child.loc, "utility": child.utility} for child in children
        ],
        "dependencies": [
            {"source": source, "target": target, "count": count}
            for (source, target), count in sorted(lines.items())
        ],
    }


EXTERNAL_LIMIT = 50
EXAMPLES = 3


def external_view(
    result: ArchitectureResult, graph: DependencyGraph, path: str, direction: str = "all"
) -> dict[str, Any]:
    """One-hop dependencies across the boundary of a file or directory (SPEC §12.6)."""
    normalised = _normalised(path)
    inside = modules_under(result, normalised)
    if not inside:
        raise PathNotFoundError(f"{path}: no production module with dependency support here")
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for (source, target), weight in sorted(module_weights(graph).items()):
        for wanted, here, there in (("outgoing", source, target), ("incoming", target, source)):
            if direction not in ("all", wanted) or here not in inside or there in inside:
                continue
            group = groups.setdefault(
                (wanted, _directory(there)),
                {"direction": wanted, "component": _directory(there), "count": 0, "examples": []},
            )
            group["count"] += weight
            if len(group["examples"]) < EXAMPLES:
                group["examples"].append({"inside": here, "outside": there})
    ranked = sorted(groups.values(), key=lambda group: -group["count"])
    return {
        "path": normalised,
        "total": len(ranked),
        "truncated": len(ranked) > EXTERNAL_LIMIT,
        "dependencies": ranked[:EXTERNAL_LIMIT],
    }


def _directory(module: str) -> str:
    return posixpath.dirname(module) or ROOT


def ratings_of(component: Component, identities: Mapping[str, str] | None = None) -> dict[str, Any]:
    """A component's ratings for reports and tools; with `identities` (`--show-authors`), the
    authors of its changes in the history period, most changed lines first."""
    shown = {} if identities is None else {"authors": _authors(component, identities)}
    return shown | {
        "path": component.path,
        "loc": component.loc,
        "utility": component.utility,
        "architecture": component.architecture,
        "structure": component.structure,
        "sub_characteristics": component.sub_characteristics,
        "properties": {
            prop: {"value": component.values.get(prop), "rating": component.ratings.get(prop)}
            for prop in PROPERTIES
        },
    }


def _authors(component: Component, identities: Mapping[str, str]) -> list[dict[str, Any]]:
    changed = sum(component.authors.values())
    ranked = sorted(
        component.authors.items(), key=lambda item: (-item[1], identities.get(item[0], ""))
    )
    return [
        {
            "author": identities.get(key, "unknown"),
            "changed_lines": lines,
            "share": round(PERCENT * lines / changed, 1) if changed else 0.0,
        }
        for key, lines in ranked
    ]


def iter_components(result: ArchitectureResult) -> Iterable[Component]:
    return (result.components[path] for path in sorted(result.components))


WORST_LIMIT = 20


def worst_view(
    result: ArchitectureResult,
    path: str | None,
    min_volume: float,
    count: int,
    *,
    identities: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Components ranked by structure rating, worst first (SPEC §9.2.6, §12.6)."""
    prefix = posixpath.normpath(path) if path else None
    ranked = [
        component
        for component in result.worst(min_volume / PERCENT, len(result.components))
        if prefix in (None, ROOT)
        or component.path == prefix
        or component.path.startswith(f"{prefix}/")
    ]
    limit = max(1, min(count, WORST_LIMIT))
    return {
        "total": len(ranked),
        "truncated": len(ranked) > limit,
        "components": [ratings_of(component, identities) for component in ranked[:limit]],
    }
