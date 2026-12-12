"""Analysis of a set of source files: categories, units, duplication and ratings."""

from __future__ import annotations

import os
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from spokeshave import datastores, git
from spokeshave.cache import cached_extract
from spokeshave.components import (
    CYCLIC,
    Entanglement,
    Independence,
    Violation,
    communication_lines,
    entanglement,
    independence,
)
from spokeshave.config import Config
from spokeshave.datastores import DataCoupling, DataModel, data_coupling
from spokeshave.dependencies import DependencyGraph, Edge, SourceModule, build_graph
from spokeshave.duplication import (
    CloneClass,
    CodeLines,
    DuplicationResult,
    comparable_lines,
    detect,
)
from spokeshave.findings import Finding, Location, Measure, fingerprint, severity_for_risk
from spokeshave.inventory import is_inventory_file, requirement_includes
from spokeshave.layout import Layout, tree
from spokeshave.maintainability import (
    METRIC_OF,
    CodeVolume,
    LocatedUnit,
    MaintainabilityRatings,
    Structure,
    metric_value,
    rate_volume,
)
from spokeshave.model import UNIT_PROPERTIES, Model
from spokeshave.rating import Risk, risk_category
from spokeshave.scope import (
    MAX_FILE_BYTES,
    MAX_INVENTORY_BYTES,
    TOO_LARGE,
    Category,
    ClassifiedFile,
    ScopeRules,
    classify,
)
from spokeshave.units import SourceFacts, Unit

_RULE_OF = {
    "unit_size": "maintainability/unit-size",
    "unit_complexity": "maintainability/unit-complexity",
    "unit_interfacing": "maintainability/unit-interfacing",
}
_METRIC_LABEL = {
    "unit_size": "lines of code",
    "unit_complexity": "McCabe complexity",
    "unit_interfacing": "parameters",
}


@dataclass(frozen=True)
class AnalysedFile:
    """A classified file with its facts when it is code."""

    file: ClassifiedFile
    facts: SourceFacts | None
    lines: tuple[str, ...] = ()

    @property
    def path(self) -> str:
        return self.file.path


@dataclass(frozen=True)
class Corrections:
    """Manual corrections from `architecture.add_dependencies`,
    `architecture.remove_dependencies` (SPEC §9.2.1) and `architecture.merge_data_stores`
    (SPEC §9.2.3)."""

    add: tuple[dict[str, object], ...] = ()
    remove: tuple[dict[str, object], ...] = ()
    merge_data_stores: tuple[dict[str, object], ...] = ()


@dataclass
class Snapshot:
    """The analysis of one revision (or the working tree) of a repository."""

    files: dict[str, AnalysedFile]
    duplication: DuplicationResult
    model: Model
    layout: Layout = field(default_factory=Layout)
    source_roots: tuple[str, ...] = (".",)
    config_files: dict[str, bytes] = field(default_factory=dict, repr=False)
    corrections: Corrections = field(default_factory=Corrections)
    # The first bytes of JavaScript files outside the code scope, where copied libraries are
    # recognised by their header comment (SPEC §9.5.1).
    script_heads: dict[str, bytes] = field(default_factory=dict, repr=False)
    # Prisma schemas and SQL files, where data entities are declared (SPEC §9.2.3).
    schema_files: dict[str, str] = field(default_factory=dict, repr=False)
    _ratings: MaintainabilityRatings | None = field(default=None, repr=False)
    _system_volume: CodeVolume | None = field(default=None, repr=False)
    _graph: DependencyGraph | None = field(default=None, repr=False)
    _memo: dict[str, Any] = field(default_factory=dict, repr=False)

    def production(self) -> list[AnalysedFile]:
        return [item for item in self.files.values() if item.file.category is Category.PRODUCTION]

    def loc_of(self, category: Category) -> int:
        return sum(
            item.facts.loc
            for item in self.files.values()
            if item.file.category is category and item.facts
        )

    def volume(self, paths: Iterable[str] | None = None) -> CodeVolume:
        """The production code to rate, optionally restricted to some files."""
        if paths is None:
            if self._system_volume is None:
                self._system_volume = _volume(self.production(), self.duplication)
            return self._system_volume
        chosen = [self.files[path] for path in paths if path in self.files]
        production = [item for item in chosen if item.file.category is Category.PRODUCTION]
        return _volume(production, self.duplication)

    def ratings(self) -> MaintainabilityRatings:
        """The system's maintainability ratings, with every property (SPEC §9.1)."""
        if self._ratings is None:
            structure = self.structure()
            self._ratings = rate_volume(
                self.volume(),
                self.model,
                structure,
                independence=self.independence().percentage,
                entanglement=self.entanglement().degree,
            )
        return self._ratings

    def code_ratings(self, paths: Iterable[str] | None = None) -> MaintainabilityRatings | None:
        """Ratings of some files (or all) on the code-level properties: the unit properties,
        duplication and module coupling. Component properties need the whole system and are
        left out, so ratings of a change and of the system compare like with like."""
        volume = self.volume(paths)
        if not volume.loc:
            return None
        chosen = None if paths is None else set(paths)
        return rate_volume(volume, self.model, self.structure(chosen))

    def source_modules(self) -> list[SourceModule]:
        """The production modules with their text, for the dependency graph and data stores."""
        return [
            SourceModule(item.path, item.file.language.name, "\n".join(item.lines))
            for item in self.production()
            if item.facts is not None and item.file.language is not None
        ]

    def graph(self) -> DependencyGraph:
        """The dependency graph of the production modules (SPEC §9.2.1)."""
        if self._graph is None:
            modules = self.source_modules()
            self._graph = build_graph(
                modules,
                self.config_files,
                source_roots=self.source_roots,
                add=self.corrections.add,
                remove=self.corrections.remove,
            )
            tree(self.layout, self._graph.modules)  # an invalid group fails every command alike
        return self._graph

    def module_loc(self) -> dict[str, int]:
        """LOC of every production module in the dependency graph."""
        if "module_loc" not in self._memo:
            self._memo["module_loc"] = {
                path: facts.loc
                for path in self.graph().modules
                if (facts := rated_facts(self.files.get(path))) is not None
            }
        loc: dict[str, int] = self._memo["module_loc"]
        return loc

    def structure(self, paths: set[str] | None = None) -> Structure:
        """Fan-in and LOC of the graph's modules, optionally restricted to some files."""
        loc = self.module_loc()
        if paths is not None:
            loc = {path: value for path, value in loc.items() if path in paths}
        fan_in = self.graph().fan_in()
        return Structure({path: fan_in.get(path, 0) for path in loc}, loc)

    def independence(self) -> Independence:
        if "independence" not in self._memo:
            self._memo["independence"] = independence(
                self.graph(), self.component_of, self.module_loc()
            )
        result: Independence = self._memo["independence"]
        return result

    def entanglement(self) -> Entanglement:
        if "entanglement" not in self._memo:
            lines = communication_lines(self.graph(), self.component_of)
            self._memo["entanglement"] = entanglement(lines)
        result: Entanglement = self._memo["entanglement"]
        return result

    def edges_between(self) -> dict[tuple[str, str], list[Edge]]:
        """Module dependencies grouped by their pair of top-level components."""
        if "edges_between" not in self._memo:
            groups: dict[tuple[str, str], list[Edge]] = defaultdict(list)
            for edge in self.graph().graph_edges():
                groups[(self.component_of(edge.source), self.component_of(edge.target))].append(
                    edge
                )
            self._memo["edges_between"] = dict(groups)
        grouped: dict[tuple[str, str], list[Edge]] = self._memo["edges_between"]
        return grouped

    def data_model(self) -> DataModel:
        """Data entities, their stores and the modules that access them (SPEC §9.2.3)."""
        if "data_model" not in self._memo:
            self._memo["data_model"] = datastores.detect(
                self.source_modules(),
                self.schema_files,
                self.graph(),
                self.corrections.merge_data_stores,
            )
        model: DataModel = self._memo["data_model"]
        return model

    def data_coupling(self) -> DataCoupling:
        """Who accesses each entity, and each store's data coupling (SPEC §9.2.4)."""
        if "data_coupling" not in self._memo:
            self._memo["data_coupling"] = data_coupling(self.data_model(), self.component_of)
        coupling: DataCoupling = self._memo["data_coupling"]
        return coupling

    def component_of(self, path: str) -> str:
        """The top-level component of a file (SPEC §4), remembered: it is asked for every
        dependency, and defined components match globs."""
        known: dict[str, str] = self._memo.setdefault("component_of", {})
        if path not in known:
            known[path] = self.layout.top_level(path)
        return known[path]


def scope_rules(config: Config) -> ScopeRules:
    """Scope rules from configuration."""
    return ScopeRules(
        exclude=tuple(config.get("scope", "exclude")),
        vendored=tuple(config.get("scope", "vendored")),
        generated=tuple(config.get("scope", "generated")),
        test=tuple(config.get("scope", "test")),
        languages=tuple(config.get("scope", "languages")),
        default_excludes=bool(config.get("scope", "default_excludes")),
        source_roots=tuple(
            PurePosixPath(root).as_posix() for root in config.get("project", "source_roots")
        ),
    )


def analyse_sources(
    sources: Mapping[str, bytes],
    rules: ScopeRules,
    model: Model,
    layout: Layout | None = None,
    *,
    corrections: Corrections | None = None,
) -> Snapshot:
    """Analyse file contents keyed by repository-relative path. Without a layout, top-level
    components are the directories directly below the source roots."""
    files = {path: _analyse_file(path, content, rules) for path, content in sorted(sources.items())}
    duplication = detect(_comparable_files(files))
    config_files = {
        path: sources[path]
        for path, item in files.items()
        if _is_dependency_config(path) and _config_category(path, sources[path], rules)
    }
    # Files that requirement files include with `-r`, under the same scope rules: never from
    # tests, vendored code or excluded paths.
    in_scope = {
        path: sources[path]
        for path, item in files.items()
        if item.file.category not in (Category.EXCLUDED, Category.VENDORED, Category.TEST)
    }
    config_files |= {path: in_scope[path] for path in requirement_includes(in_scope)}
    script_heads = {
        path: sources[path][:SCRIPT_HEAD_BYTES]
        for path, item in files.items()
        if path.endswith(".js") and item.file.category in LIBRARY_CATEGORIES
    }
    return Snapshot(
        files,
        duplication,
        model,
        layout or Layout(roots=rules.source_roots),
        rules.source_roots,
        config_files,
        corrections or Corrections(),
        script_heads=script_heads,
        schema_files=_schema_files(sources, files),
    )


SCRIPT_HEAD_BYTES = 1024
SCHEMA_SUFFIXES = (".sql", ".prisma")
SCHEMA_CATEGORIES = (Category.PRODUCTION, Category.NON_CODE)


def _schema_files(
    sources: Mapping[str, bytes], files: Mapping[str, AnalysedFile]
) -> dict[str, str]:
    """SQL and Prisma files of the system: not tests, generated, vendored or excluded."""
    return {
        path: sources[path].decode("utf-8", "replace")
        for path, item in files.items()
        if path.lower().endswith(SCHEMA_SUFFIXES)
        and item.file.category in SCHEMA_CATEGORIES
        and sources[path] != TOO_LARGE
    }


# Where a copied third-party file can be: not excluded, generated or test code.
LIBRARY_CATEGORIES = (Category.PRODUCTION, Category.VENDORED, Category.NON_CODE)


_DEPENDENCY_CONFIGS = frozenset(
    {"package.json", "tsconfig.json", "jsconfig.json", "go.mod", "Cargo.toml"}
)


def _config_category(path: str, content: bytes, rules: ScopeRules) -> bool:
    """Whether a configuration file belongs to the system: not vendored, a test or excluded by
    scope. A lockfile's "generated" header and its size do not exclude it; an unread one is
    passed on so the inventory can say it was skipped."""
    if content == TOO_LARGE:
        return is_inventory_file(path)
    category = classify(path, content[:4096], rules).category
    return category not in (Category.EXCLUDED, Category.VENDORED, Category.TEST)


def _is_dependency_config(path: str) -> bool:
    """Files the resolvers and the dependency inventory read: manifests, lockfiles, compiler path
    aliases and Go modules."""
    name = PurePosixPath(path).name
    return (
        name in _DEPENDENCY_CONFIGS
        or (name.startswith("tsconfig.") and name.endswith(".json"))
        or is_inventory_file(path)
    )


def corrections(config: Config) -> Corrections:
    """Manual dependency corrections from configuration."""
    return Corrections(
        add=tuple(config.get("architecture", "add_dependencies")),
        remove=tuple(config.get("architecture", "remove_dependencies")),
        merge_data_stores=tuple(config.get("architecture", "merge_data_stores")),
    )


def _analyse_file(path: str, content: bytes, rules: ScopeRules) -> AnalysedFile:
    classified = classify(path, content[:4096], rules)
    if len(content) > MAX_FILE_BYTES:
        classified = ClassifiedFile(path, Category.EXCLUDED, classified.language)
    if classified.language is None or classified.category not in (
        Category.PRODUCTION,
        Category.TEST,
    ):
        return AnalysedFile(classified, None)
    text = content.decode("utf-8", "replace")
    reader = f"source{classified.language.extensions[0]}"
    return AnalysedFile(classified, cached_extract(path, text, reader), source_lines(text))


def source_lines(text: str) -> tuple[str, ...]:
    """Split on newlines only, like the reference extractor, so line numbers agree."""
    return tuple(line.removesuffix("\r") for line in text.split("\n"))


def rated_facts(item: AnalysedFile | None) -> SourceFacts | None:
    """The facts of a production code file, or ``None`` for anything else."""
    if item is None or item.file.category is not Category.PRODUCTION:
        return None
    return item.facts


def _comparable_files(files: dict[str, AnalysedFile]) -> list[CodeLines]:
    comparable = []
    for item in files.values():
        facts = rated_facts(item)
        if facts is not None:
            language = item.file.language
            prefixes = language.import_prefixes if language else ()
            comparable.append(comparable_lines(item.path, item.lines, facts.code_lines, prefixes))
    return comparable


def _volume(items: list[AnalysedFile], duplication: DuplicationResult) -> CodeVolume:
    units: list[LocatedUnit] = []
    loc: dict[str, int] = defaultdict(int)
    redundant: dict[str, int] = defaultdict(int)
    for item in items:
        if item.facts is None or item.file.language is None or item.facts.loc == 0:
            continue
        language = item.file.language.name
        units += [LocatedUnit(item.path, language, unit) for unit in item.facts.units]
        loc[language] += item.facts.loc
        redundant[language] += len(duplication.redundant_lines.get(item.path, set()))
    return CodeVolume(tuple(units), dict(loc), dict(redundant))


def size_limit(path: str) -> int:
    """The largest file that is read: dependency inventory files, which are data, may be
    larger than source files."""
    return MAX_INVENTORY_BYTES if is_inventory_file(path) else MAX_FILE_BYTES


def read_file(file: Path, path: str | None = None) -> bytes | None:
    """A working-tree file's content as git would store it, without reading oversized files.
    `path` is its repository path, which decides the size limit (the file name otherwise)."""
    if file.is_symlink():
        return os.readlink(file).encode()  # git stores the link target
    if not file.is_file():
        return None
    limit = size_limit(path or file.name)
    return TOO_LARGE if file.stat().st_size > limit else file.read_bytes()


def working_tree_sources(repo: Path) -> dict[str, bytes]:
    """Read every tracked and untracked, non-ignored file of the working tree."""
    sources: dict[str, bytes] = {}
    for path in git.list_files(repo):
        content = read_file(repo / path, path)
        if content is not None:
            sources[path] = content
    return sources


def revision_sources(repo: Path, rev: str) -> dict[str, bytes]:
    """Read every file of a commit without checking it out; oversized files are not read."""
    sizes = git.list_tree(repo, rev)
    small = [path for path, size in sizes.items() if size <= size_limit(path)]
    blobs = git.read_blobs(repo, rev, small)
    oversized = {path: TOO_LARGE for path, size in sizes.items() if size > size_limit(path)}
    return {**oversized, **blobs}


def unit_findings(snapshot: Snapshot) -> list[Finding]:
    """Refactoring candidates for the unit properties (SPEC §9.1.10)."""
    findings = []
    for item in snapshot.production():
        units = item.facts.units if item.facts else ()
        for unit in units:
            findings += [
                finding
                for prop in UNIT_PROPERTIES
                if (finding := unit_finding(snapshot, item.path, unit, prop)) is not None
            ]
    return findings


def unit_finding(snapshot: Snapshot, path: str, unit: Unit, prop: str) -> Finding | None:
    """The finding for one unit and property, or ``None`` when the unit is low risk."""
    total_loc = snapshot.volume().loc
    edges = snapshot.model.risk_edges[prop]
    value = metric_value(unit, prop)
    risk = risk_category(value, edges)
    if risk is Risk.LOW:
        return None
    return Finding(
        fingerprint=fingerprint(
            _RULE_OF[prop],
            path,
            unit.name,
            str(unit.parameters),
            str(_ordinal(snapshot, path, unit)),
        ),
        rule=_RULE_OF[prop],
        model="maintainability",
        prop=prop,
        severity=severity_for_risk(risk),
        risk=risk.label,
        location=Location(
            path, unit.start_line, unit.end_line, unit.name, snapshot.component_of(path)
        ),
        measure=Measure(METRIC_OF[prop], value, edges[0]),
        weight=unit.loc / total_loc if total_loc else 0.0,
        message=(
            f"{unit.name} has {value} {_METRIC_LABEL[prop]}; the guideline is at most {edges[0]}."
        ),
    )


def module_coupling_findings(snapshot: Snapshot) -> list[Finding]:
    """Modules above low risk for fan-in (SPEC §9.1.4)."""
    fan_in = snapshot.graph().fan_in()
    return [
        finding
        for path in sorted(snapshot.module_loc())
        if (finding := module_finding(snapshot, path, fan_in.get(path, 0))) is not None
    ]


def module_finding(snapshot: Snapshot, path: str, fan_in: int) -> Finding | None:
    """The module coupling finding of a module, or ``None`` when its fan-in is low risk."""
    edges = snapshot.model.risk_edges["module_coupling"]
    risk = risk_category(fan_in, edges)
    if risk is Risk.LOW:
        return None
    total = snapshot.volume().loc
    return Finding(
        fingerprint=fingerprint("maintainability/module-coupling", path),
        rule="maintainability/module-coupling",
        model="maintainability",
        prop="module_coupling",
        severity=severity_for_risk(risk),
        risk=risk.label,
        location=_whole_file(snapshot, path),
        measure=Measure("fan_in", fan_in, edges[0]),
        weight=snapshot.module_loc().get(path, 0) / total if total else 0.0,
        message=(
            f"{path} is referenced from {fan_in} statements in other modules; "
            f"the guideline is at most {edges[0]}."
        ),
    )


def independence_findings(snapshot: Snapshot) -> list[Finding]:
    """Exposed modules: modules other top-level components depend on (SPEC §9.1.5)."""
    users = snapshot.independence().users
    loc = snapshot.module_loc()
    total = snapshot.volume().loc
    return [
        Finding(
            fingerprint=fingerprint("maintainability/component-independence", path),
            rule="maintainability/component-independence",
            model="maintainability",
            prop="component_independence",
            severity="low",
            location=_whole_file(snapshot, path),
            weight=loc.get(path, 0) / total if total else 0.0,
            message=(
                f"{path} is used from {len(components)} other component"
                f"{'s' if len(components) != 1 else ''}: {', '.join(sorted(components))}."
            ),
        )
        for path, components in sorted(users.items())
    ]


def entanglement_findings(snapshot: Snapshot) -> list[Finding]:
    """Violating communication lines between top-level components (SPEC §9.1.6)."""
    result = snapshot.entanglement()
    total = result.total_weight
    return [_violation_finding(snapshot, violation, total) for violation in result.violations]


def _violation_finding(snapshot: Snapshot, violation: Violation, total: int) -> Finding:
    edges = sorted(
        snapshot.edges_between().get((violation.source, violation.target), []),
        key=lambda edge: (-edge.weight, edge.source, edge.target),
    )
    heaviest = edges[0]
    first_line = min((line for line, _ in heaviest.lines), default=1)
    return Finding(
        fingerprint=fingerprint(
            "maintainability/component-entanglement", violation.source, violation.target
        ),
        rule="maintainability/component-entanglement",
        model="maintainability",
        prop="component_entanglement",
        severity="medium" if violation.kind == CYCLIC else "low",
        location=Location(heaviest.source, first_line, first_line, None, violation.source),
        related=tuple(_whole_file(snapshot, edge.target) for edge in edges[:5]),
        measure=Measure("references", violation.weight, 0),
        weight=violation.weight / total if total else 0.0,
        message=(
            f"{violation.kind.capitalize()} dependency from component {violation.source} to "
            f"{violation.target} ({violation.weight} references)."
        ),
    )


def _whole_file(snapshot: Snapshot, path: str) -> Location:
    item = snapshot.files.get(path)
    end = max(1, len(item.lines)) if item is not None else 1
    return Location(path, 1, end, None, snapshot.component_of(path))


def duplication_findings(snapshot: Snapshot) -> list[Finding]:
    """One finding per clone class (SPEC §9.1.3)."""
    total = snapshot.volume().loc
    return [_clone_finding(snapshot, clone, total) for clone in snapshot.duplication.classes]


def _ordinal(snapshot: Snapshot, path: str, unit: Unit) -> int:
    """Position of a unit among same-named units with the same parameter count (SPEC §10.3)."""
    item = snapshot.files.get(path)
    units = item.facts.units if item is not None and item.facts is not None else (unit,)
    twins = [
        other for other in units if (other.name, other.parameters) == (unit.name, unit.parameters)
    ]
    return next((index for index, other in enumerate(twins) if other == unit), 0)


DUPLICATION_MEDIUM = 20
DUPLICATION_HIGH = 100


def duplication_severity(redundant_loc: int) -> str:
    """Severity of a clone class by its redundant lines (SPEC §10.2)."""
    if redundant_loc >= DUPLICATION_HIGH:
        return "high"
    return "medium" if redundant_loc >= DUPLICATION_MEDIUM else "low"


def _clone_finding(snapshot: Snapshot, clone: CloneClass, total_loc: int) -> Finding:
    first, *others = clone.instances
    components = {snapshot.component_of(instance.path) for instance in clone.instances}
    scope = (
        "in the same file"
        if clone.same_file
        else ("in one component" if len(components) == 1 else "across components")
    )
    return Finding(
        fingerprint=fingerprint("maintainability/duplication", *clone.window_hashes),
        rule="maintainability/duplication",
        model="maintainability",
        prop="duplication",
        severity=duplication_severity(clone.redundant_loc),
        location=Location(
            first.path, first.start_line, first.end_line, None, snapshot.component_of(first.path)
        ),
        related=tuple(Location(other.path, other.start_line, other.end_line) for other in others),
        measure=Measure("redundant_loc", clone.redundant_loc, 0),
        weight=clone.redundant_loc / total_loc if total_loc else 0.0,
        message=(
            f"A block of {clone.loc} lines occurs {clone.occurrences} times {scope} "
            f"({clone.redundant_loc} redundant lines)."
        ),
    )
