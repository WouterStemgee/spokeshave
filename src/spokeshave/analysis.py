"""Analysis of a set of source files: categories, units, duplication and ratings."""

from __future__ import annotations

import os
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from spokeshave import git
from spokeshave.cache import cached_extract
from spokeshave.config import Config
from spokeshave.duplication import (
    CloneClass,
    CodeLines,
    DuplicationResult,
    comparable_lines,
    detect,
)
from spokeshave.findings import Finding, Location, Measure, fingerprint, severity_for_risk
from spokeshave.maintainability import (
    METRIC_OF,
    CodeVolume,
    LocatedUnit,
    MaintainabilityRatings,
    metric_value,
    rate_volume,
)
from spokeshave.model import UNIT_PROPERTIES, Model
from spokeshave.rating import Risk, risk_category
from spokeshave.scope import (
    MAX_FILE_BYTES,
    Category,
    ClassifiedFile,
    ScopeRules,
    classify,
    source_root_of,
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


@dataclass
class Snapshot:
    """The analysis of one revision (or the working tree) of a repository."""

    files: dict[str, AnalysedFile]
    duplication: DuplicationResult
    model: Model
    component_depth: int = 1
    source_roots: tuple[str, ...] = (".",)
    _ratings: MaintainabilityRatings | None = field(default=None, repr=False)
    _system_volume: CodeVolume | None = field(default=None, repr=False)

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
        if self._ratings is None:
            self._ratings = rate_volume(self.volume(), self.model)
        return self._ratings

    def component_of(self, path: str) -> str:
        """The top-level component of a file (SPEC §4)."""
        root = source_root_of(path, self.source_roots) or "."
        relative = path if root == "." else path[len(root) + 1 :]
        directories = PurePosixPath(relative).parts[:-1][: self.component_depth]
        if not directories:
            return "(root)" if root == "." else root
        prefix = "" if root == "." else f"{root}/"
        return prefix + "/".join(directories)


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
    sources: Mapping[str, bytes], rules: ScopeRules, model: Model, component_depth: int = 1
) -> Snapshot:
    """Analyse file contents keyed by repository-relative path."""
    files = {path: _analyse_file(path, content, rules) for path, content in sorted(sources.items())}
    duplication = detect(_comparable_files(files))
    return Snapshot(files, duplication, model, component_depth, rules.source_roots)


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


# Stands in for a file larger than MAX_FILE_BYTES, which is never read. The NUL byte makes it
# binary, so it is classified as excluded (SPEC §6.2).
TOO_LARGE = b"\0"


def read_file(file: Path) -> bytes | None:
    """A working-tree file's content as git would store it, without reading oversized files."""
    if file.is_symlink():
        return os.readlink(file).encode()  # git stores the link target
    if not file.is_file():
        return None
    return TOO_LARGE if file.stat().st_size > MAX_FILE_BYTES else file.read_bytes()


def working_tree_sources(repo: Path) -> dict[str, bytes]:
    """Read every tracked and untracked, non-ignored file of the working tree."""
    sources: dict[str, bytes] = {}
    for path in git.list_files(repo):
        content = read_file(repo / path)
        if content is not None:
            sources[path] = content
    return sources


def revision_sources(repo: Path, rev: str) -> dict[str, bytes]:
    """Read every file of a commit without checking it out; oversized files are not read."""
    sizes = git.list_tree(repo, rev)
    small = [path for path, size in sizes.items() if size <= MAX_FILE_BYTES]
    blobs = git.read_blobs(repo, rev, small)
    oversized = {path: TOO_LARGE for path, size in sizes.items() if size > MAX_FILE_BYTES}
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
