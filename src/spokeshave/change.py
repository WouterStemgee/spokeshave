"""The change check: what did this change make worse? (SPEC §11)."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from pathlib import Path

from spokeshave import architecture_rules, drift, findings_models, git, scanners
from spokeshave.analysis import (
    Snapshot,
    analyse_sources,
    corrections,
    duplication_findings,
    module_finding,
    rated_facts,
    read_file,
    revision_sources,
    scope_rules,
    unit_finding,
)
from spokeshave.config import Config
from spokeshave.duplication import CloneClass
from spokeshave.findings import Finding
from spokeshave.maintainability import MaintainabilityRatings, metric_value
from spokeshave.model import UNIT_PROPERTIES, Model
from spokeshave.rating import Risk, risk_category
from spokeshave.scope import Category
from spokeshave.security import FINDINGS_MODELS, SECRET_RULE, above
from spokeshave.units import Unit

MODELS = ("maintainability", "architecture", "security", "reliability", "open-source")
AVAILABLE_MODELS = ("maintainability", "architecture", "security", "reliability")
GROWTH = 1.25
SIMILARITY = 0.7
MAINTAINABILITY_PROPERTIES = (*UNIT_PROPERTIES, "duplication", "module_coupling")


@dataclass(frozen=True)
class Change:
    """The files of a change and their changed line ranges (SPEC §7)."""

    base_ref: str | None
    base: str | None
    files: tuple[git.FileChange, ...]
    lines: dict[str, set[int] | None]  # ``None`` means every line is changed
    staged: bool = False
    head: str | None = None  # a commit as the working side (pre-push), instead of the tree

    def touches(self, path: str, start: int, end: int) -> bool:
        if path not in self.lines:
            return False
        changed = self.lines[path]
        return changed is None or any(start <= line <= end for line in changed)


@dataclass(frozen=True)
class Verdict:
    """A model's verdict on a change (SPEC §11.4)."""

    model: str
    status: str
    failed: bool
    detail: str


@dataclass
class CheckResult:
    """Everything a change check reports."""

    change: Change
    model_label: str
    findings: list[Finding]
    unchanged: list[Finding]
    resolved: list[Finding]
    verdicts: list[Verdict]
    ratings: dict[str, dict[str, float | None]]
    notes: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return any(verdict.failed for verdict in self.verdicts)


def detect_change(
    repo: Path, base_ref: str | None, *, staged: bool, head: str | None = None
) -> Change:
    """Resolve the base revision and list the change (SPEC §7.1, §7.2).

    The working side is the working tree, the index (`staged`), or a commit (`head`, used by the
    pre-push hook to judge the commits being pushed).
    """
    ref = git.resolve_base_ref(repo, base_ref)
    base = git.merge_base(repo, ref, head or "HEAD") if ref else None
    if base is None:
        paths = list(git.list_tree(repo, head)) if head else git.list_files(repo, staged=staged)
        files = tuple(git.FileChange("added", path, None) for path in paths)
        return Change(ref, None, files, dict.fromkeys(paths, None), staged, head)
    if head is not None:
        return _changes(repo, ref, base, git.Diff(staged=False, head=head))
    with git.diff_session(repo, staged=staged) as diff:
        return _changes(repo, ref, base, diff)


def _changes(repo: Path, ref: str | None, base: str, diff: git.Diff) -> Change:
    files = tuple(git.changed_files(repo, base, diff))
    lines = {
        item.path: _lines(repo, base, item, diff) for item in files if item.status != "deleted"
    }
    return Change(ref, base, files, lines, diff.staged, diff.head)


def _lines(repo: Path, base: str, item: git.FileChange, diff: git.Diff) -> set[int] | None:
    return None if item.status == "added" else git.changed_lines(repo, base, item, diff)


def snapshots(
    repo: Path, change: Change, config: Config, model: Model
) -> tuple[Snapshot, Snapshot]:
    """Analyse the base revision and the working side of the change."""
    rules = scope_rules(config)
    depth = int(config.get("maintainability", "component_depth"))
    read = _index_reader(repo) if change.staged else _disk_reader(repo)
    base_sources = revision_sources(repo, change.base) if change.base else {}
    if change.head is not None:
        work_sources = revision_sources(repo, change.head)
    else:
        work_sources = _apply(change, base_sources, read)
    fixes = corrections(config)
    base = analyse_sources(base_sources, rules, model, depth, corrections=fixes)
    return base, analyse_sources(work_sources, rules, model, depth, corrections=fixes)


def _disk_reader(repo: Path) -> Callable[[str], bytes | None]:
    return lambda path: read_file(repo / path)


def _index_reader(repo: Path) -> Callable[[str], bytes | None]:
    return lambda path: git.index_content(repo, path)


def _apply(
    change: Change, base_sources: dict[str, bytes], read: Callable[[str], bytes | None]
) -> dict[str, bytes]:
    sources = dict(base_sources)
    for item in change.files:
        sources.pop(item.base_path or item.path, None)
        content = None if item.status == "deleted" else read(item.path)
        if content is not None:
            sources[item.path] = content
    return sources


def run_check(
    repo: Path,
    config: Config,
    model: Model,
    change: Change,
    *,
    models: tuple[str, ...] = ("maintainability",),
) -> CheckResult:
    """Run the change check for the requested models; this version measures maintainability.
    Requested models that are not available yet are listed in the notes as not run."""
    notes = [
        f"not run: {name} arrives in a later release"
        for name in models
        if name not in AVAILABLE_MODELS
    ]
    result = CheckResult(change, model.label, [], [], [], [], {}, notes)
    if not any(name in models for name in AVAILABLE_MODELS):
        return result
    base, work = snapshots(repo, change, config, model)
    if "maintainability" in models:
        include_tests = bool(config.get("scope", "check_tests"))
        comparison = compare(change, base, work, include_tests=include_tests)
        ratings = _ratings(change, base, work)
        result.findings += comparison.worse
        result.unchanged += comparison.unchanged
        result.resolved += comparison.better
        result.verdicts.append(_maintainability_verdict(ratings, config))
        result.ratings = _ratings_table(ratings)
    if "architecture" in models:
        _check_architecture(change, (base, work), config, result)
    for name in FINDINGS_MODELS:
        if name in models:
            _check_findings_model((repo, config, change), (base, work), name, result)
    return result


def _check_findings_model(
    context: tuple[Path, Config, Change],
    sides: tuple[Snapshot, Snapshot],
    model: str,
    result: CheckResult,
) -> None:
    """Security or reliability findings the change introduced (SPEC §11.3, §11.4): the verdict
    fails on an introduced finding above the model's maximum severity, and always on a secret."""
    repo, config, change = context
    note = scanners.secret_scanner_note(config, repo) if model == "security" else None
    if note is not None:
        result.notes.append(note)
    introduced, fixed = findings_models.change_findings(
        repo, config, change, sides, model=model, content_of=_work_content(repo, change)
    )
    result.findings += introduced
    result.resolved += fixed
    objective = str(config.get("objectives", f"{model}_max_severity"))
    too_severe = [finding for finding in introduced if above(finding.severity, objective)]
    secrets = [finding for finding in introduced if finding.rule == SECRET_RULE]
    failed = bool(too_severe or secrets)
    if secrets:
        detail = f"{len(secrets)} secret(s) introduced"
    elif too_severe:
        detail = f"{len(too_severe)} introduced finding(s) above {objective}"
    else:
        detail = f"{len(introduced)} introduced finding(s), none above {objective}"
    status = "worsened" if introduced else "achieved"
    result.verdicts.append(Verdict(model, status, failed, detail))


def _work_content(repo: Path, change: Change) -> Callable[[str], bytes | None] | None:
    """The version of a file the check judges when it is not the working tree: the staged one,
    or the one in the commit being pushed."""
    if change.head is not None:
        head = change.head
        return lambda path: git.show_file(repo, head, path)
    return _index_reader(repo) if change.staged else None


def _check_architecture(
    change: Change, sides: tuple[Snapshot, Snapshot], config: Config, result: CheckResult
) -> None:
    """Architecture drift (SPEC §9.2.7); it never fails the check by itself (SPEC §11.4)."""
    renames = {item.path: item.base_path for item in change.files if item.base_path}
    changed = {item.path for item in change.files} | {
        item.base_path for item in change.files if item.base_path
    }
    rules = architecture_rules.rules_from(
        config.get("architecture", "rules"), config.get("architecture", "layers")
    )
    found = drift.drift(renames, changed, drift.Sides(*sides, rules))
    worse, better = drift.findings(found)
    result.findings += worse
    result.resolved += better
    status = "worsened" if worse else "achieved"
    detail = (
        f"{len(worse)} dependency finding(s) introduced or worsened; advisory unless "
        "--fail-on architecture"
        if worse
        else "no architecture drift"
    )
    result.verdicts.append(Verdict("architecture", status, False, detail))


@dataclass
class _Comparison:
    worse: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)
    better: list[Finding] = field(default_factory=list)


@dataclass(frozen=True)
class _Side:
    """One version of a changed file."""

    snapshot: Snapshot
    path: str
    units: list[Unit]
    lines: tuple[str, ...]


def _side(snapshot: Snapshot, path: str, *, include_tests: bool) -> _Side:
    item = snapshot.files.get(path)
    facts = rated_facts(item)
    if item is not None and facts is None and include_tests and item.file.category is Category.TEST:
        facts = item.facts
    if item is None or facts is None:
        return _Side(snapshot, path, [], ())
    return _Side(snapshot, path, list(facts.units), item.lines)


def compare(
    change: Change, base: Snapshot, work: Snapshot, *, include_tests: bool = False
) -> _Comparison:
    """Classify every unit and clone the change touched (SPEC §11.3)."""
    result = _Comparison()
    for item in change.files:
        before = _side(base, item.base_path or item.path, include_tests=include_tests)
        after = _side(work, item.path, include_tests=include_tests)
        if item.status == "deleted":
            after = _Side(work, item.path, [], ())
        _compare_file(change, before, after, result)
    _compare_duplication(_DuplicationContext(change, base, work, result))
    _compare_coupling(change, base, work, result)
    return result


def _deleted_modules(
    change: Change, base: Snapshot, fan_in: dict[str, int], result: _Comparison
) -> None:
    """A deleted module no longer carries its coupling: its finding is fixed."""
    for item in change.files:
        before = fan_in.get(item.path) if item.status == "deleted" else None
        finding = module_finding(base, item.path, before) if before is not None else None
        if finding is not None and before is not None:
            result.better.append(_with_change(finding, "fixed", before))


def _compare_coupling(change: Change, base: Snapshot, work: Snapshot, result: _Comparison) -> None:
    """Modules whose fan-in crossed a risk category because of the change (SPEC §11.3)."""
    edges = work.model.risk_edges["module_coupling"]
    base_fan_in = base.graph().fan_in()
    work_fan_in = work.graph().fan_in()
    renamed = {item.path: item.base_path for item in change.files if item.base_path}
    _deleted_modules(change, base, base_fan_in, result)
    for path, value in sorted(work_fan_in.items()):
        base_path = renamed.get(path, path)
        before = base_fan_in.get(base_path)
        risk_before = risk_category(before or 0, edges)
        risk_after = risk_category(value, edges)
        if risk_after > risk_before:
            finding = module_finding(work, path, value)
            if finding is not None:
                kind = "introduced" if risk_before is Risk.LOW else "worsened"
                result.worse.append(_with_change(finding, kind, before))
        elif risk_after < risk_before and before is not None:
            finding = module_finding(base, base_path, before)
            if finding is not None:
                kind = "fixed" if risk_after is Risk.LOW else "improved"
                result.better.append(_with_change(finding, kind, before))


def _compare_file(change: Change, before: _Side, after: _Side, result: _Comparison) -> None:
    matches = match_units(before.units, before.lines, after.units, after.lines)
    for index, unit in enumerate(after.units):
        partner = before.units[matches[index]] if index in matches else None
        changed = change.touches(after.path, unit.start_line, unit.end_line)
        pair = _UnitPair(before, after, unit, partner, changed)
        for prop in UNIT_PROPERTIES:
            _classify(pair, prop, result)
    matched = set(matches.values())
    for index, unit in enumerate(before.units):
        if index not in matched:
            _record_removed(before, unit, result)


@dataclass(frozen=True)
class _UnitPair:
    """A working-tree unit, the base unit it matched (if any), and whether the change touched it."""

    before: _Side
    after: _Side
    unit: Unit
    partner: Unit | None
    changed: bool


def match_units(
    base: list[Unit], base_lines: tuple[str, ...], work: list[Unit], work_lines: tuple[str, ...]
) -> dict[int, int]:
    """Match working-tree units to base units (SPEC §11.2); returns work index -> base index.

    Distances compare a base unit's start line, moved through the diff between the two versions,
    with the working unit's start line, so code inserted above does not change the pairing.
    """
    moved = line_mapper(base_lines, work_lines)
    available = set(range(len(base)))
    matches: dict[int, int] = {}
    for rule in (_same_signature, _same_name, _similar_body(base_lines, work_lines)):
        for index, unit in enumerate(work):
            candidates = [other for other in sorted(available) if rule(unit, base[other])]
            if index in matches or not candidates:
                continue
            chosen = min(
                candidates,
                key=lambda other: (
                    abs(moved(base[other].start_line) - unit.start_line),
                    base[other].name,
                ),
            )
            matches[index] = chosen
            available.discard(chosen)
    return matches


def line_mapper(base_lines: tuple[str, ...], work_lines: tuple[str, ...]) -> Callable[[int], int]:
    """Map a base line number to where that line (or its gap) is in the working file."""
    blocks = SequenceMatcher(None, base_lines, work_lines, autojunk=False).get_matching_blocks()

    def moved(line: int) -> int:
        index = line - 1
        offset = 0
        for start, target, size in blocks:
            if start > index:
                break
            if index < start + size:
                return target + (index - start) + 1
            offset = (target + size) - (start + size)
        return line + offset

    return moved


def _same_signature(unit: Unit, other: Unit) -> bool:
    return unit.name == other.name and unit.parameters == other.parameters


def _same_name(unit: Unit, other: Unit) -> bool:
    return unit.name == other.name


def _similar_body(
    base_lines: tuple[str, ...], work_lines: tuple[str, ...]
) -> Callable[[Unit, Unit], bool]:
    def rule(unit: Unit, other: Unit) -> bool:
        ours = _body(work_lines, unit)
        theirs = _body(base_lines, other)
        return SequenceMatcher(None, ours, theirs, autojunk=False).ratio() >= SIMILARITY

    return rule


def _body(lines: tuple[str, ...], unit: Unit) -> list[str]:
    return " ".join(lines[unit.start_line - 1 : unit.end_line]).split()


def _classify(pair: _UnitPair, prop: str, result: _Comparison) -> None:
    after, partner = pair.after, pair.partner
    finding = unit_finding(after.snapshot, after.path, pair.unit, prop)
    if partner is None:
        if finding is not None:
            result.worse.append(_with_change(finding, "introduced", None))
        return
    edges = after.snapshot.model.risk_edges[prop]
    value, base_value = metric_value(pair.unit, prop), metric_value(partner, prop)
    risk, base_risk = risk_category(value, edges), risk_category(base_value, edges)
    if risk < base_risk:
        before = pair.before
        found = unit_finding(before.snapshot, before.path, partner, prop)
        if found is not None:
            status = "improved" if finding else "fixed"
            result.better.append(_with_change(found, status, base_value))
    elif finding is not None and pair.changed:
        worsened = risk > base_risk or value > base_value * GROWTH
        target = result.worse if worsened else result.unchanged
        target.append(_with_change(finding, "worsened" if worsened else "unchanged", base_value))


def _record_removed(before: _Side, unit: Unit, result: _Comparison) -> None:
    for prop in UNIT_PROPERTIES:
        finding = unit_finding(before.snapshot, before.path, unit, prop)
        if finding is not None:
            result.better.append(_with_change(finding, "fixed", metric_value(unit, prop)))


def _with_change(finding: Finding, change: str, base_value: float | None) -> Finding:
    measure = replace(finding.measure, base_value=base_value) if finding.measure else None
    return replace(finding, change=change, measure=measure)


@dataclass(frozen=True)
class _CloneFinding:
    """A duplication finding paired with the clone class it describes."""

    finding: Finding
    clone: CloneClass


@dataclass
class _DuplicationContext:
    """The change, both snapshots and the result, plus indexes derived from them once."""

    change: Change
    base: Snapshot
    work: Snapshot
    result: _Comparison
    base_window_owners: dict[str, int] = field(init=False, repr=False)
    work_window_digests: set[str] = field(init=False, repr=False)
    changed_base_paths: set[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.base_window_owners = _base_window_owners(self.base)
        self.work_window_digests = _window_digests(self.work)
        self.changed_base_paths = _changed_base_paths(self.change)


def _compare_duplication(context: _DuplicationContext) -> None:
    """Record work clones the change introduced or worsened, and base clones it fixed."""
    _record_introduced_or_worsened_clones(context)
    _record_fixed_clones(context)


def _record_introduced_or_worsened_clones(context: _DuplicationContext) -> None:
    for clone_finding in _clone_findings(context.work):
        if _change_touches_clone(context.change, clone_finding.clone):
            _record_touched_work_clone(context, clone_finding)


def _record_touched_work_clone(context: _DuplicationContext, clone_finding: _CloneFinding) -> None:
    if _is_introduced_clone(context.base_window_owners, clone_finding.clone):
        context.result.worse.append(_with_change(clone_finding.finding, "introduced", None))
        return
    previous_redundant_loc = _shared_base_redundant_loc(context, clone_finding.clone)
    if clone_finding.clone.redundant_loc > previous_redundant_loc:
        finding = _with_change(clone_finding.finding, "worsened", previous_redundant_loc)
        context.result.worse.append(finding)


def _record_fixed_clones(context: _DuplicationContext) -> None:
    for clone_finding in _clone_findings(context.base):
        if _clone_was_fixed(context, clone_finding.clone):
            context.result.better.append(_with_change(clone_finding.finding, "fixed", None))


def _change_touches_clone(change: Change, clone: CloneClass) -> bool:
    return any(
        change.touches(instance.path, instance.start_line, instance.end_line)
        for instance in clone.instances
    )


def _is_introduced_clone(base_window_owners: dict[str, int], clone: CloneClass) -> bool:
    return any(digest not in base_window_owners for digest in clone.window_hashes)


def _shared_base_redundant_loc(context: _DuplicationContext, clone: CloneClass) -> int:
    shared_base_indexes = {context.base_window_owners[digest] for digest in clone.window_hashes}
    return sum(
        context.base.duplication.classes[index].redundant_loc for index in shared_base_indexes
    )


def _clone_was_fixed(context: _DuplicationContext, clone: CloneClass) -> bool:
    return _clone_disappeared(context.work_window_digests, clone) and _clone_uses_changed_path(
        context.changed_base_paths, clone
    )


def _clone_disappeared(work_window_digests: set[str], clone: CloneClass) -> bool:
    return all(digest not in work_window_digests for digest in clone.window_hashes)


def _clone_uses_changed_path(changed_base_paths: set[str], clone: CloneClass) -> bool:
    return any(instance.path in changed_base_paths for instance in clone.instances)


def _clone_findings(snapshot: Snapshot) -> list[_CloneFinding]:
    findings = duplication_findings(snapshot)
    clones = snapshot.duplication.classes
    return [_CloneFinding(finding, clone) for finding, clone in zip(findings, clones, strict=True)]


def _base_window_owners(base: Snapshot) -> dict[str, int]:
    return {
        digest: index
        for index, clone in enumerate(base.duplication.classes)
        for digest in clone.window_hashes
    }


def _window_digests(snapshot: Snapshot) -> set[str]:
    return {digest for clone in snapshot.duplication.classes for digest in clone.window_hashes}


def _changed_base_paths(change: Change) -> set[str]:
    return {file_change.base_path or file_change.path for file_change in change.files}


@dataclass(frozen=True)
class _Ratings:
    system_at_base: MaintainabilityRatings | None
    changed_before: MaintainabilityRatings | None
    changed_after: MaintainabilityRatings | None
    new_and_changed: MaintainabilityRatings | None
    production_changed: bool


def _ratings(change: Change, base: Snapshot, work: Snapshot) -> _Ratings:
    modified = [item for item in change.files if item.status in ("modified", "renamed")]
    kept = [item.path for item in change.files if item.status != "deleted"]
    before = [item.base_path or item.path for item in change.files if item.status != "added"]
    production_changed = any(_has_code(work, path) for path in kept) or any(
        _has_code(base, path) for path in before
    )
    return _Ratings(
        system_at_base=base.code_ratings(),
        changed_before=_rate_paths(base, [item.base_path or item.path for item in modified]),
        changed_after=_rate_paths(work, [item.path for item in modified]),
        new_and_changed=_rate_paths(work, kept),
        production_changed=production_changed,
    )


def _has_code(snapshot: Snapshot, path: str) -> bool:
    facts = rated_facts(snapshot.files.get(path))
    return facts is not None and facts.loc > 0


def _rate_paths(snapshot: Snapshot, paths: list[str]) -> MaintainabilityRatings | None:
    return snapshot.code_ratings(paths)


def _rating(ratings: MaintainabilityRatings | None, prop: str | None = None) -> float | None:
    if ratings is None:
        return None
    if prop is None:
        return ratings.overall
    result = ratings.properties.get(prop)
    return result.rating if result else None


@dataclass(frozen=True)
class _Outcome:
    """The evaluation of one objective: its status and the ratings compared."""

    status: str
    before: float | None = None
    after: float | None = None
    before_label: str = "changed code"


def _maintainability_verdict(ratings: _Ratings, config: Config) -> Verdict:
    objective = float(
        config.get("objectives", "new_and_changed_code")
        or config.get("objectives", "maintainability")
    )
    main = _evaluate(ratings, None, objective)
    failures = [
        f"{prop} worsened"
        for prop in MAINTAINABILITY_PROPERTIES
        if (target := config.get("objectives", prop)) is not None
        and _evaluate(ratings, prop, float(target)).status == "worsened"
    ]
    failed = main.status == "worsened" or bool(failures)
    detail = "; ".join([_describe(main, ratings, objective), *failures])
    return Verdict("maintainability", main.status, failed, detail)


def _evaluate(ratings: _Ratings, prop: str | None, target: float) -> _Outcome:
    """Achieved, or else improved, unchanged or worsened (SPEC §11.4)."""
    new_and_changed = _rating(ratings.new_and_changed, prop)
    if not ratings.production_changed or new_and_changed is None:
        return _Outcome("unknown")
    if _truncate(new_and_changed) >= target:
        return _Outcome("achieved")
    if ratings.changed_before is not None and ratings.changed_after is not None:
        before, after = _rating(ratings.changed_before, prop), _rating(ratings.changed_after, prop)
        return _Outcome(_delta(before, after), before, after)
    base = _rating(ratings.system_at_base, prop)
    return _Outcome(_delta(base, new_and_changed), base, new_and_changed, "system")


def _delta(before: float | None, after: float | None) -> str:
    if before is None or after is None:
        return "unknown"
    before_t, after_t = _truncate(before), _truncate(after)
    if after_t < before_t:
        return "worsened"
    return "improved" if after_t > before_t else "unchanged"


def _truncate(value: float) -> float:
    return math.floor(value * 100 + 1e-9) / 100


def _shown(value: float | None) -> str:
    return "n/a" if value is None else f"{math.floor(value * 10 + 1e-9) / 10:.1f}"


def _describe(outcome: _Outcome, ratings: _Ratings, objective: float) -> str:
    rating = _shown(_rating(ratings.new_and_changed))
    if outcome.status == "unknown" and not ratings.production_changed:
        return "no production code changed"
    if outcome.status == "unknown" and _rating(ratings.new_and_changed) is None:
        return "the change only removed production code"
    if outcome.status in ("achieved", "unknown"):
        reason = "" if outcome.status == "achieved" else "; no base revision to compare with"
        return f"new and changed code {rating}, objective {objective:.1f}{reason}"
    change = f"{_shown(outcome.before)} → {_shown(outcome.after)}"
    return f"{outcome.before_label} {change}, objective {objective:.1f}"


def _ratings_table(ratings: _Ratings) -> dict[str, dict[str, float | None]]:
    columns = {
        "system_at_base": ratings.system_at_base,
        "changed_code_before": ratings.changed_before,
        "new_and_changed_code": ratings.new_and_changed,
    }
    rows: list[str | None] = [None, *MAINTAINABILITY_PROPERTIES]
    return {
        row or "maintainability": {name: _rating(value, row) for name, value in columns.items()}
        for row in rows
    }
