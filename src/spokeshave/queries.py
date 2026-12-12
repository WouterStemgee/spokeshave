"""Questions agents and the CLI ask about a repository, shared by the CLI and the MCP server."""

from __future__ import annotations

import difflib
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from spokeshave import git
from spokeshave.analysis import (
    Snapshot,
    analyse_sources,
    corrections,
    revision_sources,
    scope_rules,
    source_lines,
)
from spokeshave.change import Change, compare
from spokeshave.config import Config
from spokeshave.findings import Finding
from spokeshave.findings_models import change_findings
from spokeshave.layout import layout_of
from spokeshave.maintainability import MaintainabilityRatings
from spokeshave.model import Model
from spokeshave.system import SystemResult
from spokeshave.triage import apply, inline_acceptance, read, reconcile

# The rules whose findings a full analysis detects: their absence means fixed.
ANALYSED_RULES = (
    "maintainability/",
    "architecture/undesirable-dependency",
    "architecture/cyclic-dependency",
)


def record_fixed(repo: Path, result: SystemResult) -> None:
    """Record `FIXED` for triaged findings that the analysis no longer detects (SPEC §10.4)."""
    try:
        identity = git.author_identity(repo)
    except git.GitError:
        identity = "unknown"
    analysed = tuple(prefix for model in result.models.values() for prefix in model.analysed)
    config = result.config
    actor = f"spokeshave ({identity})"
    if config is None:
        reconcile(repo, result.findings, actor, ANALYSED_RULES + analysed)
        return

    def skipped(rule: str) -> bool:
        """A findings-model rule that was disabled, or left out by `enabled_rules`."""
        model = rule.split("/", 1)[0]
        if model not in result.models:
            return False
        enabled = list(config.get(model, "enabled_rules"))
        return rule in config.get(model, "disabled_rules") or bool(enabled and rule not in enabled)

    reconcile(repo, result.findings, actor, ANALYSED_RULES + analysed, skipped=skipped)


def triaged(repo: Path, result: SystemResult) -> list[Finding]:
    """System findings with ledger statuses and inline acceptances applied (SPEC §10.4)."""
    findings = apply(result.findings, read(repo))
    return [_inline(result.snapshot, finding) for finding in findings]


_INLINE_MODELS = ("maintainability", "architecture")  # SPEC §10.4


def _inline(snapshot: Snapshot, finding: Finding) -> Finding:
    item = snapshot.files.get(finding.location.path)
    if item is None or finding.status != "RAW" or finding.model not in _INLINE_MODELS:
        return finding
    reason = inline_acceptance(item.lines, finding.location.start_line, finding.rule)
    return replace(finding, status="ACCEPTED", remark=reason) if reason else finding


def ratings_summary(ratings: MaintainabilityRatings) -> dict[str, Any]:
    """A compact, JSON-ready view of maintainability ratings."""
    return {
        "maintainability": ratings.overall,
        "sub_characteristics": ratings.sub_characteristics,
        "properties": {name: value.rating for name, value in ratings.properties.items()},
    }


def component_ratings(snapshot: Snapshot) -> dict[str, dict[str, Any]]:
    """Ratings per top-level component (SPEC §9.1.9)."""
    groups: dict[str, list[str]] = defaultdict(list)
    for item in snapshot.production():
        groups[snapshot.component_of(item.path)].append(item.path)
    return {
        name: ratings_summary(ratings)
        for name, paths in sorted(groups.items())
        if (ratings := snapshot.code_ratings(paths)) is not None
    }


def language_ratings(snapshot: Snapshot) -> dict[str, dict[str, Any]]:
    """Ratings and LOC per language."""
    groups: dict[str, list[str]] = defaultdict(list)
    for item in snapshot.production():
        if item.file.language is not None:
            groups[item.file.language.name].append(item.path)
    result = {}
    for name, paths in sorted(groups.items()):
        ratings = snapshot.code_ratings(paths)
        if ratings is not None:
            result[name] = {"loc": snapshot.volume(paths).loc, **ratings_summary(ratings)}
    return result


@dataclass(frozen=True)
class GuardrailResult:
    """What a proposed file content would introduce (SPEC §12.6)."""

    path: str
    base: str | None
    findings: list[Finding]
    security: list[Finding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.findings and not self.security


def guardrails_check(
    repo: Path, config: Config, model: Model, path: str, *, content: str
) -> GuardrailResult:
    """Judge one file's proposed content against the same file at the base revision."""
    base_ref = git.resolve_base_ref(repo, config.get("project", "base") or None)
    base_commit = git.merge_base(repo, base_ref) if base_ref else None
    rules = scope_rules(config)
    layout = layout_of(config)
    base_sources = revision_sources(repo, base_commit) if base_commit else {}
    old = base_sources.get(path)
    work_sources = {**base_sources, path: content.encode("utf-8")}
    fixes = corrections(config)
    base = analyse_sources(base_sources, rules, model, layout, corrections=fixes)
    work = analyse_sources(work_sources, rules, model, layout, corrections=fixes)
    status = "modified" if old is not None else "added"
    lines = changed_lines(old.decode("utf-8", "replace"), content) if old is not None else None
    change = Change(
        base_ref,
        base_commit,
        (git.FileChange(status, path, path if old else None),),
        {path: lines},
    )
    worse = compare(change, base, work).worse
    security, _ = change_findings(
        repo, config, change, (base, work), model="security", secrets=False
    )
    return GuardrailResult(path, base_commit, [f for f in worse if _involves(f, path)], security)


def _involves(finding: Finding, path: str) -> bool:
    """Whether a finding is in the file, also when it is anchored elsewhere (a clone class
    anchored at an earlier file lists this one as a related location)."""
    locations = (finding.location, *finding.related)
    return any(location.path == path for location in locations)


def changed_lines(old: str, new: str) -> set[int]:
    """Lines of ``new`` that are added or modified, plus neighbours of deletions."""
    matcher = difflib.SequenceMatcher(None, source_lines(old), source_lines(new), autojunk=False)
    lines: set[int] = set()
    for tag, _, _, start, end in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            lines.update(range(start + 1, end + 1))
        elif tag == "delete":
            lines.update((start, start + 1))
    return lines
