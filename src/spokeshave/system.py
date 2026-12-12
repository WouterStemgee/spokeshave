"""Whole-system analysis: ratings, risk profiles and refactoring candidates (SPEC §9.1)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from spokeshave import (
    __version__,
    architecture,
    architecture_rules,
    git,
    history,
    open_source,
    triage,
)
from spokeshave import findings_models as findings_models_module
from spokeshave.analysis import (
    Snapshot,
    analyse_sources,
    corrections,
    duplication_findings,
    entanglement_findings,
    independence_findings,
    module_coupling_findings,
    scope_rules,
    unit_findings,
    working_tree_sources,
)
from spokeshave.architecture import ArchitectureResult, Evidence, Settings
from spokeshave.config import Config
from spokeshave.deadlines import summary
from spokeshave.findings import SCHEMA_VERSION, SEVERITIES, Finding
from spokeshave.findings_models import ModelFindings, enabled
from spokeshave.layout import layout_of
from spokeshave.maintainability import MaintainabilityRatings
from spokeshave.model import Model
from spokeshave.open_source import OpenSourceResult
from spokeshave.rating import PERCENT
from spokeshave.report import star_text
from spokeshave.scope import Category
from spokeshave.security import FINDINGS_MODELS, OPEN_STATUSES
from spokeshave.security_models import categorize


@dataclass(frozen=True)
class SystemResult:
    """The analysis of the working tree."""

    snapshot: Snapshot
    revision: str | None
    ratings: MaintainabilityRatings
    findings: list[Finding]
    repo: Path | None = None
    config: Config | None = None
    models: dict[str, ModelFindings] = field(default_factory=dict)
    open_source: OpenSourceResult | None = None

    @cached_property
    def architecture(self) -> ArchitectureResult | None:
        """The architecture model, computed on first use: it reads the git history."""
        if self.repo is None or self.config is None:
            return None
        return analyse_architecture(self.repo, self.config, self.snapshot)

    @property
    def production_loc(self) -> int:
        return self.snapshot.volume().loc

    @property
    def test_code_ratio(self) -> float | None:
        production = self.production_loc
        return PERCENT * self.snapshot.loc_of(Category.TEST) / production if production else None


def working_snapshot(repo: Path, config: Config, model: Model) -> Snapshot:
    """The analysis of every file of the working tree."""
    return analyse_sources(
        working_tree_sources(repo),
        scope_rules(config),
        model,
        layout_of(config),
        corrections=corrections(config),
    )


def architecture_rules_of(config: Config) -> list[architecture_rules.Rule]:
    """The configured architecture rules and layers."""
    return architecture_rules.rules_from(
        config.get("architecture", "rules"), config.get("architecture", "layers")
    )


def analyse_repository(
    repo: Path,
    config: Config,
    model: Model,
    *,
    findings_models: tuple[str, ...] = FINDINGS_MODELS,
) -> SystemResult:
    """Analyse every file of the working tree. `findings_models` chooses which findings-based
    models (security, reliability) run: they can run external scanners."""
    snapshot = working_snapshot(repo, config, model)
    models = {
        name: findings_models_module.analyse(repo, config, snapshot, name)
        for name in findings_models
    }
    health = open_source.analyse(snapshot, open_source.settings_of(config, repo))
    if "security" in models:
        _add_vulnerabilities(repo, config, models["security"], health)
    rules = architecture_rules_of(config)
    findings = [
        *unit_findings(snapshot),
        *duplication_findings(snapshot),
        *module_coupling_findings(snapshot),
        *independence_findings(snapshot),
        *entanglement_findings(snapshot),
        *architecture_rules.findings(snapshot.graph(), rules, snapshot.component_of),
        *(finding for result in models.values() for finding in result.findings),
        *health.findings,
    ]
    findings.sort(
        key=lambda f: (-(f.weight or 0.0), f.location.path, f.location.start_line, f.rule)
    )
    return SystemResult(
        snapshot, git.head(repo), snapshot.ratings(), findings, repo, config, models, health
    )


def architecture_settings(config: Config) -> Settings:
    """The architecture model's settings from configuration."""
    return Settings(
        layout=layout_of(config),
        utility=tuple(config.get("architecture", "utility")),
        process_metrics=bool(config.get("architecture", "process_metrics")),
        history_months=int(config.get("architecture", "history_months")),
    )


def analyse_architecture(
    repo: Path,
    config: Config,
    snapshot: Snapshot,
    *,
    process: bool = True,
    identities: dict[str, str] | None = None,
) -> ArchitectureResult:
    """The architecture model of a snapshot of the working tree (SPEC §9.2). Without `process`
    the git history is not read: enough for views that need no ratings. `identities` is filled
    with the authors behind the opaque keys, for `--show-authors` only."""
    settings = architecture_settings(config)
    wanted = process and settings.process_metrics
    commits = history.commits(repo, settings.history_months, identities) if wanted else None
    return architecture.analyse(
        snapshot.graph(),
        snapshot.module_loc(),
        snapshot.model,
        settings,
        evidence=Evidence(commits, snapshot.data_coupling()),
    )


def ratings_dict(result: SystemResult) -> dict[str, Any]:
    """Ratings, risk profiles and volume as a JSON-ready dictionary."""
    ratings = result.ratings
    return {
        "model": result.snapshot.model.label,
        "maintainability": ratings.overall,
        "sub_characteristics": ratings.sub_characteristics,
        "properties": {
            name: {"rating": value.rating, "risk_profile": value.profile, "value": value.value}
            for name, value in ratings.properties.items()
        },
        "not_measured": _not_measured(result),
        "dependencies": _dependencies_dict(result),
        "volume": {
            "production_loc": result.production_loc,
            "by_language": dict(result.snapshot.volume().loc_by_language),
        },
        "test_code_ratio": result.test_code_ratio,
        "architecture": architecture_dict(result.architecture),
        **{name: findings_model_dict(found) for name, found in result.models.items()},
        "open_source": _open_source_ratings(result.open_source),
    }


def _add_vulnerabilities(
    repo: Path, config: Config, security: ModelFindings, health: OpenSourceResult
) -> None:
    """Known vulnerabilities of dependencies join the security findings (SPEC §9.3.1), with
    their categories and triage status."""
    found = categorize(
        enabled(config, "security", open_source.vulnerability_findings(health.assessments)),
        str(config.get("security", "model")),
    )
    security.findings = sorted(
        [*security.findings, *triage.apply(found, triage.read(repo))],
        key=lambda finding: (finding.location.path, finding.location.start_line, finding.rule),
    )
    if health.vulnerabilities_measured:
        security.analysed.append(f"{open_source.VULNERABILITY_RULE}/")


def _open_source_ratings(result: OpenSourceResult | None) -> dict[str, Any] | None:
    if result is None:
        return None
    return {
        "rating": result.ratings.overall,
        "dimensions": result.ratings.dimensions,
        "dependencies": len(result.assessments),
        "notes": result.notes,
    }


def findings_model_dict(result: ModelFindings) -> dict[str, Any]:
    """A findings-based model's rating, open findings per severity, and what ran."""
    counts: dict[str, int] = {}
    for finding in result.findings:
        if finding.status in OPEN_STATUSES:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return {
        "rating": result.rating,
        "open_findings": counts,
        **({"remediation": summary(result.deadlines)} if result.model == "security" else {}),
        "model": result.model_name,
        "model_source": result.model_source,
        "categories": result.categories,
        "scanners": result.scanners,
        "notes": result.notes,
    }


def architecture_dict(result: ArchitectureResult | None) -> dict[str, Any] | None:
    """The architecture rating and the top-level components' ratings."""
    if result is None:
        return None
    return {
        "rating": result.system,
        "process_metrics": result.process_metrics,
        "components": [architecture.ratings_of(component) for component in result.top_level()],
        "data_stores": [store.to_dict() for store in result.data_stores],
    }


def _dependencies_dict(result: SystemResult) -> dict[str, Any]:
    graph = result.snapshot.graph()
    return {
        "modules": len(graph.modules),
        "edges": sum(1 for _ in graph.graph_edges()),
        "partial_languages": sorted(set(graph.partial.values())),
        "communication_density": result.snapshot.entanglement().density,
    }


def _not_measured(result: SystemResult) -> list[str]:
    measured = set(result.ratings.properties)
    wanted = {
        prop for members in result.snapshot.model.sub_characteristics.values() for prop in members
    }
    return sorted(wanted - measured)


def render_ratings_text(result: SystemResult) -> str:
    """Ratings for humans."""
    return (
        _maintainability_text(result)
        + _architecture_text(result.architecture)
        + "".join(_findings_model_text(found) for found in result.models.values())
        + _open_source_text(result.open_source)
    )


def _open_source_text(result: OpenSourceResult | None) -> str:
    if result is None:
        return ""
    lines = [
        "",
        f"Open-source health: {star_text(result.ratings.overall)}   "
        f"{len(result.assessments)} dependencies",
    ]
    lines += [
        f"  {dimension:<24} " + (star_text(value) if value is not None else "not measured")
        for dimension, value in result.ratings.dimensions.items()
        if dimension != "stability"
    ]
    lines += [f"  {note}" for note in result.notes]
    return "\n".join(lines) + "\n"


def _findings_model_text(result: ModelFindings) -> str:
    counts = findings_model_dict(result)["open_findings"]
    levels = ", ".join(f"{counts[level]} {level}" for level in SEVERITIES[::-1] if level in counts)
    lines = [
        "",
        f"{result.model.capitalize()}: {star_text(result.rating)}"
        + (f"   open: {levels}" if levels else "   no open findings"),
    ]
    if result.scanners:
        lines.append(f"  scanners: {', '.join(result.scanners)}")
    overdue = [item for item in result.deadlines if item.overdue_days > 0]
    if overdue:
        counts = summary(result.deadlines)["past_deadline"]
        levels = ", ".join(f"{count} {severity}" for severity, count in counts.items() if count)
        lines.append(f"  past the remediation deadline: {levels}")
    lines += [f"  {note}" for note in result.notes]
    return "\n".join(lines) + "\n"


def _architecture_text(result: ArchitectureResult | None) -> str:
    if result is None:
        return ""
    lines = ["", f"Architecture: {star_text(result.system)}"]
    if not result.process_metrics:
        lines.append("  (process metrics off)")
    lines += [
        f"  {component.path:<40} {star_text(component.architecture)}  {component.loc} LOC"
        + ("  utility" if component.utility else "")
        for component in result.top_level()
    ]
    return "\n".join(lines) + "\n"


def _maintainability_text(result: SystemResult) -> str:
    ratings = result.ratings
    lines = [
        f"Maintainability: {star_text(ratings.overall)}   model {result.snapshot.model.label}",
        "",
    ]
    lines += [
        f"  {name:<24} {star_text(value)}"
        for name, value in sorted(ratings.sub_characteristics.items())
    ]
    lines.append("")
    for name, value in ratings.properties.items():
        detail = "" if value.profile is None else "  " + _profile_text(value.profile)
        if value.profile is None and value.value is not None:
            detail = f"  {value.value:.1f}%"
        lines.append(f"  {name:<24} {star_text(value.rating)}{detail}")
    lines += [
        f"  {name:<24} not measured ({_reason(result, name)})" for name in _not_measured(result)
    ]
    partial = sorted(set(result.snapshot.graph().partial.values()))
    if partial:
        lines += [
            "",
            f"Dependencies: partial for {', '.join(partial)} (no dependency resolver yet)",
        ]
    ratio = result.test_code_ratio
    lines += [
        "",
        f"Volume: {result.production_loc} LOC; test code ratio: "
        + ("n/a" if ratio is None else f"{ratio:.0f}%"),
    ]
    return "\n".join(lines) + "\n"


def _reason(result: SystemResult, name: str) -> str:
    if not result.snapshot.graph().modules:
        return "no dependency resolver for the languages of this code"
    if name == "component_entanglement":
        return "no dependencies between top-level components"
    return "no production code with dependency support"


def _profile_text(profile: dict[str, float]) -> str:
    return ", ".join(f"{name.replace('_', ' ')} {value:.1f}%" for name, value in profile.items())


def render_system_text(result: SystemResult, limit: int) -> str:
    """Ratings followed by the top refactoring candidates."""
    lines = [
        render_ratings_text(result).rstrip("\n"),
        "",
        f"Top refactoring candidates ({len(result.findings)} total):",
    ]
    for finding in result.findings[:limit]:
        where = f"{finding.location.path}:{finding.location.start_line}"
        lines.append(f"  {finding.severity:<7} {where}  {finding.message}")
    return "\n".join(lines) + "\n"


def system_json(result: SystemResult) -> str:
    """The analysis report written to ``.spokeshave/reports/latest.json``."""
    data = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "spokeshave", "version": __version__},
        "revision": result.revision,
        "ratings": ratings_dict(result),
        "findings": [finding.to_dict() for finding in result.findings],
    }
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
