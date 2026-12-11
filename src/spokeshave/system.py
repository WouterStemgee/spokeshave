"""Whole-system analysis: ratings, risk profiles and refactoring candidates (SPEC §9.1)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from spokeshave import __version__, git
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
from spokeshave.config import Config
from spokeshave.findings import SCHEMA_VERSION, Finding
from spokeshave.maintainability import MaintainabilityRatings
from spokeshave.model import Model
from spokeshave.rating import PERCENT
from spokeshave.report import star_text
from spokeshave.scope import Category


@dataclass(frozen=True)
class SystemResult:
    """The analysis of the working tree."""

    snapshot: Snapshot
    revision: str | None
    ratings: MaintainabilityRatings
    findings: list[Finding]

    @property
    def production_loc(self) -> int:
        return self.snapshot.volume().loc

    @property
    def test_code_ratio(self) -> float | None:
        production = self.production_loc
        return PERCENT * self.snapshot.loc_of(Category.TEST) / production if production else None


def analyse_repository(repo: Path, config: Config, model: Model) -> SystemResult:
    """Analyse every file of the working tree."""
    depth = int(config.get("maintainability", "component_depth"))
    snapshot = analyse_sources(
        working_tree_sources(repo),
        scope_rules(config),
        model,
        depth,
        corrections=corrections(config),
    )
    findings = [
        *unit_findings(snapshot),
        *duplication_findings(snapshot),
        *module_coupling_findings(snapshot),
        *independence_findings(snapshot),
        *entanglement_findings(snapshot),
    ]
    findings.sort(
        key=lambda f: (-(f.weight or 0.0), f.location.path, f.location.start_line, f.rule)
    )
    return SystemResult(snapshot, git.head(repo), snapshot.ratings(), findings)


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
