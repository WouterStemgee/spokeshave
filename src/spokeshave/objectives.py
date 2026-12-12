"""Objective statuses (SPEC §9.6.2): `met`, `not met` or `unknown` at a revision, and between two
revisions `improved`, `unchanged` or `worsened`."""

from __future__ import annotations

from typing import Any

from spokeshave.config import Config
from spokeshave.findings import SEVERITIES
from spokeshave.rating import display
from spokeshave.security import OPEN_STATUSES, above
from spokeshave.system import SystemResult

PROPERTIES = (
    "duplication",
    "unit_size",
    "unit_complexity",
    "unit_interfacing",
    "module_coupling",
    "component_independence",
    "component_entanglement",
)
STATUSES = ("met", "not met", "unknown")


def evaluate(config: Config, result: SystemResult) -> dict[str, dict[str, Any]]:
    """Every objective with a target: its target, the measured value and its status."""
    found: dict[str, dict[str, Any]] = {}
    targets = config.values["objectives"]
    ratings = result.ratings
    measured: dict[str, float | None] = {
        "maintainability": ratings.overall,
        "test_code_ratio": result.test_code_ratio,
        **{
            name: ratings.properties[name].rating if name in ratings.properties else None
            for name in PROPERTIES
        },
    }
    if targets.get("architecture") is not None:
        measured["architecture"] = result.architecture.system if result.architecture else None
    for name, value in measured.items():
        target = targets.get(name)
        if target is not None:
            found[name] = _rating(float(target), value)
    for model in ("security", "reliability"):
        target = targets.get(f"{model}_max_severity")
        if target is not None and model in result.models:
            open_findings = [
                finding.severity
                for finding in result.models[model].findings
                if finding.status in OPEN_STATUSES
            ]
            worst = max(open_findings, key=SEVERITIES.index, default="none")
            status = "not met" if worst != "none" and above(worst, str(target)) else "met"
            found[f"{model}_max_severity"] = {"target": target, "value": worst, "status": status}
    found |= _open_source(config, result)
    return found


# The open-source objectives and the risk dimension each limits (SPEC §9.6.2).
OPEN_SOURCE_OBJECTIVES = {
    "open_source_max_severity": "vulnerability",
    "open_source_max_license_risk": "license",
    "open_source_max_freshness_risk": "freshness",
}
_RISKS = ("none", "low", "medium", "high", "critical")


def _open_source(config: Config, result: SystemResult) -> dict[str, dict[str, Any]]:
    """The worst counted risk of a dimension against its objective; `unknown` when nothing
    in that dimension was measured (vulnerabilities: when OSV did not answer for every package)."""
    health = result.open_source
    found: dict[str, dict[str, Any]] = {}
    for key, dimension in OPEN_SOURCE_OBJECTIVES.items():
        target = config.values["objectives"].get(key)
        if target is None:
            continue
        risks = [] if health is None else [item.counted(dimension) for item in health.assessments]
        measured = [risk for risk in risks if risk is not None]
        unknown = health is None or not measured
        if dimension == "vulnerability":
            unknown = health is None or not health.vulnerabilities_measured
        worst = max(measured, key=_RISKS.index, default="none")
        status = "unknown" if unknown else ("not met" if _beyond(worst, str(target)) else "met")
        found[key] = {"target": target, "value": None if unknown else worst, "status": status}
    return found


def _beyond(risk: str, target: str) -> bool:
    """A risk above an objective; a severity target `information` allows no risk."""
    ceiling = 0 if target == "information" else _RISKS.index(target) if target in _RISKS else 0
    return _RISKS.index(risk) > ceiling


def _rating(target: float, value: float | None) -> dict[str, Any]:
    if value is None:
        return {"target": target, "value": None, "status": "unknown"}
    return {"target": target, "value": value, "status": "met" if value >= target else "not met"}


def trend(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    """How an objective moved between two snapshots: improved, unchanged or worsened."""
    if before is None or after is None or "unknown" in (before["status"], after["status"]):
        return "unchanged" if before == after else "unknown"
    if before["status"] != after["status"]:
        return "improved" if after["status"] == "met" else "worsened"
    left, right = before["value"], after["value"]
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        left, right = float(display(left)), float(display(right))  # compared as shown
        return "improved" if right > left else "worsened" if right < left else "unchanged"
    if isinstance(left, str) and isinstance(right, str) and left in _ORDER and right in _ORDER:
        return (
            "improved"
            if _ORDER.index(right) < _ORDER.index(left)
            else ("worsened" if _ORDER.index(right) > _ORDER.index(left) else "unchanged")
        )
    return "unchanged"


_ORDER = ("none", *SEVERITIES)
