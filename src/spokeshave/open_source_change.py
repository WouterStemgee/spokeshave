"""Open-source health in the change check (SPEC §11.3, §11.4).

A change is judged by the dependencies it adds or upgrades in a manifest or lockfile. Such a
dependency violates an objective when its vulnerability, license or freshness risk is above
`open_source_max_severity`, `open_source_max_license_risk` or `open_source_max_freshness_risk`;
only those risks are introduced findings. The verdict fails only on a violation that a newer
version fixes; the others need investigation. When a dimension that has an objective could not
be measured (no network, no OSV database), the verdict is unknown rather than achieved.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

from spokeshave import open_source
from spokeshave.analysis import Snapshot
from spokeshave.config import Config
from spokeshave.findings import Finding
from spokeshave.inventory import Dependency, inventory
from spokeshave.open_source import RISKS, Assessment
from spokeshave.open_source_data import enrich

# The objective that limits each dimension, and whether a newer version can fix a violation.
OBJECTIVES = {
    "vulnerability": "open_source_max_severity",
    "license": "open_source_max_license_risk",
    "freshness": "open_source_max_freshness_risk",
}


@dataclass
class OpenSourceChange:
    """What a change did to the dependencies, judged against the objectives."""

    findings: list[Finding] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)  # fixable: fail the verdict
    investigate: list[str] = field(default_factory=list)  # no fix known
    changed: int = 0
    notes: list[str] = field(default_factory=list)
    unmeasured: list[str] = field(
        default_factory=list
    )  # dimensions with an objective, not measured


def check(repo: Path, config: Config, sides: tuple[Snapshot, Snapshot]) -> OpenSourceChange:
    base, work = sides
    settings = open_source.settings_of(config, repo)
    before, _ = inventory(base.config_files)
    after, notes = inventory(work.config_files)
    known = {(d.ecosystem, d.name, d.version) for d in before}
    changed = [
        dependency
        for dependency in after
        if (dependency.ecosystem, dependency.name, dependency.version) not in known
        and (dependency.direct or settings.transitive)
    ]
    result = OpenSourceChange(changed=len(changed), notes=list(notes))
    if not changed:
        return result
    data = enrich(changed, settings.client, settings.blocklist, settings.osv_database)
    result.notes += data.notes
    assessments = open_source.assess(changed, settings, data)
    above: set[tuple[str, str]] = set()
    for item in assessments:
        above |= _judge(item, config, result)
    result.findings = [
        replace(finding, change="introduced")
        for finding in open_source.findings(assessments)
        if (finding.rule.removeprefix("open-source/"), finding.location.path) in above
    ]
    return result


def _judge(item: Assessment, config: Config, result: OpenSourceChange) -> set[tuple[str, str]]:
    """Record one dependency's violations; returns the (dimension, path) pairs above objective."""
    above = set()
    for dimension, key in OBJECTIVES.items():
        objective = config.get("objectives", key)
        risk = item.counted(dimension)
        if objective is None:
            continue
        if item.risks[dimension] is None:
            result.unmeasured.append(dimension)
            continue
        if risk is None or not _above(risk, str(objective)):
            continue
        above |= {(dimension, path) for path in item.dependency.paths}
        label = f"{item.dependency.purl} {dimension} {risk}"
        target = result.violations if _fixable(item, dimension, str(objective)) else None
        (target if target is not None else result.investigate).append(label)
    return above


def _above(risk: str, objective: str) -> bool:
    ceiling = RISKS.index(objective) if objective in RISKS else _severity_level(objective)
    return RISKS.index(risk) > ceiling


def _severity_level(objective: str) -> int:
    """`open_source_max_severity` is a severity; `information` allows no risk above none."""
    return 0 if objective == "information" else RISKS.index(objective)


def _fixable(item: Assessment, dimension: str, objective: str) -> bool:
    dependency: Dependency = item.dependency
    if dimension == "vulnerability":  # one upgrade must fix every advisory above the objective
        over = [advisory for advisory in item.advisories if _above(advisory.severity, objective)]
        version = dependency.exact_version or ""
        return bool(over) and all(advisory.fix_after(version) for advisory in over)
    if dimension == "freshness":
        return item.releases is not None and item.releases.next is not None
    return False  # a license is not fixed by another version
