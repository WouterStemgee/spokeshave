"""The findings schema, rules and fingerprints (SPEC §10)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from spokeshave import __version__
from spokeshave.rating import Risk

SCHEMA_VERSION = 1
SEVERITIES = ("information", "low", "medium", "high", "critical")
# Open-source health findings have no triage status: decisions live in exclusions (SPEC §10.4).
UNTRIAGED_MODEL = "open-source"
_SEVERITY_OF_RISK = {Risk.MODERATE: "low", Risk.HIGH: "medium", Risk.VERY_HIGH: "high"}


@dataclass(frozen=True)
class Rule:
    """A rule's public identifier and documentation."""

    rule_id: str
    model: str
    title: str
    definition: str
    guidance: str


RULES: dict[str, Rule] = {
    rule.rule_id: rule
    for rule in (
        Rule(
            "maintainability/unit-size",
            "maintainability",
            "Unit size",
            "A unit (function, method, constructor) with more than 15 lines of code.",
            "Split the unit into smaller units that each do one thing, named after what they do.",
        ),
        Rule(
            "maintainability/unit-complexity",
            "maintainability",
            "Unit complexity",
            "A unit with a McCabe complexity above 5 (more than 4 branch points).",
            "Extract branches into well-named units, return early, or replace conditionals "
            "with a lookup or polymorphism.",
        ),
        Rule(
            "maintainability/unit-interfacing",
            "maintainability",
            "Unit interfacing",
            "A unit with more than 2 parameters (moderate risk) or more than 4 (high risk).",
            "Group parameters that belong together into an object, or split the unit so each "
            "part needs fewer inputs.",
        ),
        Rule(
            "maintainability/duplication",
            "maintainability",
            "Duplication",
            "A block of at least 6 lines of code that occurs more than once.",
            "Extract the shared code into one unit and call it from every place that "
            "duplicated it.",
        ),
        Rule(
            "maintainability/module-coupling",
            "maintainability",
            "Module coupling",
            "A module (source file) referenced from more than 10 statements in other modules.",
            "Split the module along the responsibilities its callers use, or put a narrower "
            "interface in front of it so callers depend on less.",
        ),
        Rule(
            "maintainability/component-independence",
            "maintainability",
            "Component independence",
            "A module that code in another top-level component depends on (an exposed module).",
            "Keep implementation details hidden: route other components through a small set of "
            "entry modules, or move the module to the component that uses it.",
        ),
        Rule(
            "maintainability/component-entanglement",
            "maintainability",
            "Component entanglement",
            "A dependency between top-level components that closes a cycle or skips a heavier "
            "path (a cyclic, indirect cyclic or transitive dependency).",
            "Break the cycle by moving the shared code to a component both can use, or invert "
            "the dependency through an interface owned by the depending component.",
        ),
        Rule(
            "architecture/undesirable-dependency",
            "architecture",
            "Undesirable dependency",
            "A dependency that an architecture rule or layer in spokeshave.toml forbids.",
            "Route the call through the component the rule allows, or move the code to the side "
            "of the boundary where it belongs. If the rule is out of date, change the rule.",
        ),
        Rule(
            "architecture/cyclic-dependency",
            "architecture",
            "Cyclic dependency",
            "A dependency between top-level components that is part of a cycle.",
            "Find the lightest dependency in the cycle and remove it: move the code it needs, or "
            "invert it through an interface owned by the depending component.",
        ),
        Rule(
            "architecture/bypassed-gateway",
            "architecture",
            "Bypassed gateway",
            "A change's dependency on a module of a component that other components otherwise "
            "use through a few entry modules.",
            "Call the component through its entry modules; if the entry modules lack what you "
            "need, extend them rather than reaching past them.",
        ),
        Rule(
            "architecture/new-dependency",
            "architecture",
            "New dependency",
            "A change's dependency between two components that had no dependency in that "
            "direction.",
            "Make sure the new dependency is intended; if it is, say so in the change "
            "description, otherwise move the code so the components stay independent.",
        ),
    )
}


UNTRUSTED_LIMIT = 1000


def quoted(text: str | None) -> str | None:
    """Free text from the repository, capped and marked as quoted data (SPEC §16.5)."""
    if text is None:
        return None
    capped = text[:UNTRUSTED_LIMIT] + ("…" if len(text) > UNTRUSTED_LIMIT else "")
    return '"""' + capped.replace('"""', '\\"\\"\\"') + '"""'


def register(rule: Rule) -> None:
    """Add a rule's documentation (`spokeshave explain`, guidance in reports)."""
    RULES.setdefault(rule.rule_id, rule)


def severity_for_risk(risk: Risk) -> str:
    """Maintainability severity from a risk category (SPEC §10.1)."""
    return _SEVERITY_OF_RISK.get(risk, "information")


def fingerprint(*parts: str) -> str:
    """A stable identifier from canonical parts (SPEC §10.3)."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


@dataclass(frozen=True)
class Location:
    """Where a finding is."""

    path: str
    start_line: int
    end_line: int
    unit: str | None = None
    component: str | None = None


@dataclass(frozen=True)
class Measure:
    """The measured value behind a metric finding."""

    metric: str
    value: float
    threshold: float
    base_value: float | None = None


@dataclass(frozen=True)
class Finding:
    """One located problem reported by a rule."""

    fingerprint: str
    rule: str
    model: str
    prop: str | None
    severity: str
    location: Location
    message: str
    risk: str | None = None
    measure: Measure | None = None
    weight: float | None = None
    change: str | None = None
    status: str = "RAW"
    related: tuple[Location, ...] = field(default=())
    remark: str | None = None
    cwe: tuple[int, ...] = ()
    categories: tuple[str, ...] = ()
    tool: str = "spokeshave"
    tool_guidance: str | None = None  # an external rule's help text, quoted when shown

    @property
    def guidance(self) -> str:
        rule = RULES.get(self.rule)
        if rule is not None:
            return rule.guidance
        return quoted(self.tool_guidance) or ""

    def to_dict(self) -> dict[str, Any]:
        """Serialise in the JSON schema of SPEC §10.1."""
        return {
            "schema_version": SCHEMA_VERSION,
            "fingerprint": self.fingerprint,
            "rule": self.rule,
            "model": self.model,
            "property": self.prop,
            "severity": self.severity,
            "risk": self.risk,
            "status": None if self.model == UNTRIAGED_MODEL else self.status,
            "location": _location_dict(self.location),
            "related_locations": [_location_dict(location) for location in self.related],
            "measure": _measure_dict(self.measure),
            "weight": self.weight,
            "message": self.message,
            "guidance": self.guidance,
            "change": self.change,
            "source": {
                "tool": self.tool,
                "version": __version__ if self.tool == "spokeshave" else None,
            },
            "classification": {
                "cwe": [f"CWE-{number}" for number in self.cwe],
                "categories": list(self.categories),
                "references": [
                    reference for number in self.cwe for reference in _cwe_references(number)
                ],
            },
            "remark": quoted(self.remark),
        }


def _cwe_references(cwe: int) -> list[str]:
    """MITRE's definition of a CWE and its OpenCRE record (SPEC §9.3.2)."""
    return [
        f"https://cwe.mitre.org/data/definitions/{cwe}.html",
        f"https://www.opencre.org/rest/v1/standard/CWE?sectionID={cwe}",
    ]


def _location_dict(location: Location) -> dict[str, Any]:
    return {
        "path": location.path,
        "start_line": location.start_line,
        "end_line": location.end_line,
        "unit": location.unit,
        "component": location.component,
    }


def _measure_dict(measure: Measure | None) -> dict[str, Any] | None:
    if measure is None:
        return None
    return {
        "metric": measure.metric,
        "value": measure.value,
        "base_value": measure.base_value,
        "threshold": measure.threshold,
    }


def severity_rank(severity: str) -> int:
    """Order severities from least to most severe."""
    return SEVERITIES.index(severity)
