"""Security and reliability models: categories for findings by their CWE (SPEC §9.3.2, §9.4).

The mappings are data files built by `scripts/build_security_models.py` from views MITRE publishes
in the CWE catalog (reliability-top10 is Spokeshave's own). A finding's categories are those of
its CWEs; findings without a mapped CWE form one more category in the rating.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import replace
from functools import cache
from importlib import resources
from typing import Any

from spokeshave.config import RELIABILITY_MODELS, SECURITY_MODELS
from spokeshave.findings import Finding, Measure
from spokeshave.security import severity_from_score

# Listed in SPEC §9.3.2, without a published CWE mapping to build from yet.
PLANNED_MODELS = ("pci-dss-4", "owasp-asvs-5", "owasp-asvs-4", "owasp-lcnc-top10")
MODELS_OF = {"security": SECURITY_MODELS, "reliability": RELIABILITY_MODELS}


@cache
def _data(name: str) -> dict[str, Any]:
    resource = resources.files("spokeshave").joinpath("data", "security_models", f"{name}.json")
    data: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    return data


def categories_of(name: str) -> dict[str, str]:
    """A model's categories: identifier and title."""
    categories: dict[str, str] = _data(name)["categories"]
    return categories


def source_of(name: str) -> str:
    source: str = _data(name)["source"]
    return source


def categorize(findings: Iterable[Finding], name: str) -> list[Finding]:
    """Give findings the categories their CWEs have in a model."""
    mapping: dict[str, list[str]] = _data(name)["cwe"]
    return [
        replace(
            finding,
            categories=tuple(
                sorted({category for cwe in finding.cwe for category in mapping.get(str(cwe), ())})
            ),
        )
        for finding in findings
    ]


# The attack vector of each deployment type (SPEC §9.3.3, `project.deployment`).
ATTACK_VECTOR = {"public-facing": "N", "connected": "A", "internal": "L", "physical": "P"}
BENCHMARK = "cwe-benchmark-2026"  # the benchmark of the spokeshave-2026 model
FIXED_SEVERITY_RULES = ("security/secret",)  # SPEC §10.2: secrets are always critical


@cache
def _benchmark(name: str) -> dict[str, dict[str, float]]:
    resource = resources.files("spokeshave").joinpath("data", "benchmark", f"{name}.json")
    scores: dict[str, dict[str, float]] = json.loads(resource.read_text(encoding="utf-8"))["scores"]
    return scores


def benchmark_score(cwes: Iterable[int], deployment: str, name: str = BENCHMARK) -> float | None:
    """The highest benchmark score of a finding's CWEs for the deployment's attack vector."""
    vector = ATTACK_VECTOR.get(deployment, "N")
    scores = _benchmark(name)
    found = [scores[str(cwe)][vector] for cwe in cwes if vector in scores.get(str(cwe), {})]
    return max(found) if found else None


def scored(findings: Iterable[Finding], deployment: str) -> list[Finding]:
    """Security findings with the severity of their CWE benchmark score, before triage; findings
    without a scored CWE keep the tool's severity (SPEC §9.3.3)."""
    result = []
    for finding in findings:
        score = (
            None
            if finding.rule in FIXED_SEVERITY_RULES
            else benchmark_score(finding.cwe, deployment)
        )
        if score is None:
            result.append(finding)
            continue
        result.append(
            replace(
                finding,
                severity=severity_from_score(score),
                measure=Measure("cwe_benchmark_cvss", score, 0),
            )
        )
    return result
