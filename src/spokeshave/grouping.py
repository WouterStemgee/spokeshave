"""Finding activity and grouping (SPEC §9.3.5, §12.4).

A finding's **activity** comes from the triage ledger: `resolved` when it is fixed, `recurring`
when it is open again after it was fixed, `new` otherwise. `spokeshave findings --group-by` groups
findings by activity, tool, severity, status, CWE, location (file) or model.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence

from spokeshave.findings import SEVERITIES, Finding
from spokeshave.triage import Decision

GROUPS = ("activity", "tool", "severity", "status", "cwe", "location", "model")
ACTIVITIES = ("new", "recurring", "resolved")
_STATUSES = ("RAW", "REFINED", "WILL_FIX", "ACCEPTED", "FALSE_POSITIVE", "FIXED")


def fixed_before(decisions: Iterable[Decision]) -> frozenset[str]:
    """Fingerprints of findings that were fixed at some point."""
    return frozenset(decision.fingerprint for decision in decisions if decision.status == "FIXED")


def activity(finding: Finding, fixed: frozenset[str]) -> str:
    if finding.status == "FIXED":
        return "resolved"
    return "recurring" if finding.fingerprint in fixed else "new"


def keys(finding: Finding, by: str, fixed: frozenset[str]) -> list[str]:
    """The groups a finding belongs to: one, except for CWE, where it is in each of its own."""
    if by == "activity":
        return [activity(finding, fixed)]
    if by == "cwe":
        return [f"CWE-{number}" for number in finding.cwe] or ["none"]
    if by == "location":
        return [finding.location.path]
    return [str(getattr(finding, _ATTRIBUTES.get(by, by)))]


_ATTRIBUTES = {"tool": "tool", "severity": "severity", "status": "status", "model": "model"}


def grouped(
    findings: Sequence[Finding], by: str, fixed: frozenset[str]
) -> list[tuple[str, list[Finding]]]:
    """Findings per group, in a meaningful order: severities and statuses by rank, activities
    new first, everything else by name."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        for key in keys(finding, by, fixed):
            groups[key].append(finding)
    return sorted(groups.items(), key=lambda item: _order(by, item[0]))


def _order(by: str, key: str) -> tuple[int, str]:
    ranked = {"severity": SEVERITIES[::-1], "status": _STATUSES, "activity": ACTIVITIES}.get(by)
    if ranked and key in ranked:
        return (ranked.index(key), key)
    return (len(ranked or ()), key)
