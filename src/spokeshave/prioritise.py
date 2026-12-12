"""Prioritised findings (SPEC §9.6.4): every model's findings in one order, for a person or an
agent deciding what to do next.

Tiers, best first: security findings and vulnerable dependencies; reliability; duplication that
overlaps other findings; everything else. A finding moves down one tier when its model's
objective is met, or when its file has not changed in the history period; it moves to the top of
its tier when its file changed on the current branch or in the working tree. Test files form
their own, last tier. Vendored, generated and other non-code files are left out (a vulnerable
dependency's lockfile excepted). Within a tier: severity, then size.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from spokeshave import git
from spokeshave.analysis import Snapshot
from spokeshave.findings import SEVERITIES, Finding
from spokeshave.scope import Category

DUPLICATION = "maintainability/duplication"
VULNERABILITY_RULES = ("open-source/vulnerability", "security/spokeshave-open-source/")
# The objective that, when met, lowers a model's findings one tier.
OBJECTIVE_OF = {
    "maintainability": "maintainability",
    "architecture": "architecture",
    "security": "security_max_severity",
    "reliability": "reliability_max_severity",
    "open-source": "open_source_max_severity",
}
TEST_TIER = 10
DECIDED_TIER = 20
DECIDED = ("ACCEPTED", "FALSE_POSITIVE")


@dataclass(frozen=True)
class Context:
    """What lifts or lowers a finding: met objectives, recently changed and dormant files."""

    met: frozenset[str]  # names of objectives that are met
    changed: frozenset[str]  # files changed on this branch or in the working tree
    active: frozenset[str] | None  # files changed in the history period; None: unknown


def prioritised(findings: Iterable[Finding], snapshot: Snapshot, context: Context) -> list[Finding]:
    found = [finding for finding in findings if _kept(finding, snapshot)]
    locations: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for finding in found:
        if finding.rule != DUPLICATION:
            locations[finding.location.path].append(
                (finding.location.start_line, finding.location.end_line)
            )
    return sorted(found, key=lambda finding: _key(finding, snapshot, context, locations))


def _kept(finding: Finding, snapshot: Snapshot) -> bool:
    """Every finding still to deal with: security, reliability and open-source findings
    wherever they are (a secret in a YAML file, a license in a manifest); maintainability and
    architecture findings in production and test code."""
    if finding.status == "FIXED":
        return False
    if finding.model not in ("maintainability", "architecture"):
        return True
    item = snapshot.files.get(finding.location.path)
    return item is not None and item.file.category in (Category.PRODUCTION, Category.TEST)


def _key(
    finding: Finding,
    snapshot: Snapshot,
    context: Context,
    locations: Mapping[str, list[tuple[int, int]]],
) -> tuple[int, int, int, float, str, int]:
    path = finding.location.path
    item = snapshot.files.get(path)
    if finding.status in DECIDED:
        tier = DECIDED_TIER  # accepted or a false positive: nothing to do, so last
    elif item is not None and item.file.category is Category.TEST:
        tier = TEST_TIER
    else:
        tier = _tier(finding, locations)
        if OBJECTIVE_OF.get(finding.model) in context.met:
            tier += 1
        dormant = context.active is not None and path not in context.active
        if dormant and path not in context.changed:  # a file being changed is not dormant
            tier += 1
    changed = 0 if path in context.changed else 1
    severity = -SEVERITIES.index(finding.severity) if finding.severity in SEVERITIES else 0
    size = -(finding.weight or 0.0)
    return (tier, changed, severity, size, path, finding.location.start_line)


def _tier(finding: Finding, locations: Mapping[str, list[tuple[int, int]]]) -> int:
    if finding.model == "security" or finding.rule.startswith(VULNERABILITY_RULES):
        return 0
    if finding.model == "reliability":
        return 1
    if finding.rule == DUPLICATION and _overlaps(finding, locations):
        return 2
    return 3


def _overlaps(finding: Finding, locations: Mapping[str, list[tuple[int, int]]]) -> bool:
    places = [finding.location, *finding.related]
    return any(
        start <= place.end_line and place.start_line <= end
        for place in places
        for start, end in locations.get(place.path, ())
    )


def context_of(
    repo: Path, met: Iterable[str], base_ref: str | None, history_months: int
) -> Context:
    """The met objectives, the files changed against the base and in the working tree, and the
    files with commits in the history period (to the committer date of HEAD)."""
    changed: set[str] = set()
    try:
        ref = git.resolve_base_ref(repo, base_ref)
        base = git.merge_base(repo, ref) if ref else None
        if base is not None:
            with git.diff_session(repo, staged=False) as diff:
                changed = {item.path for item in git.changed_files(repo, base, diff)}
    except git.GitError:
        changed = set()
    active: frozenset[str] | None = None
    committed = git.committed_at(repo)
    if committed is not None and not git.is_shallow(repo):
        since = datetime.fromisoformat(committed) - timedelta(days=30 * history_months)
        output = git.log(repo, "--since", since.isoformat(), "--name-only", "--format=", "HEAD")
        active = frozenset(line for line in output.splitlines() if line.strip())
    return Context(frozenset(met), frozenset(changed), active)
