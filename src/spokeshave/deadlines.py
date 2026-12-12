"""Remediation deadlines of security findings (SPEC §9.3.5).

An open security finding is due `security.sla_days` days after it was first detected: by default 14
days for critical, 30 for high, 60 for medium and 90 for low. First detection is the commit that
introduced the flagged line (git blame); uncommitted lines are detected now. Deadlines are measured
to the committer date of `HEAD`, so the same commit gives the same answer.
"""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from spokeshave import git
from spokeshave.findings import Finding
from spokeshave.security import OPEN_STATUSES

SLA_SEVERITIES = ("critical", "high", "medium", "low")
OVERDUE_LISTED = 10
_DAY = 86_400


@dataclass(frozen=True)
class Deadline:
    """When an open finding was first detected and when it is due."""

    finding: Finding
    detected: datetime
    due: datetime
    overdue_days: int  # 0 when not overdue

    def to_dict(self) -> dict[str, Any]:
        location = self.finding.location
        return {
            "id": self.finding.fingerprint,
            "rule": self.finding.rule,
            "severity": self.finding.severity,
            "location": f"{location.path}:{location.start_line}",
            "detected": self.detected.date().isoformat(),
            "due": self.due.date().isoformat(),
            "overdue_days": self.overdue_days,
        }


def deadlines(
    repo: Path, findings: Iterable[Finding], sla_days: Mapping[str, int]
) -> list[Deadline]:
    """Deadlines of the open findings whose severity has a remediation period."""
    open_findings = [
        finding
        for finding in findings
        if finding.status in OPEN_STATUSES and finding.severity in sla_days
    ]
    lines: dict[str, list[int]] = defaultdict(list)
    for finding in open_findings:
        lines[finding.location.path].append(finding.location.start_line)
    times = {path: git.line_times(repo, path, wanted) for path, wanted in lines.items()}
    reference = _head_time(repo)
    result = []
    for finding in open_findings:
        seconds = times[finding.location.path].get(finding.location.start_line, reference)
        detected = datetime.fromtimestamp(min(seconds, reference), UTC)
        due = detected + timedelta(days=int(sla_days[finding.severity]))
        late = (reference - due.timestamp()) // _DAY
        result.append(Deadline(finding, detected, due, max(int(late), 0)))
    return sorted(result, key=lambda item: (-item.overdue_days, item.due, item.finding.fingerprint))


def _head_time(repo: Path) -> int:
    committed = git.committed_at(repo)
    if committed is None:
        return int(time.time())
    return int(datetime.fromisoformat(committed).timestamp())


def summary(items: list[Deadline]) -> dict[str, Any]:
    """Findings past their deadline per severity, and the most overdue ones."""
    overdue = [item for item in items if item.overdue_days > 0]
    counts = dict.fromkeys(SLA_SEVERITIES, 0)
    for item in overdue:
        counts[item.finding.severity] = counts.get(item.finding.severity, 0) + 1
    return {
        "past_deadline": counts,
        "most_overdue": [item.to_dict() for item in overdue[:OVERDUE_LISTED]],
    }
