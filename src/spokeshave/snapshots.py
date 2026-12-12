"""Snapshots for trends (SPEC §9.6.3): the ratings, risk profiles, objective statuses and finding
counts of one revision, written to `.spokeshave/snapshots/<commit>.json`. Teams decide whether to
commit them or keep them as CI artifacts."""

from __future__ import annotations

import json
import os
import statistics
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from spokeshave import __version__, git
from spokeshave.config import Config
from spokeshave.findings import Finding
from spokeshave.objectives import evaluate
from spokeshave.queries import triaged
from spokeshave.security import OPEN_STATUSES
from spokeshave.system import SystemResult, ratings_dict
from spokeshave.triage import Decision
from spokeshave.triage import read as read_ledger

SCHEMA_VERSION = 1
SNAPSHOT_DIRECTORY = Path(".spokeshave") / "snapshots"


class SnapshotError(ValueError):
    """A snapshot cannot be written or read."""


def build(repo: Path, config: Config, result: SystemResult) -> dict[str, Any]:
    """The snapshot of an analysis of the working tree at its commit."""
    if result.revision is None:
        raise SnapshotError("a snapshot needs a commit: the repository has none yet")
    counts: dict[str, Counter[tuple[str, str]]] = {}
    open_findings: dict[str, list[str]] = {}
    for finding in triaged(repo, result):
        counts.setdefault(finding.model, Counter())[(finding.status, finding.severity)] += 1
        if finding.model in PROCESS_MODELS and _open(finding):
            open_findings.setdefault(finding.model, []).append(finding.fingerprint)
    return {
        "schema_version": SCHEMA_VERSION,
        "spokeshave": __version__,
        "repository": repo.name,
        # The root commit tells two repositories that share a folder name apart.
        "repository_id": git.root_commit(repo),
        "revision": result.revision,
        "committed_at": git.committed_at(repo),
        "uncommitted_changes": git.has_uncommitted_changes(repo),
        "activity": {"commits_90_days": _recent_commits(repo)},
        "metadata": dict(config.get("project", "metadata") or {}),
        "ratings": ratings_dict(result),
        "objectives": evaluate(config, result),
        "findings": {model: _nested(counter) for model, counter in sorted(counts.items())},
        "open_findings": {model: sorted(found) for model, found in sorted(open_findings.items())},
        "time_to_resolve_days": time_to_resolve(read_ledger(repo)),
        "dependencies": _dependencies(result),
    }


def _open(finding: Finding) -> bool:
    """Open: a triage status that still needs work; open-source findings have no status, and
    count while they are reported (SPEC §10.4)."""
    return finding.status in OPEN_STATUSES or finding.model == "open-source"


def _dependencies(result: SystemResult) -> list[dict[str, Any]]:
    """The dependency inventory, for the library inventory of an overview (SPEC §9.6.3)."""
    health = result.open_source
    if health is None:
        return []
    return sorted(
        (
            {
                "purl": item.dependency.purl,
                "direct": item.dependency.direct,
                "manifests": list(item.dependency.paths),
            }
            for item in health.assessments
        ),
        key=lambda entry: (str(entry["purl"]), str(entry["manifests"])),
    )


# Findings-based models whose process signals are tracked (SPEC §9.3.5).
PROCESS_MODELS = ("security", "reliability", "open-source")


def time_to_resolve(decisions: list[Decision]) -> dict[str, float]:
    """The median days from a finding's first triage decision to its FIXED event, per model."""
    first: dict[str, Decision] = {}
    days: dict[str, list[float]] = {}
    for decision in decisions:  # ordered by fingerprint, then time
        start = first.setdefault(decision.fingerprint, decision)
        if decision.status == "FIXED" and decision is not start:
            model = decision.rule.split("/", 1)[0]
            elapsed = datetime.fromisoformat(decision.timestamp) - datetime.fromisoformat(
                start.timestamp
            )
            days.setdefault(model, []).append(elapsed.total_seconds() / 86_400)
            first.pop(decision.fingerprint)  # a finding that returns starts again
    return {model: round(statistics.median(found), 1) for model, found in sorted(days.items())}


def _nested(counter: Counter[tuple[str, str]]) -> dict[str, dict[str, int]]:
    nested: dict[str, dict[str, int]] = {}
    for (status, severity), count in sorted(counter.items()):
        nested.setdefault(status, {})[severity] = count
    return nested


def write(repo: Path, data: dict[str, Any], output: Path | None = None) -> Path:
    """Write a snapshot; by default to `.spokeshave/snapshots/<commit>.json`, never through a
    symbolic link."""
    target = output or repo / SNAPSHOT_DIRECTORY / f"{data['revision']}.json"
    if output is None:
        current = repo
        for part in SNAPSHOT_DIRECTORY.parts:
            current = current / part
            if current.is_symlink():
                raise SnapshotError(f"{current.relative_to(repo).as_posix()} is a symbolic link")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            raise SnapshotError(f"{target.relative_to(repo).as_posix()} is a symbolic link")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=1, sort_keys=True) + "\n")
    return target


def read(path: Path) -> dict[str, Any]:
    """A snapshot file; one of an unknown schema version is refused."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SnapshotError(f"{path}: {error}") from error
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise SnapshotError(f"{path}: not a Spokeshave snapshot (schema version {SCHEMA_VERSION})")
    return data


ACTIVITY_DAYS = 90


def _recent_commits(repo: Path) -> int:
    """Commits in the 90 days up to HEAD's committer date: the change activity for hotspots."""
    committed = git.committed_at(repo)
    if committed is None:
        return 0
    since = datetime.fromisoformat(committed) - timedelta(days=ACTIVITY_DAYS)
    return int(git.log(repo, "--since", since.isoformat(), "--format=%H", "HEAD").count("\n"))
