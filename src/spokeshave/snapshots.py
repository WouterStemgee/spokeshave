"""Snapshots for trends (SPEC §9.6.3): the ratings, risk profiles, objective statuses and finding
counts of one revision, written to `.spokeshave/snapshots/<commit>.json`. Teams decide whether to
commit them or keep them as CI artifacts."""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from spokeshave import __version__, git
from spokeshave.config import Config
from spokeshave.objectives import evaluate
from spokeshave.queries import triaged
from spokeshave.system import SystemResult, ratings_dict

SCHEMA_VERSION = 1
SNAPSHOT_DIRECTORY = Path(".spokeshave") / "snapshots"


class SnapshotError(ValueError):
    """A snapshot cannot be written or read."""


def build(repo: Path, config: Config, result: SystemResult) -> dict[str, Any]:
    """The snapshot of an analysis of the working tree at its commit."""
    if result.revision is None:
        raise SnapshotError("a snapshot needs a commit: the repository has none yet")
    counts: dict[str, Counter[tuple[str, str]]] = {}
    for finding in triaged(repo, result):
        counts.setdefault(finding.model, Counter())[(finding.status, finding.severity)] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "spokeshave": __version__,
        "repository": repo.name,
        "revision": result.revision,
        "committed_at": git.committed_at(repo),
        "uncommitted_changes": git.has_uncommitted_changes(repo),
        "activity": {"commits_90_days": _recent_commits(repo)},
        "metadata": dict(config.get("project", "metadata") or {}),
        "ratings": ratings_dict(result),
        "objectives": evaluate(config, result),
        "findings": {model: _nested(counter) for model, counter in sorted(counts.items())},
    }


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
