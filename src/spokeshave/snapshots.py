"""Snapshots for trends (SPEC §9.6.3): the ratings, risk profiles, objective statuses and finding
counts of one revision, written to `.spokeshave/snapshots/<commit>.json`. Teams decide whether to
commit them or keep them as CI artifacts."""

from __future__ import annotations

import json
import math
import os
import statistics
import sys
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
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
    shallow = git.is_shallow(repo)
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
        "repository_id": None if shallow else git.root_commit(repo),
        "revision": result.revision,
        "committed_at": git.committed_at(repo),
        "uncommitted_changes": git.has_uncommitted_changes(repo),
        # A shallow clone has neither its root commit nor its history.
        "activity": None if shallow else {"commits_90_days": _recent_commits(repo)},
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
    first: dict[str, tuple[Decision, datetime]] = {}
    days: dict[str, list[float]] = {}
    timed = [(decision, when) for decision in decisions if (when := _instant(decision.timestamp))]
    for decision, when in sorted(timed, key=lambda item: (item[0].fingerprint, item[1])):
        start, started = first.setdefault(decision.fingerprint, (decision, when))
        if decision.status == "FIXED" and decision is not start:
            model = decision.rule.split("/", 1)[0]
            days.setdefault(model, []).append((when - started).total_seconds() / 86_400)
            first.pop(decision.fingerprint)  # a finding that returns starts again
    return {model: round(statistics.median(found), 1) for model, found in sorted(days.items())}


def _instant(timestamp: str) -> datetime | None:
    """A ledger timestamp as an instant; ``None`` for one that is not a date (the ledger is
    committed text). A timestamp without a zone is taken as UTC."""
    try:
        moment = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _nested(counter: Counter[tuple[str, str]]) -> dict[str, dict[str, int]]:
    nested: dict[str, dict[str, int]] = {}
    for (status, severity), count in sorted(counter.items()):
        nested.setdefault(status, {})[severity] = count
    return nested


def write(repo: Path, data: dict[str, Any], output: Path | None = None) -> Path:
    """Write a snapshot; by default to `.spokeshave/snapshots/<commit>.json`, never through a
    symbolic link. It is serialised first and replaces the file at once, so a failure never
    leaves a broken or empty snapshot."""
    text = json.dumps(data, indent=1, sort_keys=True, default=str) + "\n"
    target = output or repo / SNAPSHOT_DIRECTORY / f"{data['revision']}.json"
    try:
        if output is None:
            _refuse_links(repo)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise SnapshotError(f"{target.relative_to(repo).as_posix()} is a symbolic link")
        _replace(target, text)
    except OSError as error:
        raise SnapshotError(f"cannot write {target}: {error.strerror or error}") from error
    return target


def _refuse_links(repo: Path) -> None:
    current = repo
    for part in SNAPSHOT_DIRECTORY.parts:
        current = current / part
        if current.is_symlink():
            raise SnapshotError(f"{current.relative_to(repo).as_posix()} is a symbolic link")


def _replace(target: Path, text: str) -> None:
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(temporary, flags, 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024


def read(path: Path, *, follow: bool = False) -> dict[str, Any]:
    """A snapshot file of at most 16 MB, with the known schema version and a valid shape: a
    regular file, or with `follow` (a file named on the command line) a symbolic link to one.
    Snapshots may come from elsewhere, so anything else is a `SnapshotError`, never a crash."""
    if (path.is_symlink() and not follow) or not path.is_file():
        raise SnapshotError(f"{path}: not a regular file")
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise SnapshotError(f"{path}: larger than {MAX_SNAPSHOT_BYTES // 2**20} MB")
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except (OSError, ValueError, RecursionError) as error:
        raise SnapshotError(f"{path}: {type(error).__name__}: {error}") from error
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise SnapshotError(f"{path}: not a Spokeshave snapshot (schema version {SCHEMA_VERSION})")
    problem = shape_problem(data)
    if problem:
        raise SnapshotError(f"{path}: {problem}")
    return data


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a number")


def shape_problem(data: Mapping[str, Any]) -> str | None:
    """What is wrong with a snapshot's shape, nested values included, or ``None``. Reports read
    snapshots from elsewhere, so every value they use is checked here."""
    for key, check in _SHAPE:
        if not check(data.get(key)):
            return f"`{key}` is missing or has the wrong shape"
    return None if _finite(data) else "a number is not finite"


def _text(value: Any) -> bool:
    return isinstance(value, str)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _optional(check: Any) -> Any:
    return lambda value: value is None or check(value)


def _mapping(check: Any) -> Any:
    return lambda value: isinstance(value, dict) and all(check(item) for item in value.values())


def _listing(check: Any) -> Any:
    return lambda value: isinstance(value, list) and all(check(item) for item in value)


def _rated(value: Any) -> bool:
    """A model's ratings: a mapping whose `rating` is a number or missing."""
    return isinstance(value, dict) and _optional(_number)(value.get("rating"))


def _property(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and _optional(_number)(value.get("rating"))
        and _optional(_mapping(_optional(_number)))(value.get("risk_profile"))
    )


def _ratings(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    models = ("architecture", "security", "reliability", "open_source")
    return (
        _optional(_number)(value.get("maintainability"))
        and all(_optional(_rated)(value.get(model)) for model in models)
        and _optional(_mapping(_property))(value.get("properties"))
        and _optional(_mapping(_optional(_number)))(value.get("sub_characteristics"))
    )


def _objective(value: Any) -> bool:
    scalar = _optional(lambda item: _text(item) or _number(item))
    return (
        isinstance(value, dict)
        and scalar(value.get("target"))
        and scalar(value.get("value"))
        and _optional(_text)(value.get("status"))
    )


def _dependency(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and _text(value.get("purl"))
        and _optional(lambda item: isinstance(item, bool))(value.get("direct"))
        and _optional(_listing(_text))(value.get("manifests"))
    )


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


# Every field a report reads, with the shape it needs (SPEC §9.6.3).
_SHAPE: tuple[tuple[str, Any], ...] = (
    ("revision", lambda value: _text(value) and bool(value)),
    ("repository", _text),
    ("repository_id", _optional(_text)),
    ("committed_at", _optional(_text)),
    ("ratings", _ratings),
    ("objectives", _mapping(_objective)),
    ("findings", _mapping(_mapping(_mapping(_count)))),
    ("open_findings", _optional(_mapping(_listing(_text)))),
    ("time_to_resolve_days", _optional(_mapping(_number))),
    (
        "activity",
        _optional(
            lambda value: (
                isinstance(value, dict) and _optional(_count)(value.get("commits_90_days"))
            )
        ),
    ),
    ("dependencies", _optional(_listing(_dependency))),
    ("metadata", _optional(lambda value: isinstance(value, dict))),
)


def _finite(value: Any) -> bool:
    """No NaN or infinity, and no integer beyond what a float holds."""
    pending = [value]
    while pending:
        item = pending.pop()
        if _number(item):
            try:
                if not math.isfinite(float(item)):
                    return False
            except OverflowError:
                return False
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return True


def read_folder(folder: Path) -> list[dict[str, Any]]:
    """The snapshots of a folder; files that are not snapshots are skipped with a warning."""
    found = []
    for path in sorted(folder.glob("*.json")):
        try:
            found.append(read(path))
        except SnapshotError as error:
            print(f"spokeshave: skipped {error}", file=sys.stderr)
    return found


def own_folder(repo: Path) -> Path | None:
    """The repository's snapshot folder, unless it or `.spokeshave` is a symbolic link."""
    try:
        _refuse_links(repo)
    except SnapshotError:
        return None
    folder = repo / SNAPSHOT_DIRECTORY
    return folder if folder.is_dir() else None


def distinct(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One snapshot per repository and revision: the last one given wins. A revision is a commit
    id, so a snapshot without a repository identity (from a shallow clone) is the same one."""
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for item in found:
        key = (str(item.get("repository")), item["revision"])
        latest.pop(key, None)
        latest[key] = item
    return list(latest.values())


ACTIVITY_DAYS = 90


def _recent_commits(repo: Path) -> int:
    """Commits in the 90 days up to HEAD's committer date: the change activity for hotspots."""
    committed = git.committed_at(repo)
    if committed is None:
        return 0
    since = datetime.fromisoformat(committed) - timedelta(days=ACTIVITY_DAYS)
    return int(git.log(repo, "--since", since.isoformat(), "--format=%H", "HEAD").count("\n"))
