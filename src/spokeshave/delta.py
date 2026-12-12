"""Delta quality: the quality of the code that changed between two revisions (SPEC §9.1.11).

Four views: new code (files added), changed code (files modified, before and after), new and
changed code, and removed code. Each is rated on the code-level properties. Per file, the file
rating before and after (the unit properties and the file's redundant lines) and the risk change:
the file's LOC times the change in its rating. Whole files are rated, so leaving a touched file
better counts. A side without the file (before an addition, after a deletion) counts as the best
rating, 5.5: absent code carries no risk.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spokeshave import git
from spokeshave.analysis import (
    Snapshot,
    analyse_sources,
    corrections,
    revision_sources,
    scope_rules,
)
from spokeshave.config import Config
from spokeshave.layout import layout_of
from spokeshave.maintainability import MaintainabilityRatings, rate_volume
from spokeshave.model import Model
from spokeshave.rating import BEST
from spokeshave.scope import Category

VIEWS = ("new", "changed", "new_and_changed", "removed")


@dataclass(frozen=True)
class FileDelta:
    """One changed production file."""

    path: str
    status: str  # added, modified, deleted or renamed
    base_path: str | None
    loc_before: int
    loc_after: int
    rating_before: float | None
    rating_after: float | None

    @property
    def risk_change(self) -> float | None:
        """LOC after the change (before, for a deletion) times the change in file rating;
        negative is worse."""
        if not (self.loc_before or self.loc_after):
            return None  # production code on neither side
        # A side without production code (added, deleted, empty, or not production before,
        # such as code moved out of `vendor/`) counts as the best rating.
        before = BEST if self.status == "added" or not self.loc_before else self.rating_before
        after = BEST if self.status == "deleted" or not self.loc_after else self.rating_after
        if before is None or after is None:
            return None
        # the code that is there after the change, or for code that went away, before it
        loc = self.loc_before if self.status == "deleted" else (self.loc_after or self.loc_before)
        return round(loc * (after - before), 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status,
            "base_path": self.base_path,
            "loc_before": self.loc_before,
            "loc_after": self.loc_after,
            "rating_before": self.rating_before,
            "rating_after": self.rating_after,
            "risk_change": self.risk_change,
        }


@dataclass(frozen=True)
class View:
    """The ratings of one view; `changed` also has the ratings before."""

    name: str
    files: int
    loc: int
    ratings: MaintainabilityRatings | None
    before: MaintainabilityRatings | None = None
    loc_before: int = 0


@dataclass
class DeltaResult:
    from_revision: str
    to_revision: str
    views: dict[str, View] = field(default_factory=dict)
    files: list[FileDelta] = field(default_factory=list)
    objective: float | None = None  # `new_and_changed_code`

    @property
    def status(self) -> str:
        """Whether new and changed code meets its objective: met, not met or unknown."""
        rating = self.views["new_and_changed"].ratings
        if self.objective is None or rating is None or rating.overall is None:
            return "unknown"
        return "met" if rating.overall >= self.objective else "not met"


def delta(repo: Path, config: Config, model: Model, revisions: tuple[str, str]) -> DeltaResult:
    """Delta quality between two revisions (from, to)."""
    before_rev, after_rev = (git.resolve(repo, revision) for revision in revisions)
    rules = scope_rules(config)
    layout = layout_of(config)
    fixes = corrections(config)
    before = analyse_sources(
        revision_sources(repo, before_rev), rules, model, layout, corrections=fixes
    )
    after = analyse_sources(
        revision_sources(repo, after_rev), rules, model, layout, corrections=fixes
    )
    changes = git.changed_files(repo, before_rev, git.Diff(staged=False, head=after_rev))
    files = [
        item
        for change in changes
        if (item := _file_delta(change, before, after, model)) is not None
    ]
    added = [item.path for item in files if item.status == "added"]
    modified = [item for item in files if item.status in ("modified", "renamed")]
    removed = [item.path for item in files if item.status == "deleted"]
    changed_after = [item.path for item in modified]
    changed_before = [item.base_path or item.path for item in modified]
    objective = config.get("objectives", "new_and_changed_code")
    if objective is None:
        objective = config.get("objectives", "maintainability")
    return DeltaResult(
        before_rev,
        after_rev,
        {
            "new": _view("new", (after, added)),
            "changed": _view("changed", (after, changed_after), (before, changed_before)),
            "new_and_changed": _view("new_and_changed", (after, added + changed_after)),
            "removed": _view("removed", (before, removed)),
        },
        files,
        float(objective) if objective is not None else None,
    )


def _view(
    name: str, side: tuple[Snapshot, list[str]], previous: tuple[Snapshot, list[str]] | None = None
) -> View:
    snapshot, paths = side
    loc = snapshot.volume(paths).loc if paths else 0
    ratings = snapshot.code_ratings(paths) if paths else None
    if previous is None:
        return View(name, len(paths), loc, ratings)
    earlier_snapshot, earlier = previous
    return View(
        name,
        len(paths),
        loc,
        ratings,
        earlier_snapshot.code_ratings(earlier) if earlier else None,
        earlier_snapshot.volume(earlier).loc if earlier else 0,
    )


def _file_delta(
    change: git.FileChange, before: Snapshot, after: Snapshot, model: Model
) -> FileDelta | None:
    """A change to a production file, rated on both sides; other files are left out."""
    old_path = change.base_path or change.path
    old = before.files.get(old_path) if change.status != "added" else None
    new = after.files.get(change.path) if change.status != "deleted" else None
    if not any(
        item is not None and item.file.category is Category.PRODUCTION for item in (old, new)
    ):
        return None
    loc_before = before.volume([old_path]).loc if old is not None else 0
    loc_after = after.volume([change.path]).loc if new is not None else 0
    return FileDelta(
        change.path,
        change.status,
        change.base_path,
        loc_before,
        loc_after,
        _file_rating(before, old_path, model) if old is not None else None,
        _file_rating(after, change.path, model) if new is not None else None,
    )


def _file_rating(snapshot: Snapshot, path: str, model: Model) -> float | None:
    """The file alone: unit properties and its redundant lines, no module coupling."""
    volume = snapshot.volume([path])
    if not volume.loc:
        return None
    return rate_volume(volume, model).overall
