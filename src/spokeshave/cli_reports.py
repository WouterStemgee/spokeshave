"""The report commands: `delta`, `snapshot` and `report` (SPEC §9.1.11, §9.6, §13)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from spokeshave import git, snapshots
from spokeshave.cli_agent import CommandError
from spokeshave.config import load_config
from spokeshave.delta import VIEWS, DeltaResult, View, delta
from spokeshave.maintainability import MaintainabilityRatings
from spokeshave.model import load_model
from spokeshave.report import star_text
from spokeshave.system import analyse_repository

EXIT_OK = 0
_TITLES = {
    "new": "New code",
    "changed": "Changed code",
    "new_and_changed": "New and changed code",
    "removed": "Removed code",
}


def add_parsers(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = commands.add_parser("delta", help="the quality of the code changed between revisions")
    parser.add_argument("start", metavar="from", help="the earlier revision")
    parser.add_argument("end", metavar="to", nargs="?", default="HEAD", help="default: HEAD")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    snapshot = commands.add_parser("snapshot", help="write a snapshot of this revision for trends")
    snapshot.add_argument(
        "--output", type=Path, help="write here instead of .spokeshave/snapshots/"
    )


def _cmd_delta(args: argparse.Namespace) -> int:
    repo = git.repo_root(Path(args.repo).resolve())
    if repo is None:
        raise CommandError(f"not a git repository: {args.repo}")
    config = load_config(repo)
    model = load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)
    try:
        result = delta(repo, config, model, (args.start, args.end))
    except git.GitError as error:
        raise CommandError(f"unknown revision: {error}") from error
    if args.format == "json":
        print(json.dumps(delta_dict(result), indent=2, sort_keys=True))
    else:
        print(delta_text(result), end="")
    return EXIT_OK


def delta_dict(result: DeltaResult) -> dict[str, Any]:
    return {
        "from": result.from_revision,
        "to": result.to_revision,
        "views": {name: _view_dict(result.views[name]) for name in VIEWS},
        "objective": {"new_and_changed_code": result.objective, "status": result.status},
        "files": [item.to_dict() for item in result.files],
    }


def _view_dict(view: View) -> dict[str, Any]:
    data: dict[str, Any] = {"files": view.files, "loc": view.loc, **_ratings(view.ratings)}
    if view.name == "changed":
        data["before"] = {"loc": view.loc_before, **_ratings(view.before)}
    return data


def _ratings(ratings: MaintainabilityRatings | None) -> dict[str, Any]:
    if ratings is None:
        return {"rating": None, "properties": {}}
    return {
        "rating": ratings.overall,
        "properties": {
            name: {"rating": value.rating, "profile": value.profile}
            for name, value in ratings.properties.items()
        },
    }


def delta_text(result: DeltaResult) -> str:
    lines = [f"Delta quality {result.from_revision[:12]}..{result.to_revision[:12]}", ""]
    for name in VIEWS:
        view = result.views[name]
        rating = star_text(view.ratings.overall if view.ratings else None)
        line = f"  {_TITLES[name]:<22} {rating:<12} {view.files} files, {view.loc} LOC"
        if name == "changed":
            line += f" (before: {star_text(view.before.overall if view.before else None)})"
        lines.append(line)
    lines += ["", f"  new and changed code objective {result.objective}: {result.status}", ""]
    worst = sorted(
        (item for item in result.files if item.risk_change is not None),
        key=lambda item: item.risk_change or 0.0,
    )
    if worst:
        lines.append("Files by risk change (negative is worse):")
        lines += [
            f"  {item.risk_change:>9.1f}  {item.status:<8} {item.path}"
            f"  {star_text(item.rating_before)} -> {star_text(item.rating_after)}"
            for item in worst[:20]
        ]
    return "\n".join(lines) + "\n"


def _cmd_snapshot(args: argparse.Namespace) -> int:
    repo = git.repo_root(Path(args.repo).resolve())
    if repo is None:
        raise CommandError(f"not a git repository: {args.repo}")
    config = load_config(repo)
    model = load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)
    try:
        data = snapshots.build(repo, config, analyse_repository(repo, config, model))
        target = snapshots.write(repo, data, args.output)
    except snapshots.SnapshotError as error:
        raise CommandError(str(error)) from error
    print(f"wrote {target}")
    return EXIT_OK


COMMANDS = {"delta": _cmd_delta, "snapshot": _cmd_snapshot}
