"""`spokeshave findings add`, `findings --group-by` and `ratings --component/--technology`
(SPEC §12.4)."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from spokeshave import git, grouping, manual
from spokeshave.cli_agent import CommandError
from spokeshave.findings import Finding
from spokeshave.queries import component_ratings, language_ratings
from spokeshave.rating import display, stars
from spokeshave.system import SystemResult
from spokeshave.triage import LABELS, TriageError, now, read, record


def add_options(findings: argparse.ArgumentParser, ratings: argparse.ArgumentParser) -> None:
    """Register `--group-by` and `findings add` on `findings`, and the subsets on `ratings`."""
    findings.add_argument("--group-by", choices=grouping.GROUPS, help="group the findings")
    actions = findings.add_subparsers(dest="action", metavar="action")
    add = actions.add_parser("add", help="record a manual security or reliability finding")
    add.add_argument("--model", choices=manual.MODELS, required=True)
    add.add_argument("--path", required=True, help="the file, relative to the repository")
    add.add_argument("--line", type=int, required=True)
    add.add_argument("--end-line", type=int, help="the last line (default: --line)")
    add.add_argument("--title", required=True, help="what is wrong, in one sentence")
    add.add_argument("--impact", type=str.upper, choices=LABELS, required=True)
    add.add_argument("--exploitability", type=str.upper, choices=LABELS, required=True)
    add.add_argument("--cwe", type=int, action="append", default=[], help="a CWE number")
    add.add_argument("--remark", help="context for whoever fixes it")
    subset = ratings.add_mutually_exclusive_group()
    subset.add_argument("--component", help="the ratings of one top-level component")
    subset.add_argument("--technology", help="the ratings of one language")


def add(repo: Path, args: argparse.Namespace) -> int:
    """Record a manual finding and the reviewer's labels in the ledger."""
    path = Path(args.path).as_posix().removeprefix("./")
    draft = manual.Draft(
        model=args.model,
        path=path,
        line=args.line,
        end_line=args.end_line or args.line,
        title=args.title,
        impact=args.impact,
        exploitability=args.exploitability,
        cwe=tuple(dict.fromkeys(args.cwe)),
    )
    try:
        actor = git.author_identity(repo)
    except git.GitError as error:
        raise CommandError(
            "git has no author identity; set user.name and user.email, which the ledger "
            "records as the finding's author"
        ) from error
    try:
        finding = manual.create(_lines(repo, path), draft, actor, now())
        manual.append(repo, finding)
        record(repo, manual.decision(finding, args.remark), finding.model)
    except (manual.ManualFindingError, TriageError) as error:
        raise CommandError(str(error)) from error
    print(f"recorded {finding.rule} {finding.fingerprint} at {path}:{finding.line}")
    return 0


def _lines(repo: Path, path: str) -> list[str] | None:
    """The lines of a file of the repository, never through a symbolic link or outside it."""
    target = repo / path
    try:
        if target.is_symlink() or not target.resolve().is_relative_to(repo.resolve()):
            return None
        return target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def print_grouped(repo: Path, findings: Sequence[Finding], by: str, output: str) -> None:
    """Findings in groups, as text or JSON; each JSON finding carries its activity."""
    fixed = grouping.fixed_before(read(repo))
    groups = grouping.grouped(findings, by, fixed)
    if output == "json":
        data = {
            "group_by": by,
            "groups": [
                {
                    "key": key,
                    "count": len(items),
                    "findings": [with_activity(item, fixed) for item in items],
                }
                for key, items in groups
            ],
        }
        print(json.dumps(data, indent=2, sort_keys=True))
        return
    for key, items in groups:
        print(f"{key} ({len(items)})")
        for finding in items:
            where = f"{finding.location.path}:{finding.location.start_line}"
            print(f"  {finding.severity:<8} {finding.status:<14} {where} {finding.message}")


def with_activity(finding: Finding, fixed: frozenset[str]) -> dict[str, Any]:
    return finding.to_dict() | {"activity": grouping.activity(finding, fixed)}


def ratings_subset(result: SystemResult, args: argparse.Namespace) -> dict[str, Any] | None:
    """The ratings of the component or technology asked for, or ``None`` when none was."""
    if args.component:
        found = component_ratings(result.snapshot)
        name = args.component.strip("/") or args.component
        kind = "component"
    elif args.technology:
        found = language_ratings(result.snapshot)
        name = next((key for key in found if key.lower() == args.technology.lower()), "")
        kind = "technology"
    else:
        return None
    if name not in found:
        known = ", ".join(sorted(found)) or "none"
        raise CommandError(f"no {kind} {args.component or args.technology!r}; known: {known}")
    return {kind: name, **found[name]}


def subset_text(subset: dict[str, Any]) -> str:
    """A component's or technology's ratings as text."""
    kind = "component" if "component" in subset else "technology"
    overall = subset.get("maintainability")
    lines = [f"{kind} {subset[kind]}: maintainability {_shown(overall)}"]
    if "loc" in subset:
        lines.append(f"  lines of code: {subset['loc']}")
    for name, value in sorted((subset.get("sub_characteristics") or {}).items()):
        lines.append(f"  {name}: {_shown(value)}")
    for name, value in sorted((subset.get("properties") or {}).items()):
        lines.append(f"  {name}: {_shown(value)}")
    return "\n".join(lines) + "\n"


def _shown(value: float | None) -> str:
    return "not measured" if value is None else f"{display(value)} ({stars(value)}★)"
