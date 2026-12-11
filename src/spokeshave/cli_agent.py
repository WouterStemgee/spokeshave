"""Commands for agents and triage: ``mcp``, ``triage`` and ``hook`` (SPEC §12, §13)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from spokeshave import git
from spokeshave.config import load_config
from spokeshave.hooks import EVENTS, RUNTIMES, run_hook
from spokeshave.mcp import repository_server, serve
from spokeshave.model import load_model
from spokeshave.queries import triaged
from spokeshave.system import analyse_repository
from spokeshave.triage import LABELS, Decision, TriageError, now, record

if TYPE_CHECKING:
    Subparsers = argparse._SubParsersAction[argparse.ArgumentParser]


class CommandError(Exception):
    """A usage error raised by an agent command."""


def register(commands: Subparsers) -> dict[str, Callable[[argparse.Namespace], int]]:
    """Add the agent commands to the parser and return their handlers."""
    mcp = commands.add_parser("mcp", help="start the MCP server on stdio")
    mcp.add_argument("--tools", help="comma-separated tool names to expose (default: all)")
    triage = commands.add_parser("triage", help="record a triage decision for a finding")
    triage.add_argument("finding_id")
    triage.add_argument(
        "--status",
        required=True,
        choices=("RAW", "REFINED", "WILL_FIX", "ACCEPTED", "FALSE_POSITIVE"),
    )
    triage.add_argument("--impact", choices=LABELS)
    triage.add_argument("--exploitability", choices=LABELS)
    triage.add_argument("--remark")
    triage.add_argument("--evidence")
    hook = commands.add_parser("hook", help="run an agent or git hook (reads the payload on stdin)")
    hook.add_argument("event", choices=EVENTS)
    hook.add_argument("--runtime", choices=RUNTIMES, default="generic")
    return {"mcp": _cmd_mcp, "triage": _cmd_triage, "hook": _cmd_hook}


def _repo(args: argparse.Namespace) -> Path:
    repo = git.repo_root(Path(args.repo).resolve())
    if repo is None:
        raise CommandError(f"not a git repository: {args.repo}")
    return repo


def _cmd_mcp(args: argparse.Namespace) -> int:
    allowed = (
        {name.strip() for name in args.tools.split(",") if name.strip()} if args.tools else None
    )
    serve(repository_server(_repo(args), allowed), sys.stdin, sys.stdout)
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    """Hooks always exit 0 and print only what the runtime expects (SPEC §12.1)."""
    stdin_text = _read_stdin()
    if args.runtime == "git" and not stdin_text:
        stdin_text = json.dumps({"cwd": str(Path(args.repo).resolve())})
    sys.stdout.write(run_hook(args.event, args.runtime, stdin_text, os.environ))
    return 0


def _read_stdin() -> str:
    try:
        return "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
    except (OSError, ValueError):
        return ""  # no readable stdin (for example a closed pipe): treat as an empty payload


def _cmd_triage(args: argparse.Namespace) -> int:
    repo = _repo(args)
    config = load_config(repo)
    model = load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)
    findings = {
        finding.fingerprint: finding
        for finding in triaged(repo, analyse_repository(repo, config, model))
    }
    finding = findings.get(args.finding_id)
    if finding is None:
        raise CommandError(f"no current finding with id {args.finding_id}")
    decision = Decision(
        fingerprint=finding.fingerprint,
        rule=finding.rule,
        status=args.status,
        actor=git.author_identity(repo),
        timestamp=now(),
        remark=args.remark,
        evidence=args.evidence,
        impact=args.impact,
        exploitability=args.exploitability,
    )
    try:
        record(repo, decision, finding.model)
    except TriageError as error:
        raise CommandError(str(error)) from error
    where = f"{finding.location.path}:{finding.location.start_line}"
    print(f"recorded {args.status} for {finding.rule} at {where}")
    return 0
