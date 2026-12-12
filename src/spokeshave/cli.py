"""Command-line entry point (SPEC §13)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from spokeshave import (
    __version__,
    ai_inventory,
    cli_agent,
    cli_architecture,
    cli_findings,
    cli_reports,
    git,
    open_source,
    report,
    sbom,
)
from spokeshave.change import MODELS, CheckResult, detect_change, run_check
from spokeshave.cli_findings import with_activity
from spokeshave.config import Config, ConfigError, load_config
from spokeshave.findings import RULES, UNTRIAGED_MODEL, Finding, severity_rank
from spokeshave.findings_models import store_sarif
from spokeshave.grouping import fixed_before
from spokeshave.model import Model, ModelError, load_model
from spokeshave.objectives import evaluate
from spokeshave.prioritise import context_of, prioritised
from spokeshave.queries import record_fixed, triaged
from spokeshave.sarif import SarifError
from spokeshave.security import FINDINGS_MODELS
from spokeshave.setup import add_agent_instructions, diagnose, initialise
from spokeshave.system import (
    SystemResult,
    analyse_repository,
    ratings_dict,
    render_ratings_text,
    render_system_text,
    system_json,
    working_snapshot,
)
from spokeshave.triage import history, quoted_decision, read

EXIT_OK = 0
EXIT_FAIL_ON = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3


class UsageError(Exception):
    """Wrong arguments or environment; exit with status 2."""


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="spokeshave",
        description="Open, local-first code quality guardrails for coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"spokeshave {__version__}")
    parser.add_argument("-C", "--repo", type=Path, default=Path.cwd(), help="repository to analyse")
    parser.add_argument("--network", action="store_true", help="allow network access for this run")
    parser.add_argument("--verbose", action="store_true", help="explain what is being done")
    commands = parser.add_subparsers(dest="command", metavar="command")
    _add_check(commands)
    _add_simple(
        commands, "analyze", "analyse the whole system and write .spokeshave/reports/latest.json"
    )
    ratings = _add_simple(commands, "ratings", "show maintainability ratings")
    ratings.add_argument("--format", choices=("text", "json"), default="text")
    cli_findings.add_options(_add_findings(commands), ratings)
    explain = commands.add_parser("explain", help="explain a rule")
    explain.add_argument("rule", choices=sorted(RULES))
    init = _add_simple(
        commands, "init", "write spokeshave.toml and ignore local state in .gitignore"
    )
    init.add_argument("--agents-md", action="store_true", help="add instructions to AGENTS.md")
    health = commands.add_parser(
        "open-source", help="the dependency inventory and its open-source health"
    )
    health.add_argument("--format", choices=("text", "json"), default="text")
    bom = commands.add_parser("sbom", help="write an SBOM of the dependency inventory")
    bom.add_argument("--format", choices=sbom.FORMATS, default="cyclonedx-json")
    bom.add_argument("--output", type=Path, help="write to this file instead of standard output")
    sarif = commands.add_parser(
        "import-sarif", help="import a SARIF file as security or reliability findings"
    )
    sarif.add_argument("file", type=Path)
    sarif.add_argument("--model", choices=FINDINGS_MODELS, default="security")
    _add_simple(commands, "doctor", "show configuration, languages and available capabilities")
    _COMMANDS.update(cli_agent.register(commands))
    cli_architecture.add_parsers(commands)
    cli_reports.add_parsers(commands)
    return parser


def _add_simple(
    commands: argparse._SubParsersAction[argparse.ArgumentParser], name: str, text: str
) -> argparse.ArgumentParser:
    return commands.add_parser(name, help=text, description=text)


def _add_check(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    check = commands.add_parser("check", help="check the current change against its base revision")
    check.add_argument("--base", help="base branch (default: from configuration, then origin/HEAD)")
    check.add_argument(
        "--staged", action="store_true", help="judge the index instead of the working tree"
    )
    check.add_argument("--models", default="maintainability", help="comma-separated models to run")
    check.add_argument("--format", choices=report.FORMATS, default="text")
    check.add_argument(
        "--out", type=Path, help="also write feedback.md, <model>.json, junit.xml, report.sarif"
    )
    check.add_argument(
        "--sarif-models",
        help="comma-separated models whose findings go into report.sarif (default: all checked)",
    )
    check.add_argument("--detail-level", choices=("default", "full"), default="default")
    check.add_argument("--max-findings", type=int)
    check.add_argument(
        "--fail-on",
        help="comma-separated: objectives, architecture, or a severity (low ... critical)",
    )


def _add_findings(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    findings = commands.add_parser("findings", help="list findings of the whole system")
    findings.add_argument("--model", choices=MODELS)
    findings.add_argument("--property")
    findings.add_argument("--severity", choices=("low", "medium", "high", "critical"))
    findings.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    findings.add_argument("--limit", type=int, default=50)
    findings.add_argument(
        "--status", help="comma-separated statuses to show (default: all except FIXED)"
    )
    findings.add_argument("--history", metavar="ID", help="print the triage history of a finding")
    findings.add_argument(
        "--rank",
        choices=("weight", "prioritized"),
        default="weight",
        help=(
            "weight: each model's own order (default); prioritized: all models in one order of "
            "what to do next (SPEC §9.6.4)"
        ),
    )
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    _use_utf8_output()
    try:
        return _COMMANDS[args.command](args)
    except (
        UsageError,
        ConfigError,
        ModelError,
        git.BaseRefError,
        cli_agent.CommandError,
        git.PartialCloneError,
    ) as error:
        print(f"spokeshave: {error}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as error:  # an internal error must still exit with the documented code
        print(f"spokeshave: internal error: {type(error).__name__}: {error}", file=sys.stderr)
        return EXIT_INTERNAL


def _use_utf8_output() -> None:
    """Reports contain characters such as ≤ and →; never crash on a narrow console encoding."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def _repository(args: argparse.Namespace) -> tuple[Path, Config]:
    repo = git.repo_root(Path(args.repo).resolve())
    if repo is None:
        raise UsageError(f"not a git repository: {args.repo}")
    config = load_config(repo)
    if getattr(args, "network", False):  # `--network`: consent for this run (SPEC §16.2)
        config.values["network"]["enabled"] = True
    return repo, config


def _model(config: Config) -> Model:
    return load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)


def _cmd_check(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    models = _requested_models(args.models)
    _fail_on_conditions(args.fail_on)  # validate before doing any work
    change = detect_change(
        repo, args.base or config.get("project", "base") or None, staged=args.staged
    )
    result = run_check(repo, config, _model(config), change, models=tuple(models))
    limit = _limit(args, config)
    print(_render_check(result, args.format, limit), end="")
    if args.out:
        sarif = _sarif_models(args.sarif_models)
        _write_outputs(args.out, result, (limit, sarif))
    return EXIT_FAIL_ON if _fail_on_matched(args.fail_on, result) else EXIT_OK


def _requested_models(text: str) -> list[str]:
    names = [name.strip() for name in text.split(",") if name.strip()]
    unknown = [name for name in names if name not in MODELS]
    if unknown:
        raise UsageError(f"unknown model: {', '.join(unknown)}")
    return names


def _sarif_models(text: str | None) -> list[str] | None:
    """The models for report.sarif: all (``None``) by default, none for `none`."""
    if text is None:
        return None
    return [] if text.strip() == "none" else _requested_models(text)


def _limit(args: argparse.Namespace, config: Config) -> int:
    if args.detail_level == "full":
        return sys.maxsize
    return int(args.max_findings or config.get("agent", "max_findings"))


def _render_check(result: CheckResult, fmt: str, limit: int) -> str:
    renderers: dict[str, Callable[[], str]] = {
        "text": lambda: report.render_text(result, limit),
        "json": lambda: report.render_json(result),
        "markdown": lambda: report.render_markdown(result, limit),
        "sarif": lambda: report.render_sarif(result.findings),
        "junit": lambda: report.render_junit(result),
        "github": lambda: report.render_github(result.findings),
    }
    return renderers[fmt]()


def _write_outputs(
    directory: Path, result: CheckResult, options: tuple[int, list[str] | None]
) -> None:
    """The CI files; `options` are the feedback's finding limit and the models whose findings go
    into the SARIF file (``None``: all)."""
    limit, sarif_models = options
    in_sarif = [
        finding
        for finding in result.findings
        if sarif_models is None or finding.model in sarif_models
    ]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "feedback.md").write_text(report.render_markdown(result, limit), encoding="utf-8")
    (directory / "maintainability.json").write_text(report.render_json(result), encoding="utf-8")
    (directory / "junit.xml").write_text(report.render_junit(result), encoding="utf-8")
    (directory / "report.sarif").write_text(report.render_sarif(in_sarif), encoding="utf-8")


FAIL_ON_SEVERITIES = ("low", "medium", "high", "critical")


def _fail_on_conditions(fail_on: str | None) -> list[str]:
    conditions = [item.strip() for item in (fail_on or "").split(",") if item.strip()]
    unknown = [
        item
        for item in conditions
        if item not in ("objectives", "architecture", *FAIL_ON_SEVERITIES)
    ]
    if unknown:
        raise UsageError(f"--fail-on: unknown condition {', '.join(unknown)}")
    return conditions


def _fail_on_matched(fail_on: str | None, result: CheckResult) -> bool:
    """Evaluate ``--fail-on`` (SPEC §11.4): any listed condition fails the command."""
    return any(_condition_holds(condition, result) for condition in _fail_on_conditions(fail_on))


def _condition_holds(condition: str, result: CheckResult) -> bool:
    worse = [finding for finding in result.findings if finding.change in ("introduced", "worsened")]
    if condition == "objectives":
        return result.failed
    if condition == "architecture":
        return any(finding.model == "architecture" for finding in worse)
    # Architecture findings fail a check only through `--fail-on architecture` (SPEC §11.4).
    return any(
        severity_rank(finding.severity) >= severity_rank(condition)
        for finding in worse
        if finding.model != "architecture"
    )


def _cmd_analyze(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    result = analyse_repository(repo, config, _model(config))
    record_fixed(repo, result)
    target = repo / ".spokeshave" / "reports" / "latest.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(system_json(result), encoding="utf-8")
    print(render_system_text(result, limit=10), end="")
    print(f"\nreport: {target.relative_to(repo).as_posix()}")
    return EXIT_OK


def _cmd_ratings(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    result = analyse_repository(repo, config, _model(config))
    subset = cli_findings.ratings_subset(result, args)
    if args.format == "json":
        print(json.dumps(subset or ratings_dict(result), indent=2, sort_keys=True))
    elif subset is not None:
        print(cli_findings.subset_text(subset), end="")
    else:
        print(render_ratings_text(result), end="")
    return EXIT_OK


def _cmd_findings(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    if args.action == "add":
        return cli_findings.add(repo, args)
    if args.history:
        trail = [quoted_decision(decision) for decision in history(read(repo), args.history)]
        print(json.dumps(trail, indent=2, sort_keys=True, ensure_ascii=False))
        return EXIT_OK
    result = analyse_repository(repo, config, _model(config))
    found = triaged(repo, result)
    if args.rank == "prioritized":
        found = _prioritised(repo, config, (result, found))
    _print_findings(repo, _selected_findings(args, found), args)
    return EXIT_OK


def _print_findings(repo: Path, findings: list[Finding], args: argparse.Namespace) -> None:
    """Findings in the requested format, grouped when asked."""
    if args.group_by and args.format == "sarif":
        raise cli_agent.CommandError("--group-by gives text or JSON; SARIF has no groups")
    if args.group_by:
        cli_findings.print_grouped(repo, findings, args.group_by, args.format)
    elif args.format == "json":
        fixed = fixed_before(read(repo))
        print(
            json.dumps([with_activity(item, fixed) for item in findings], indent=2, sort_keys=True)
        )
    elif args.format == "sarif":
        print(report.render_sarif(findings), end="")
    else:
        for finding in findings:
            where = f"{finding.location.path}:{finding.location.start_line}"
            status = "-" if finding.model == UNTRIAGED_MODEL else finding.status
            print(f"{finding.severity:<8} {status:<14} {where} {finding.message}")


def _prioritised(
    repo: Path, config: Config, analysed: tuple[SystemResult, list[Finding]]
) -> list[Finding]:
    """Every model's findings in one order of what to do next (SPEC §9.6.4)."""
    result, found = analysed
    met = [name for name, item in evaluate(config, result).items() if item["status"] == "met"]
    months = int(config.get("architecture", "history_months"))
    base = config.get("project", "base") or None
    return prioritised(found, result.snapshot, context_of(repo, met, base, months))


def _selected_findings(args: argparse.Namespace, findings: list[Finding]) -> list[Finding]:
    statuses = {item.strip() for item in (args.status or "").split(",") if item.strip()}
    minimum = severity_rank(args.severity) if args.severity else 0
    selected = [
        finding
        for finding in findings
        if (args.model is None or finding.model == args.model)
        and (args.property is None or finding.prop == args.property)
        and severity_rank(finding.severity) >= minimum
        and (finding.status in statuses if statuses else finding.status != "FIXED")
    ]
    return selected[: args.limit]


def _cmd_explain(args: argparse.Namespace) -> int:
    rule = RULES[args.rule]
    print(f"{rule.rule_id}: {rule.title}\n\n{rule.definition}\n\nHow to fix: {rule.guidance}")
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    repo, _ = _repository(args)
    for line in initialise(repo):
        print(line)
    if args.agents_md:
        print(add_agent_instructions(repo))
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    for line in diagnose(repo, config):
        print(line)
    return EXIT_OK


def _cmd_open_source(args: argparse.Namespace) -> int:
    repo, config = _repository(args)
    snapshot = working_snapshot(repo, config, _model(config))
    result = open_source.analyse(snapshot, open_source.settings_of(config, repo))
    if args.format == "json":
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
        return EXIT_OK
    for item in result.assessments:
        risks = ", ".join(
            f"{dimension} {risk}" + (" (excluded)" if dimension in item.excluded else "")
            for dimension, risk in item.risks.items()
            if risk not in (None, "none")
        )
        print(
            f"{item.dependency.purl}  ({item.dependency.manifest})"
            + (f"  {risks}" if risks else "")
        )
    print(f"\nOpen-source health: {report.star_text(result.ratings.overall)}")
    for note in result.notes:
        print(f"  {note}")
    _print_ai(result.ai)
    return EXIT_OK


def _print_ai(found: list[ai_inventory.Technology]) -> None:
    """The AI technology inventory, per category (SPEC §9.5.5)."""
    if not found:
        return
    print("\nAI technologies:")
    for key, title in ai_inventory.categories().items():
        members = [technology for technology in found if technology.category == key]
        if members:
            print(f"  {title}")
        for technology in members:
            print(f"    {technology.name}  ({', '.join(technology.manifests)})")


def _cmd_sbom(args: argparse.Namespace) -> int:
    """An SBOM of the whole inventory: transitive dependencies included (SPEC §9.5.4)."""
    repo, config = _repository(args)
    snapshot = working_snapshot(repo, config, _model(config))
    settings = dataclasses.replace(open_source.settings_of(config, repo), transitive=True)
    result = open_source.analyse(snapshot, settings)
    revision = git.head(repo)
    timestamp = sbom.utc(git.committed_at(repo))
    write = sbom.spdx if args.format == "spdx-json" else sbom.cyclonedx
    document = write(result, name=repo.name, revision=revision, timestamp=timestamp)
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if args.output is None:
        sys.stdout.write(text)
    else:
        args.output.write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    return EXIT_OK


def _cmd_import_sarif(args: argparse.Namespace) -> int:
    repo, _ = _repository(args)
    try:
        target = store_sarif(repo, args.file, args.model)
    except (OSError, SarifError) as error:
        raise UsageError(f"{args.file}: {error}") from error
    print(f"imported {args.file} as {args.model} findings: {target.relative_to(repo).as_posix()}")
    return EXIT_OK


_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "check": _cmd_check,
    "analyze": _cmd_analyze,
    "ratings": _cmd_ratings,
    "findings": _cmd_findings,
    "explain": _cmd_explain,
    "init": _cmd_init,
    "doctor": _cmd_doctor,
    "import-sarif": _cmd_import_sarif,
    "open-source": _cmd_open_source,
    "sbom": _cmd_sbom,
    **cli_architecture.COMMANDS,
    **cli_reports.COMMANDS,
}
