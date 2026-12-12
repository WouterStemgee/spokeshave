"""The MCP tools of SPEC §12.6 that this version provides."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from spokeshave import git
from spokeshave.architecture import PathNotFoundError
from spokeshave.change import MODELS, detect_change, run_check
from spokeshave.config import RELIABILITY_MODELS, SECURITY_MODELS, Config, load_config
from spokeshave.deadlines import deadlines
from spokeshave.findings import Finding, severity_rank
from spokeshave.languages import language_for
from spokeshave.mcp import Tool, ToolError
from spokeshave.mcp_architecture import architecture_tools
from spokeshave.mcp_open_source import open_source_tools
from spokeshave.model import Model, load_model
from spokeshave.queries import (
    component_ratings,
    guardrails_check,
    language_ratings,
    ratings_summary,
    record_fixed,
    triaged,
)
from spokeshave.report import render_json
from spokeshave.security import FINDINGS_MODELS, OPEN_STATUSES
from spokeshave.security_models import categorize
from spokeshave.system import analyse_repository
from spokeshave.triage import (
    Decision,
    TriageError,
    history,
    now,
    quoted_decision,
    read,
    record,
)

DEFAULT_STATUSES = ("RAW", "WILL_FIX", "ACCEPTED")
PROPERTIES = (
    "duplication",
    "unit_size",
    "unit_complexity",
    "unit_interfacing",
    "module_coupling",
    "component_independence",
    "component_entanglement",
)
_STRING = {"type": "string"}


def _schema(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


class _Context:
    """Loads configuration and model per call, so edits to spokeshave.toml apply immediately."""

    def __init__(self, repo: Path, client: Callable[[], str]) -> None:
        self.repo = repo
        self.client = client

    def config(self) -> Config:
        return load_config(self.repo)

    def model(self, config: Config) -> Model:
        return load_model(
            str(config.get("model", "name")), config.get("model", "thresholds") or None
        )


def tools_for(repo: Path, client: Callable[[], str] = lambda: "mcp") -> list[Tool]:
    """All tools bound to one repository; `client` names the agent runtime for triage."""
    context = _Context(repo, client)
    tools = [
        _guardrails_tool(context),
        _check_tool(context),
        _ratings_tool(context),
        _findings_tool(context),
        _get_finding_tool(context),
        _update_finding_tool(context),
        _findings_model_tool(context, "security"),
        _findings_model_tool(context, "reliability"),
        *architecture_tools(repo),
        *open_source_tools(repo),
    ]
    return [replace(tool, handler=_stamped(repo, tool.handler)) for tool in tools]


def _stamped(
    repo: Path, handler: Callable[[dict[str, Any]], dict[str, Any]]
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Every result says which revision it describes and whether uncommitted changes were
    included (SPEC §12.6); a path that holds no module is a tool error."""

    def stamped(arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            result = handler(arguments)
        except PathNotFoundError as error:
            raise ToolError(str(error)) from error
        return {
            **result,
            "revision": git.head(repo),
            "uncommitted_changes": git.has_uncommitted_changes(repo),
        }

    return stamped


def _guardrails_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        filename, snippet = _text(arguments, "filename"), _text(arguments, "code_snippet")
        config = context.config()
        result = guardrails_check(
            context.repo,
            config,
            context.model(config),
            _relative(context.repo, filename),
            content=snippet,
        )
        return {
            "filename": result.path,
            "base": result.base,
            "passed": result.passed,
            "maintainability": [_finding_summary(finding) for finding in result.findings],
            "security": [_finding_summary(finding) for finding in result.security],
        }

    schema = _schema({"filename": _STRING, "code_snippet": _STRING}, ("filename", "code_snippet"))
    description = (
        "Check one file's full proposed content against the same file at the base revision. "
        "Returns "
        "the maintainability guideline violations it would introduce or worsen, per unit with "
        "severity and line range. Both lists empty means pass. Use before reporting a change done."
    )
    return Tool(
        "guardrails_quality_check", "Guardrails quality check", description, schema, handler
    )


def _check_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        config = context.config()
        base = arguments.get("base") or config.get("project", "base") or None
        models = _models(arguments)
        change = detect_change(context.repo, base, staged=False)
        result = run_check(context.repo, config, context.model(config), change, models=models)
        report: dict[str, Any] = json.loads(render_json(result))
        return report

    schema = _schema(
        {
            "base": _STRING,
            "models": {"type": "array", "items": {"type": "string", "enum": list(MODELS)}},
        }
    )
    description = (
        "Run the change check on the current change: per-model verdicts, findings and ratings."
    )
    return Tool("check_changes", "Check changes", description, schema, handler)


def _ratings_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        config = context.config()
        result = analyse_repository(context.repo, config, context.model(config), findings_models=())
        payload = {
            "model": result.snapshot.model.label,
            "revision": result.revision,
            **ratings_summary(result.ratings),
        }
        if arguments.get("component"):
            payload["components"] = component_ratings(result.snapshot)
        if arguments.get("technology"):
            payload["technologies"] = language_ratings(result.snapshot)
        return payload

    schema = _schema({"component": {"type": "boolean"}, "technology": {"type": "boolean"}})
    description = (
        "Maintainability ratings (0.5-5.5) of the working tree per property, "
        "sub-characteristic and "
        "overall; optionally per top-level component and per language."
    )
    return Tool(
        "maintainability_get_ratings", "Maintainability ratings", description, schema, handler
    )


def _findings_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        prop = _text(arguments, "system_property")
        if prop not in PROPERTIES:
            raise ToolError(f"system_property must be one of {', '.join(PROPERTIES)}")
        statuses = tuple(arguments.get("status") or DEFAULT_STATUSES)
        found = _all_findings(context, models=())
        findings = [f for f in found if f.prop == prop and f.status in statuses]
        technology = arguments.get("technology")
        if technology:
            findings = [f for f in findings if _language(context, f) == technology]
        count = int(arguments.get("count") or 20)
        return {
            "system_property": prop,
            "total": len(findings),
            "findings": [_finding_summary(f) for f in findings[:count]],
        }

    schema = _schema(
        {
            "system_property": {"type": "string", "enum": list(PROPERTIES)},
            "count": {"type": "integer", "minimum": 1, "default": 20},
            "technology": _STRING,
            "status": {"type": "array", "items": _STRING},
        },
        ("system_property",),
    )
    description = (
        "Refactoring candidates for one maintainability property, ranked by weight (the share of "
        "the system carrying the risk). Each has an id for get_finding and update_finding."
    )
    return Tool(
        "maintainability_get_findings", "Maintainability findings", description, schema, handler
    )


def _get_finding_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        finding = _find(context, _text(arguments, "finding_id"))
        trail = [
            quoted_decision(decision)
            for decision in history(read(context.repo), finding.fingerprint)
        ]
        return {**finding.to_dict(), "id": finding.fingerprint, "history": trail}

    schema = _schema({"finding_id": _STRING}, ("finding_id",))
    return Tool(
        "get_finding", "Get finding", "One finding with its full triage history.", schema, handler
    )


def _update_finding_tool(context: _Context) -> Tool:
    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        finding = _find(context, _text(arguments, "finding_id"), reconcile=True)
        decision = Decision(
            fingerprint=finding.fingerprint,
            rule=finding.rule,
            status=_text(arguments, "status"),
            actor=f"{_git_identity(context.repo)} agent:{context.client()}",
            timestamp=now(),
            remark=_optional_text(arguments, "remark"),
            evidence=_optional_text(arguments, "evidence"),
            impact=_optional_text(arguments, "impact"),
            exploitability=_optional_text(arguments, "exploitability"),
        )
        try:
            record(context.repo, decision, finding.model)
        except TriageError as error:
            raise ToolError(str(error)) from error
        return {"id": finding.fingerprint, "status": decision.status, "recorded": True}

    labels = {"type": "string", "enum": ["INFORMATION", "LOW", "MEDIUM", "HIGH", "CRITICAL"]}
    schema = _schema(
        {
            "finding_id": _STRING,
            "status": {
                "type": "string",
                "enum": ["RAW", "REFINED", "WILL_FIX", "ACCEPTED", "FALSE_POSITIVE"],
            },
            "remark": _STRING,
            "evidence": _STRING,
            "impact": labels,
            "exploitability": labels,
        },
        ("finding_id", "status"),
    )
    description = (
        "Record a triage decision in the committed ledger. ACCEPTED and FALSE_POSITIVE need "
        "evidence "
        "(a file and line plus one sentence); impact and exploitability are set together."
    )
    return Tool("update_finding", "Update finding", description, schema, handler, read_only=False)


SEVERITY_LEVELS = ("information", "low", "medium", "high", "critical")
FINDINGS_LIMIT = 100


def _findings_model_tool(context: _Context, model: str) -> Tool:
    choices = SECURITY_MODELS if model == "security" else RELIABILITY_MODELS

    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        minimum = arguments.get("severity_min") or "low"
        if minimum not in SEVERITY_LEVELS:
            raise ToolError(f"severity_min must be one of {', '.join(SEVERITY_LEVELS)}")
        chosen = arguments.get("model") or str(context.config().get(model, "model"))
        if chosen not in choices:
            raise ToolError(f"model must be one of {', '.join(choices)}")
        statuses = arguments.get("status") or list(OPEN_STATUSES)
        prefix = (
            _relative(context.repo, arguments["path_prefix"])
            if arguments.get("path_prefix")
            else None
        )
        limit = arguments.get("limit") or 25
        if not isinstance(limit, int) or not 1 <= limit <= FINDINGS_LIMIT:
            raise ToolError(f"limit must be between 1 and {FINDINGS_LIMIT}")
        findings = [
            finding
            for finding in _all_findings(context, models=(model,))
            if finding.model == model
            and finding.status in statuses
            and severity_rank(finding.severity) >= severity_rank(minimum)
            and (prefix is None or finding.location.path.startswith(prefix))
        ]
        findings = categorize(findings, chosen)
        findings.sort(
            key=lambda f: (-severity_rank(f.severity), f.location.path, f.location.start_line)
        )
        listed = [_finding_summary(finding) for finding in findings[:limit]]
        if model == "security":
            sla = context.config().get("security", "sla_days")
            due = {
                item.finding.fingerprint: item for item in deadlines(context.repo, findings, sla)
            }
            for summary, finding in zip(listed, findings, strict=False):
                if finding.fingerprint in due:
                    summary["due"] = due[finding.fingerprint].due.date().isoformat()
                    summary["overdue_days"] = due[finding.fingerprint].overdue_days
        return {
            "model": model,
            "categories_from": chosen,
            "total": len(findings),
            "truncated": len(findings) > limit,
            "findings": listed,
        }

    schema = _schema(
        {
            "severity_min": {"type": "string", "enum": list(SEVERITY_LEVELS), "default": "low"},
            "model": {"type": "string", "enum": list(choices)},
            "path_prefix": _STRING,
            "limit": {"type": "integer", "minimum": 1, "maximum": FINDINGS_LIMIT, "default": 25},
            "status": {"type": "array", "items": _STRING},
        }
    )
    description = (
        f"Open {model} findings ranked by severity, with CWE, categories and location: from "
        "Spokeshave's built-in rules, the installed scanners and imported SARIF. `model` picks "
        f"the {model} model whose categories are shown (default: the configured one). Each has "
        "an id for get_finding and update_finding."
    )
    return Tool(
        f"{model}_get_findings", f"{model.capitalize()} findings", description, schema, handler
    )


def _all_findings(
    context: _Context, *, reconcile: bool = False, models: tuple[str, ...] = FINDINGS_MODELS
) -> list[Finding]:
    """Current findings with triage applied; `reconcile` (write tools only) first records
    `FIXED` for triaged findings that are gone."""
    config = context.config()
    result = analyse_repository(context.repo, config, context.model(config), findings_models=models)
    if reconcile:
        record_fixed(context.repo, result)
    return triaged(context.repo, result)


def _find(context: _Context, finding_id: str, *, reconcile: bool = False) -> Finding:
    for finding in _all_findings(context, reconcile=reconcile):
        if finding.fingerprint == finding_id:
            return finding
    raise ToolError(f"no current finding with id {finding_id}")


def _language(context: _Context, finding: Finding) -> str | None:
    del context
    language = language_for(finding.location.path)
    return language.name if language else None


def _finding_summary(finding: Finding) -> dict[str, Any]:
    data = finding.to_dict()
    keep = (
        "rule",
        "property",
        "severity",
        "risk",
        "status",
        "location",
        "related_locations",
        "measure",
        "weight",
        "message",
        "guidance",
        "change",
        "classification",
        "source",
    )
    return {"id": finding.fingerprint, **{key: data[key] for key in keep}}


def _models(arguments: dict[str, Any]) -> tuple[str, ...]:
    requested = arguments.get("models") or ["maintainability"]
    if not isinstance(requested, list) or not all(name in MODELS for name in requested):
        raise ToolError(f"models must be a list of: {', '.join(MODELS)}")
    return tuple(requested)


def _optional_text(arguments: dict[str, Any], key: str) -> str | None:
    value = arguments.get(key)
    if value is not None and not isinstance(value, str):
        raise ToolError(f"{key} must be a string")
    return value


def _text(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value:
        raise ToolError(f"{key} is required")
    return value


def _relative(repo: Path, filename: str) -> str:
    path = Path(filename)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(repo.resolve())
        except ValueError as error:
            raise ToolError(f"{filename} is outside the repository") from error
    if ".." in path.parts:
        raise ToolError(f"{filename} is outside the repository")
    return path.as_posix()


def _git_identity(repo: Path) -> str:
    try:
        return git.author_identity(repo)
    except git.GitError:
        return "unknown"
