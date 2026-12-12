"""SARIF 2.1.0 import for the findings-based models (SPEC §9.3.1, §9.4).

Results become findings with rule IDs `<model>/<engine>/<rule>`. A finding's message is the rule's
own description, never the result message, which may quote matched source code (SPEC §16.5).
Results outside the repository are dropped; results the tool marks as suppressed are imported as
`ACCEPTED` with the tool's justification as remark.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

from spokeshave.findings import Finding, Location, quoted
from spokeshave.security import Located, fingerprints, severity_from_level, severity_from_score

_CWE = re.compile(r"cwe[-_/ :]*(\d+)", re.IGNORECASE)
_ENGINE = re.compile(r"[^a-z0-9._-]+")
_ENGINES = {"semgrep": "opengrep", "opengrep": "opengrep"}
MESSAGE_LIMIT = 1000


class SarifError(ValueError):
    """The file is not SARIF 2.1.0 that Spokeshave can read."""


@dataclass(frozen=True)
class _Result:
    rule: str
    path: str
    start: int
    end: int
    severity: str
    message: str
    help: str | None
    cwe: tuple[int, ...]
    tool: str
    suppressed: str | None  # the justification, when the tool suppressed the result


def load(text: str) -> dict[str, Any]:
    """Parse a SARIF document."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise SarifError(f"not JSON: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise SarifError("not a SARIF log: no runs")
    version = data.get("version")
    if version not in (None, "2.1.0"):
        raise SarifError(f"unsupported SARIF version {version}")
    return data


def import_findings(
    data: Mapping[str, Any],
    model: str,
    repo: Path,
    lines_of: Callable[[str], Sequence[str] | None],
) -> list[Finding]:
    """Findings of one SARIF log for a model (`security` or `reliability`)."""
    results = [
        result for run in data["runs"] if isinstance(run, dict) for result in _run(run, model, repo)
    ]
    texts = {result.path: list(lines_of(result.path) or ()) for result in results}
    prints = fingerprints((Located(r.rule, r.path, r.start) for r in results), texts)
    return [_finding(result, model, digest) for result, digest in zip(results, prints, strict=True)]


def _run(run: Mapping[str, Any], model: str, repo: Path) -> Iterable[_Result]:
    driver = _get(run, "tool", "driver")
    name = str(driver.get("name") or "sarif").lower()
    engine = next(
        (engine for key, engine in _ENGINES.items() if key in name),
        _ENGINE.sub("-", name).strip("-") or "sarif",
    )
    rules = _rules(driver, run)
    base = _base_uris(run, repo)
    for raw in run.get("results") or []:
        if not isinstance(raw, dict):
            continue
        result = _result(raw, rules, engine=engine, model=model, where=(repo, base))
        if result is not None:
            yield result


def _rules(driver: Mapping[str, Any], run: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    rules: dict[str, Mapping[str, Any]] = {}
    components = [driver, *(_list(_get(run, "tool").get("extensions")))]
    for component in components:
        for rule in _list(component.get("rules")):
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                rules[rule["id"]] = rule
    return rules


def _base_uris(run: Mapping[str, Any], repo: Path) -> dict[str, str]:
    bases: dict[str, str] = {}
    for key, value in (run.get("originalUriBaseIds") or {}).items():
        uri = value.get("uri") if isinstance(value, dict) else None
        if isinstance(uri, str):
            bases[key] = uri
    bases.setdefault("%SRCROOT%", repo.as_uri() + "/")
    return bases


def _result(
    raw: Mapping[str, Any],
    rules: Mapping[str, Mapping[str, Any]],
    *,
    engine: str,
    model: str,
    where: tuple[Path, dict[str, str]],
) -> _Result | None:
    rule_id = raw.get("ruleId") or _get(raw, "rule").get("id")
    if not isinstance(rule_id, str) or not rule_id:
        return None
    rule = rules.get(rule_id, {})
    location = _location(raw, *where)
    if location is None:
        return None
    path, start, end = location
    return _Result(
        rule=f"{model}/{engine}/{_ENGINE.sub('-', rule_id.lower()).strip('-')}",
        path=path,
        start=start,
        end=end,
        severity=_severity(raw, rule),
        message=_rule_text(rule, ("shortDescription", "fullDescription", "name")) or rule_id,
        help=_rule_text(rule, ("help", "fullDescription")),
        cwe=_cwe(rule, raw),
        tool=engine,
        suppressed=_suppression(raw),
    )


def _location(
    raw: Mapping[str, Any], repo: Path, bases: Mapping[str, str]
) -> tuple[str, int, int] | None:
    locations = _list(raw.get("locations"))
    if not locations or not isinstance(locations[0], dict):
        return None
    physical = _get(locations[0], "physicalLocation")
    artifact = _get(physical, "artifactLocation")
    uri = artifact.get("uri")
    if not isinstance(uri, str):
        return None
    path = _repository_path(uri, bases.get(str(artifact.get("uriBaseId") or "")), repo)
    if path is None:
        return None
    region = _get(physical, "region")
    start = _int(region.get("startLine"), 1)
    return (path, start, max(start, _int(region.get("endLine"), start)))


def _repository_path(uri: str, base: str | None, repo: Path) -> str | None:
    """A repository-relative path, or ``None`` for anything outside the repository."""
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        absolute = Path(unquote(parsed.path))
    elif len(parsed.scheme) == 1 or uri.startswith("/"):  # a plain path, or a Windows drive
        absolute = Path(unquote(uri))
    elif parsed.scheme:
        return None
    elif base and urlparse(base).scheme == "file":
        absolute = Path(unquote(urlparse(base).path)) / unquote(uri)
    else:
        relative = PurePosixPath(unquote(uri))
        if relative.is_absolute() or ".." in relative.parts:
            return None
        return relative.as_posix().removeprefix("./")
    try:
        # Resolve the directories, not the file: a scanner reading a tree of links reports the
        # link, and its path, not the link's target, names the file in the repository.
        located = absolute.parent.resolve() / absolute.name
        inside = located.relative_to(repo.resolve())
    except (ValueError, OSError):
        return None
    return None if ".." in inside.parts else inside.as_posix()


def _severity(raw: Mapping[str, Any], rule: Mapping[str, Any]) -> str:
    for properties in (_get(raw, "properties"), _get(rule, "properties")):
        score = properties.get("security-severity")
        try:
            return severity_from_score(float(str(score)))
        except (TypeError, ValueError):
            continue
    level = raw.get("level") or _get(rule, "defaultConfiguration").get("level")
    return severity_from_level(level if isinstance(level, str) else None)


def _cwe(rule: Mapping[str, Any], raw: Mapping[str, Any]) -> tuple[int, ...]:
    texts: list[str] = []
    for source in (rule, raw):
        properties = _get(source, "properties")
        texts += [str(tag) for tag in _list(properties.get("tags"))]
        cwe = properties.get("cwe")
        texts += [str(item) for item in (cwe if isinstance(cwe, list) else [cwe]) if item]
    for relation in _list(rule.get("relationships")):
        target = _get(relation, "target")
        if str(_get(target, "toolComponent").get("name", "")).upper() == "CWE":
            texts.append(f"CWE-{target.get('id')}")
    for taxon in _list(raw.get("taxa")):
        if str(_get(taxon, "toolComponent").get("name", "")).upper() == "CWE":
            texts.append(f"CWE-{_get(taxon, 'id') or taxon.get('id')}")
    numbers = {int(match) for text in texts for match in _CWE.findall(text)}
    return tuple(sorted(numbers))


def _suppression(raw: Mapping[str, Any]) -> str | None:
    for suppression in _list(raw.get("suppressions")):
        if isinstance(suppression, dict) and suppression.get("status") not in (
            "rejected",
            "underReview",
        ):
            return str(suppression.get("justification") or "suppressed by the tool")
    return None


def _rule_text(rule: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = rule.get(key)
        text = value.get("text") if isinstance(value, dict) else value
        if isinstance(text, str) and text.strip():
            return text.strip()[:MESSAGE_LIMIT]
    return None


def _finding(result: _Result, model: str, digest: str) -> Finding:
    return Finding(
        fingerprint=digest,
        rule=result.rule,
        model=model,
        prop=None,
        severity=result.severity,
        location=Location(result.path, result.start, result.end),
        message=quoted(result.message) or result.rule,
        status="ACCEPTED" if result.suppressed else "RAW",
        remark=result.suppressed,
        cwe=result.cwe,
        tool=result.tool,
        tool_guidance=result.help,
    )


def _get(mapping: Any, *keys: str) -> Mapping[str, Any]:
    current = mapping
    for key in keys:
        current = current.get(key) if isinstance(current, dict) else None
    return current if isinstance(current, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _int(value: Any, default: int) -> int:
    return (
        value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default
    )
