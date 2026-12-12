"""The committed triage ledger (SPEC §10.4, ADR 0009)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from spokeshave.findings import SEVERITIES, Finding, quoted
from spokeshave.security import SECRET_RULE

LEDGER = Path(".spokeshave") / "triage.jsonl"
LABELS = ("INFORMATION", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_ALLOWED = {
    "maintainability": ("RAW", "WILL_FIX", "ACCEPTED"),
    "architecture": ("RAW", "WILL_FIX", "ACCEPTED"),
    "security": ("RAW", "REFINED", "WILL_FIX", "ACCEPTED", "FALSE_POSITIVE"),
    "reliability": ("RAW", "REFINED", "WILL_FIX", "ACCEPTED", "FALSE_POSITIVE"),
}
_NEEDS_EVIDENCE = ("ACCEPTED", "FALSE_POSITIVE")
_SCORED_MODELS = ("security", "reliability")
_INLINE = re.compile(r"spokeshave:\s*accept\s+(?P<rule>\S+)(?:\s+--\s*(?P<reason>\S.*))?")


class TriageError(ValueError):
    """A triage decision breaks the rules of SPEC §10.4."""


@dataclass(frozen=True)
class Decision:
    """One event in the ledger."""

    fingerprint: str
    rule: str
    status: str
    actor: str
    timestamp: str
    remark: str | None = None
    evidence: str | None = None
    impact: str | None = None
    exploitability: str | None = None


def validate(decision: Decision, model: str) -> None:
    """Raise ``TriageError`` when a decision breaks a triage rule."""
    if model not in _ALLOWED:
        raise TriageError(
            f"{model} findings have no status; exclude an accepted risk in "
            "open_source.exclude, with a reason"
        )
    if decision.status not in _ALLOWED[model]:
        allowed = ", ".join(_ALLOWED[model])
        raise TriageError(f"status {decision.status} is not valid for {model} (use {allowed})")
    if decision.status in _NEEDS_EVIDENCE and not _is_evidence(decision.evidence):
        raise TriageError(
            f"{decision.status} needs evidence: a file and line (path:line) plus one sentence"
        )
    _validate_scores(decision, model)


_LOCATION = re.compile(r"[\w./\\-]+:\d+")
_MIN_SENTENCE_WORDS = 3


def _is_evidence(evidence: str | None) -> bool:
    """A file and line (`path:line`) plus a sentence of at least three words."""
    if not evidence or not _LOCATION.search(evidence):
        return False
    return len(_LOCATION.sub(" ", evidence).split()) >= _MIN_SENTENCE_WORDS


def _validate_scores(decision: Decision, model: str) -> None:
    scores = (decision.impact, decision.exploitability)
    if (scores[0] is None) != (scores[1] is None):
        raise TriageError("impact and exploitability are set together")
    if any(score is not None and score not in LABELS for score in scores):
        raise TriageError(f"impact and exploitability must be one of {', '.join(LABELS)}")
    needs_scores = model in _SCORED_MODELS and decision.status != "FALSE_POSITIVE"
    if needs_scores and scores[0] is None:
        raise TriageError(f"{model} decisions need impact and exploitability")


def derived_severity(impact: str, exploitability: str) -> str:
    """The lower label, raised one level when both are at least HIGH (SPEC §10.4)."""
    low = min(LABELS.index(impact), LABELS.index(exploitability))
    high_floor = LABELS.index("HIGH")
    if low >= high_floor:
        low = min(low + 1, len(LABELS) - 1)
    return SEVERITIES[low]


def record(repo: Path, decision: Decision, model: str) -> None:
    """Validate a decision and append it to the ledger."""
    validate(decision, model)
    _append(repo, [decision])


def _append(repo: Path, decisions: list[Decision]) -> None:
    ledger = _ledger(repo)
    if ledger is None:
        raise TriageError(
            f"{LEDGER.as_posix()} or its directory is a symbolic link or leads outside the "
            "repository; Spokeshave does not write through it"
        )
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8", newline="\n") as handle:
        for decision in decisions:
            handle.write(json.dumps(asdict(decision), sort_keys=True, ensure_ascii=False) + "\n")


def _ledger(repo: Path) -> Path | None:
    """The ledger path, or ``None`` when a symbolic link could lead outside the repository."""
    return safe_path(repo, LEDGER)


def safe_path(repo: Path, relative: Path) -> Path | None:
    """A file of `.spokeshave/` in the repository, or ``None`` when it or its directory is a
    symbolic link, or it resolves outside the repository."""
    target = repo / relative
    if target.parent.is_symlink() or target.is_symlink():
        return None
    try:
        target.resolve().relative_to(repo.resolve())
    except ValueError:
        return None
    return target


def reconcile(
    repo: Path,
    findings: Iterable[Finding],
    actor: str,
    rules: tuple[str, ...],
    *,
    skipped: Callable[[str], bool] = lambda rule: False,
) -> list[Decision]:
    """Record `FIXED` for triaged findings of the analysed rules (rule ID prefixes) that are no
    longer detected, so a finding that comes back is `RAW` again (SPEC §10.4). Rules for which
    `skipped` holds (disabled ones) were not run, so their history stays. Returns the recorded
    events."""
    ledger = _ledger(repo)
    if ledger is None or not ledger.is_file():
        return []
    present = {finding.fingerprint for finding in findings}
    prefixes = rules
    fixed = [
        Decision(fingerprint, decision.rule, "FIXED", actor, now())
        for fingerprint, decision in sorted(current(read(repo)).items())
        if fingerprint not in present
        and decision.status != "FIXED"
        and decision.rule.startswith(prefixes)
        and not skipped(decision.rule)
    ]
    if fixed:
        _append(repo, fixed)
    return fixed


def quoted_decision(decision: Decision) -> dict[str, str | None]:
    """A decision for output to agents: free text quoted and capped (SPEC §16.5)."""
    return {
        **asdict(decision),
        "remark": quoted(decision.remark),
        "evidence": quoted(decision.evidence),
    }


def read(repo: Path) -> list[Decision]:
    """All decisions, ordered by fingerprint and then time; malformed lines are skipped. A ledger
    behind a symbolic link is not read."""
    ledger = _ledger(repo)
    if ledger is None or not ledger.is_file():
        return []
    decisions = [
        decision
        for line in ledger.read_text(encoding="utf-8").splitlines()
        if (decision := _parse(line)) is not None
    ]
    return sorted(decisions, key=lambda item: (item.fingerprint, item.timestamp))


_REQUIRED = ("fingerprint", "rule", "status", "actor", "timestamp")
_OPTIONAL = ("remark", "evidence", "impact", "exploitability")


def _parse(line: str) -> Decision | None:
    """One ledger line, or ``None`` when it is not a well-typed decision."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or set(data) - {*_REQUIRED, *_OPTIONAL}:
        return None
    if not all(isinstance(data.get(key), str) for key in _REQUIRED):
        return None
    if not all(data.get(key) is None or isinstance(data[key], str) for key in _OPTIONAL):
        return None
    return Decision(**data)


def current(decisions: Iterable[Decision]) -> dict[str, Decision]:
    """The latest decision per fingerprint."""
    latest: dict[str, Decision] = {}
    for decision in sorted(decisions, key=lambda item: (item.fingerprint, item.timestamp)):
        latest[decision.fingerprint] = decision
    return latest


def history(decisions: Iterable[Decision], fingerprint: str) -> list[Decision]:
    """The audit trail of one finding."""
    return [decision for decision in decisions if decision.fingerprint == fingerprint]


def apply(findings: Iterable[Finding], decisions: Iterable[Decision]) -> list[Finding]:
    """Give findings their triaged status; a finding marked FIXED that reappears is RAW again."""
    latest = current(decisions)
    return [_apply_one(finding, latest.get(finding.fingerprint)) for finding in findings]


def _apply_one(finding: Finding, decision: Decision | None) -> Finding:
    if decision is None or decision.status == "FIXED":
        return finding
    severity, measure = finding.severity, finding.measure
    impact, exploitability = decision.impact, decision.exploitability
    scored = finding.model in _SCORED_MODELS and finding.rule != SECRET_RULE  # secrets: critical
    if impact and exploitability and scored:
        severity = derived_severity(impact, exploitability)
        measure = None  # the labels decide now, not the benchmark score
    return replace(
        finding, status=decision.status, remark=decision.remark, severity=severity, measure=measure
    )


def inline_acceptance(lines: tuple[str, ...], start_line: int, rule: str) -> str | None:
    """The reason of a ``spokeshave: accept <rule> -- <reason>`` comment on or above a line."""
    for number in (start_line, start_line - 1):
        if 1 <= number <= len(lines):
            match = _INLINE.search(lines[number - 1])
            if match and match.group("rule") == rule:
                return (match.group("reason") or "").strip() or None
    return None


def now() -> str:
    """The current time for a ledger event, in UTC with seconds precision."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()
