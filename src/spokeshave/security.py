"""Shared parts of the findings-based models: security and reliability (SPEC §9.3, §9.4).

Fingerprints of these findings survive unrelated edits: they hash the rule, the path, the flagged
line with its neighbours (whitespace normalised) and the ordinal of that context in the file
(SPEC §10.3). For secrets, only the masked flagged line counts, so a published fingerprint cannot be
used to guess the secret.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace

from spokeshave.findings import SEVERITIES, Finding, fingerprint, severity_rank

FINDINGS_MODELS = ("security", "reliability")
SECRET_RULE = "security/secret"
# Rules whose flagged line holds a credential: their fingerprints never hash its value.
SECRET_RULES = frozenset({SECRET_RULE, "security/spokeshave/hardcoded-credential"})
OPEN_STATUSES = ("RAW", "REFINED", "WILL_FIX")
_SPACE = re.compile(r"\s+")
_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "information"}
CVSS_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def severity_from_score(score: float) -> str:
    """The severity band of a CVSS score (SPEC §9.3.3)."""
    return next((band for floor, band in CVSS_BANDS if score >= floor), "information")


def severity_from_level(level: str | None) -> str:
    """The severity of a SARIF level, for results without a score."""
    return _LEVELS.get(level or "warning", "medium")


def context(lines: Sequence[str], line: int) -> str:
    """The flagged line with the line before and after it, whitespace normalised."""
    window = lines[max(0, line - 2) : line + 1]
    return "\n".join(_SPACE.sub(" ", text).strip() for text in window)


_VALUE = re.compile(r"""[=:'"`]""")
_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{16,}")


def masked(lines: Sequence[str], line: int) -> str:
    """The flagged line without any value it may hold: only what precedes the first assignment
    or quote, with long tokens removed (a line of key material keeps nothing)."""
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    name = _VALUE.split(text, maxsplit=1)[0]
    return _SPACE.sub(" ", _TOKEN.sub("…", name)).strip()


@dataclass(frozen=True)
class Located:
    """A raw result before it becomes a finding: rule, path and line."""

    rule: str
    path: str
    line: int


def fingerprints(results: Iterable[Located], lines_of: Mapping[str, Sequence[str]]) -> list[str]:
    """Fingerprints for results in order; identical contexts in a file get ordinals."""
    seen: Counter[tuple[str, str, str]] = Counter()
    prints = []
    for result in results:
        lines = lines_of.get(result.path, ())
        secret = result.rule in SECRET_RULES
        text = masked(lines, result.line) if secret else context(lines, result.line)
        key = (_engine_neutral(result.rule), result.path, text)
        prints.append(fingerprint(*key, str(seen[key])))
        seen[key] += 1
    return prints


def _engine_neutral(rule: str) -> str:
    """Opengrep and Semgrep count as one engine, so switching keeps findings (SPEC §10.3)."""
    return rule.replace("/semgrep/", "/opengrep/")


def deduplicated(findings: Iterable[Finding]) -> list[Finding]:
    """Merge findings of different tools that share a CWE and a start line in the same file
    (SPEC §10.3). The merged finding keeps the smallest fingerprint, or the secret's when one of
    them is a secret, the highest severity and every CWE; it lists every tool, and stays open when
    any tool reports it as open (a suppression in one tool's SARIF does not close another's)."""
    merged: dict[tuple[str, int, int], int] = {}
    kept: list[Finding] = []
    ordered = sorted(findings, key=lambda item: (item.rule != SECRET_RULE, item.fingerprint))
    for finding in ordered:
        keys = [(finding.location.path, finding.location.start_line, cwe) for cwe in finding.cwe]
        index = next(
            (
                merged[key]
                for key in keys
                if key in merged and finding.tool not in _tools(kept[merged[key]])
            ),
            None,
        )
        if index is None:
            kept.append(finding)
            for key in keys:
                merged.setdefault(key, len(kept) - 1)
            continue
        for key in keys:
            merged.setdefault(key, index)
        existing = kept[index]
        stronger = max(existing, finding, key=lambda item: severity_rank(item.severity))
        reopened = existing.status not in OPEN_STATUSES and finding.status in OPEN_STATUSES
        kept[index] = replace(
            existing,
            severity=stronger.severity,
            tool=", ".join(sorted({*_tools(existing), finding.tool})),
            cwe=tuple(sorted({*existing.cwe, *finding.cwe})),
            status=finding.status if reopened else existing.status,
            remark=finding.remark if reopened else existing.remark,
        )
    return kept


def _tools(finding: Finding) -> set[str]:
    return set(finding.tool.split(", "))


RATING_TABLE: tuple[tuple[float, str, dict[str, int]], ...] = (
    # (rating, maximum severity allowed, at most N categories at a severity or worse)
    (5.5, "information", {}),
    (4.5, "medium", {"medium": 2}),
    (3.5, "high", {"high": 2}),
    (2.5, "critical", {"critical": 1, "high": 4}),
    (1.5, "critical", {"critical": 3}),
)
UNCATEGORISED = "(uncategorised)"


def rating(findings: Iterable[Finding]) -> float:
    """The security (or reliability) rating from the highest severity of open findings per
    category; findings without a category form one more category (SPEC §9.3.4)."""
    highest: dict[str, str] = {}
    for finding in findings:
        if finding.status not in OPEN_STATUSES:
            continue
        for category in finding.categories or (UNCATEGORISED,):
            current = highest.get(category, "information")
            if severity_rank(finding.severity) > severity_rank(current):
                highest[category] = finding.severity
            else:
                highest.setdefault(category, current)
    for points, ceiling, limits in RATING_TABLE:
        if any(severity_rank(level) > severity_rank(ceiling) for level in highest.values()):
            continue
        if all(_at_least(highest, level) <= count for level, count in limits.items()):
            return points
    return 0.5


def _at_least(highest: dict[str, str], level: str) -> int:
    floor = severity_rank(level)
    return sum(1 for value in highest.values() if severity_rank(value) >= floor)


def above(severity: str, objective: str) -> bool:
    """Whether a severity is above a maximum-severity objective; `none` allows nothing."""
    ceiling = SEVERITIES.index(objective) if objective in SEVERITIES else -1
    return SEVERITIES.index(severity) > ceiling
