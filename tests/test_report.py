"""Renderers (SPEC §15)."""

from __future__ import annotations

import json

from spokeshave.change import Change, CheckResult, Verdict
from spokeshave.findings import Finding, Location, Measure
from spokeshave.report import (
    ordered,
    render_github,
    render_junit,
    render_markdown,
    render_sarif,
    render_text,
)


def _finding(severity: str, path: str, line: int) -> Finding:
    return Finding(
        fingerprint=f"sha256:{path}{line}",
        rule="maintainability/unit-complexity",
        model="maintainability",
        prop="unit_complexity",
        severity=severity,
        location=Location(path, line, line + 5, "unit"),
        message="unit has 9 McCabe complexity; the guideline is at most 5.",
        risk="moderate",
        measure=Measure("mccabe", 9, 5, 4),
        change="worsened",
    )


def _result(findings: list[Finding], *, failed: bool) -> CheckResult:
    status = "worsened" if failed else "achieved"
    return CheckResult(
        change=Change("main", "abc", (), {}),
        model_label="spokeshave-2026 (uncalibrated)",
        findings=findings,
        unchanged=[],
        resolved=[],
        verdicts=[
            Verdict("maintainability", status, failed, "changed code 4.0 → 3.0, objective 3.5")
        ],
        ratings={
            "maintainability": {
                "system_at_base": 4.0,
                "changed_code_before": 4.0,
                "new_and_changed_code": 3.0,
            }
        },
    )


def test_ordering_is_by_severity_then_path_then_line() -> None:
    findings = [_finding("low", "b.py", 1), _finding("high", "z.py", 9), _finding("low", "a.py", 5)]
    assert [(f.severity, f.location.path) for f in ordered(findings)] == [
        ("high", "z.py"),
        ("low", "a.py"),
        ("low", "b.py"),
    ]


def test_text_report_limits_findings_and_explains_gaming() -> None:
    text = render_text(
        _result([_finding("low", f"f{index}.py", 1) for index in range(3)], failed=True), 2
    )
    assert text.startswith("spokeshave: failed.")
    assert "... and 1 more" in text
    assert "Fix the cause." in text


def test_markdown_report_has_the_spec_sections() -> None:
    markdown = render_markdown(_result([_finding("medium", "a.py", 3)], failed=True), 10)
    assert "## Spokeshave: ❌ failed" in markdown
    assert "### Failed checks" in markdown
    assert "| Maintainability | 4.0 | 4.0 | 3.0 |" in markdown


def test_sarif_is_valid_shape() -> None:
    document = json.loads(render_sarif([_finding("medium", "a.py", 3)]))
    run = document["runs"][0]
    assert document["version"] == "2.1.0"
    result = run["results"][0]
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
    assert result["partialFingerprints"]["spokeshave/v1"] == "sha256:a.py3"


def test_junit_marks_failed_models() -> None:
    assert "<failure" in render_junit(_result([], failed=True))
    assert "<failure" not in render_junit(_result([], failed=False))


def test_github_annotations_escape_workflow_command_characters() -> None:
    finding = _finding("high", "dir,with:odd%chars.py", 3)
    line = render_github([finding]).strip()
    assert line.startswith("::error file=dir%2Cwith%3Aodd%25chars.py,line=3,endLine=8,")
