"""The triage ledger (SPEC §10.4)."""

from __future__ import annotations

from pathlib import Path

import pytest

from spokeshave.findings import Finding, Location
from spokeshave.triage import (
    Decision,
    TriageError,
    apply,
    current,
    derived_severity,
    history,
    inline_acceptance,
    read,
    record,
)


def _decision(status: str, **extra: str) -> Decision:
    values = {
        "fingerprint": "sha256:1",
        "rule": "maintainability/unit-size",
        "actor": "Test <t@example.com>",
    }
    return Decision(
        status=status,
        timestamp=extra.pop("timestamp", "2026-12-11T10:00:00+00:00"),
        **values,
        **extra,
    )


def _finding(model: str = "maintainability") -> Finding:
    return Finding(
        "sha256:1",
        "maintainability/unit-size",
        model,
        "unit_size",
        "low",
        Location("a.py", 1, 20),
        "m",
    )


def test_recorded_decisions_are_read_back_in_order(tmp_path: Path) -> None:
    record(
        tmp_path, _decision("WILL_FIX", timestamp="2026-12-11T11:00:00+00:00"), "maintainability"
    )
    record(
        tmp_path,
        _decision("ACCEPTED", evidence="a.py:3 deliberate", timestamp="2026-12-11T10:00:00+00:00"),
        "maintainability",
    )

    decisions = read(tmp_path)

    assert [decision.status for decision in decisions] == ["ACCEPTED", "WILL_FIX"]
    assert current(decisions)["sha256:1"].status == "WILL_FIX"
    assert len(history(decisions, "sha256:1")) == 2


@pytest.mark.parametrize(
    ("decision", "model", "message"),
    [
        (_decision("FALSE_POSITIVE"), "maintainability", "not valid for maintainability"),
        (_decision("ACCEPTED"), "maintainability", "needs evidence"),
        (_decision("FIXED"), "security", "not valid for security"),
        (_decision("WILL_FIX"), "security", "need impact and exploitability"),
        (_decision("WILL_FIX", impact="HIGH"), "security", "set together"),
        (_decision("WILL_FIX", impact="HUGE", exploitability="LOW"), "security", "must be one of"),
        (_decision("WILL_FIX"), "open-source", "have no status"),
    ],
)
def test_invalid_decisions_are_rejected(
    tmp_path: Path, decision: Decision, model: str, message: str
) -> None:
    with pytest.raises(TriageError, match=message):
        record(tmp_path, decision, model)
    assert not (tmp_path / ".spokeshave" / "triage.jsonl").exists()


def test_false_positive_needs_no_scores(tmp_path: Path) -> None:
    record(tmp_path, _decision("FALSE_POSITIVE", evidence="a.py:9 input is validated"), "security")
    assert read(tmp_path)[0].status == "FALSE_POSITIVE"


@pytest.mark.parametrize(
    ("impact", "exploitability", "expected"),
    [
        ("LOW", "HIGH", "low"),
        ("MEDIUM", "MEDIUM", "medium"),
        ("HIGH", "HIGH", "critical"),
        ("CRITICAL", "HIGH", "critical"),
        ("INFORMATION", "CRITICAL", "information"),
    ],
)
def test_derived_severity(impact: str, exploitability: str, expected: str) -> None:
    assert derived_severity(impact, exploitability) == expected


def test_apply_sets_status_and_reopens_fixed_findings() -> None:
    accepted = apply(
        [_finding()], [_decision("ACCEPTED", evidence="a.py:1 ok", remark="kept on purpose")]
    )[0]
    assert (accepted.status, accepted.remark) == ("ACCEPTED", "kept on purpose")
    reopened = apply([_finding()], [_decision("FIXED")])[0]
    assert reopened.status == "RAW"


def test_apply_derives_security_severity_from_scores() -> None:
    finding = apply(
        [_finding("security")], [_decision("WILL_FIX", impact="HIGH", exploitability="HIGH")]
    )[0]
    assert finding.severity == "critical"


def test_malformed_ledger_lines_are_skipped(tmp_path: Path) -> None:
    ledger = tmp_path / ".spokeshave" / "triage.jsonl"
    ledger.parent.mkdir()
    ledger.write_text('not json\n{"unexpected": 1}\n', encoding="utf-8")
    assert read(tmp_path) == []


def test_inline_acceptance_needs_the_rule_and_a_reason() -> None:
    lines = (
        "# spokeshave: accept maintainability/unit-size -- generated table",
        "def big():",
        "    pass",
    )
    assert inline_acceptance(lines, 2, "maintainability/unit-size") == "generated table"
    assert inline_acceptance(lines, 2, "maintainability/unit-complexity") is None
    assert (
        inline_acceptance(
            ("# spokeshave: accept maintainability/unit-size", "def big():"),
            2,
            "maintainability/unit-size",
        )
        is None
    )
