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
    reconcile,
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
        _decision(
            "ACCEPTED",
            evidence="a.py:3 kept on purpose for readability",
            timestamp="2026-12-11T10:00:00+00:00",
        ),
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
        [_finding()],
        [
            _decision(
                "ACCEPTED", evidence="a.py:1 the size is deliberate here", remark="kept on purpose"
            )
        ],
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


@pytest.mark.parametrize(
    "evidence",
    ["ok", "a.py:3", "kept on purpose for now", "a.py:3 fine"],
)
def test_evidence_needs_a_location_and_a_sentence(tmp_path: Path, evidence: str) -> None:
    with pytest.raises(TriageError, match="needs evidence"):
        record(tmp_path, _decision("ACCEPTED", evidence=evidence), "maintainability")


def test_security_decisions_other_than_false_positive_need_scores(tmp_path: Path) -> None:
    with pytest.raises(TriageError, match="need impact and exploitability"):
        record(tmp_path, _decision("RAW"), "security")


@pytest.mark.parametrize(
    "line",
    [
        '{"fingerprint": null, "rule": "r", "status": "RAW", "actor": "a", "timestamp": "t"}',
        '{"fingerprint": "f", "rule": "r", "status": "RAW", "actor": "a", "timestamp": 1}',
        '{"fingerprint": "f", "rule": "r", "status": "RAW", "actor": "a", "timestamp": "t",'
        ' "remark": 3}',
        "[" * 100_000,
    ],
)
def test_badly_typed_ledger_lines_are_skipped(tmp_path: Path, line: str) -> None:
    record(tmp_path, _decision("WILL_FIX"), "maintainability")
    with (tmp_path / ".spokeshave" / "triage.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    assert [decision.status for decision in read(tmp_path)] == ["WILL_FIX"]


def test_a_symlinked_ledger_is_neither_read_nor_written(tmp_path: Path) -> None:
    outside = tmp_path / "outside.jsonl"
    outside.write_text("", encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / ".spokeshave").mkdir(parents=True)
    try:
        (repo / ".spokeshave" / "triage.jsonl").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links are not available")

    with pytest.raises(TriageError, match="symbolic link"):
        record(repo, _decision("WILL_FIX"), "maintainability")
    assert outside.read_text(encoding="utf-8") == ""
    assert read(repo) == []


def test_findings_that_disappear_are_recorded_as_fixed_and_reopen_as_raw(tmp_path: Path) -> None:
    record(tmp_path, _decision("WILL_FIX"), "maintainability")

    fixed = reconcile(tmp_path, [], "spokeshave", ("maintainability",))
    again = reconcile(tmp_path, [], "spokeshave", ("maintainability",))

    assert [decision.status for decision in fixed] == ["FIXED"]
    assert again == []
    assert apply([_finding()], read(tmp_path))[0].status == "RAW"


def test_reconcile_leaves_models_that_were_not_analysed(tmp_path: Path) -> None:
    record(
        tmp_path,
        Decision(
            "sha256:9",
            "security/x",
            "WILL_FIX",
            "a",
            "2026-12-11T10:00:00+00:00",
            None,
            None,
            "LOW",
            "LOW",
        ),
        "security",
    )
    assert reconcile(tmp_path, [], "spokeshave", ("maintainability",)) == []


def test_reconcile_takes_rule_prefixes(tmp_path: Path) -> None:
    decision = Decision(
        "sha256:7", "architecture/cyclic-dependency", "WILL_FIX", "a", "2026-12-11T10:00:00+00:00"
    )
    record(tmp_path, decision, "architecture")
    fixed = reconcile(tmp_path, [], "spokeshave", ("architecture/cyclic-dependency",))
    assert [item.status for item in fixed] == ["FIXED"]
