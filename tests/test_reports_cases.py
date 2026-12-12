"""Reports, snapshots and delta quality: cases from the review of milestone M6 (SPEC §9.1.11,
§9.3.5, §9.6, §16)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, commit, git, write
from spokeshave import git as git_module
from spokeshave.cli import EXIT_OK, EXIT_USAGE, main
from spokeshave.delta import FileDelta
from spokeshave.reports import _activity, _cell, _change, _value, overview
from spokeshave.snapshots import MAX_SNAPSHOT_BYTES, SnapshotError, read, time_to_resolve
from spokeshave.triage import Decision

APP = "def run(x):\n    return x + 1\n"


def _stored(revision: str, **extra: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "repository": "repo",
        "repository_id": "root",
        "revision": revision,
        "committed_at": "2026-06-01T08:00:00+00:00",
        "ratings": {"maintainability": 3.0},
        "objectives": {},
        "findings": {},
        **extra,
    }


def test_git_never_fetches_missing_objects(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[dict[str, str]] = []
    real = subprocess.run

    def spy(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("env"):
            seen.append(kwargs["env"])
        return real(*args, **kwargs)

    git(tmp_path, "init", "-q")
    monkeypatch.setattr(subprocess, "run", spy)
    git_module.head(tmp_path)

    assert seen
    assert all(env.get("GIT_NO_LAZY_FETCH") == "1" for env in seen)


@pytest.mark.parametrize(
    ("key", "value"), [("remote.origin.promisor", "true"), ("extensions.partialClone", "origin")]
)
def test_a_git_that_cannot_stay_offline_refuses_a_partial_clone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, key: str, value: str
) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", key, value)
    monkeypatch.setattr(git_module, "_can_stay_offline", lambda: False)
    git_module._refuse_lazy_fetch.cache_clear()

    with pytest.raises(git_module.PartialCloneError, match="partial clone"):
        git_module.head(tmp_path)
    git_module._refuse_lazy_fetch.cache_clear()


def test_snapshots_must_be_regular_bounded_valid_files(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_stored("a")), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(good)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_SNAPSHOT_BYTES + 1))
    cases = {
        "missing": {k: v for k, v in _stored("a").items() if k != "revision"},
        "ratings": {**_stored("a"), "ratings": [1]},
        "nan": None,
        "deep": None,
    }
    for name, data in cases.items():
        text = json.dumps(data) if data is not None else ""
        if name == "nan":
            text = json.dumps(_stored("a")).replace("3.0", "NaN")
        if name == "deep":
            text = "[" * 200_000 + "]" * 200_000
        (tmp_path / f"{name}.json").write_text(text, encoding="utf-8")
    infinite = json.dumps(_stored("a")).replace("3.0", "1e999")
    (tmp_path / "infinite.json").write_text(infinite, encoding="utf-8")

    assert read(good)["revision"] == "a"
    for name in ("link", "big", "missing", "ratings", "nan", "deep", "infinite"):
        with pytest.raises(SnapshotError):
            read(tmp_path / f"{name}.json")


def test_report_of_given_snapshots_uses_them_alone(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    repo = git_repo({"app.py": APP})
    folder = tmp_path / "other"
    folder.mkdir()
    (folder / "a.json").write_text(json.dumps(_stored("a" * 40)), encoding="utf-8")
    (folder / "notes.json").write_text('{"not": "a snapshot"}', encoding="utf-8")

    assert main(["-C", str(repo), "report", "--format", "markdown", str(folder)]) == EXIT_OK
    captured = capsys.readouterr()

    assert "1 snapshot(s)" in captured.out
    assert "skipped" in captured.err  # the file that is not a snapshot


@pytest.mark.parametrize(
    "arguments",
    [["report", "--overview"], ["snapshot", "--output", "missing/x.json"]],
)
def test_usage_errors_exit_2(git_repo: GitRepo, arguments: list[str]) -> None:
    repo = git_repo({"app.py": APP})

    assert main(["-C", str(repo), *arguments]) == EXIT_USAGE


def test_a_malformed_snapshot_is_a_usage_error(git_repo: GitRepo, tmp_path: Path) -> None:
    repo = git_repo({"app.py": APP})
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**_stored("a"), "ratings": [1]}), encoding="utf-8")

    assert main(["-C", str(repo), "report", str(bad)]) == EXIT_USAGE


def test_a_snapshot_with_a_date_in_its_metadata_is_written(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app.py": APP, "spokeshave.toml": "[project.metadata]\nsince = 2024-01-01\n"})

    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    path = Path(capsys.readouterr().out.strip().removeprefix("wrote "))

    assert read(path)["metadata"] == {"since": "2024-01-01"}
    assert not [item for item in path.parent.iterdir() if item.name.endswith(".tmp")]


def test_own_snapshots_are_not_uncommitted_changes(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app.py": APP})
    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    write(repo, {"app.py": APP + "\n"})
    commit(repo, "next")
    capsys.readouterr()

    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    path = Path(capsys.readouterr().out.strip().removeprefix("wrote "))

    assert read(path)["uncommitted_changes"] is False


def test_a_shallow_clone_records_no_identity_or_activity(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    origin = git_repo({"app.py": APP})
    write(origin, {"app.py": APP + "\n"})
    commit(origin, "second")
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{origin}", str(clone)], check=True
    )

    assert main(["-C", str(clone), "snapshot"]) == EXIT_OK
    data = read(Path(capsys.readouterr().out.strip().removeprefix("wrote ")))

    assert (data["repository_id"], data["activity"]) == (None, None)


def test_bad_ledger_timestamps_are_skipped() -> None:
    def decision(status: str, timestamp: str) -> Decision:
        return Decision("f", "security/x", status, "me", timestamp)

    decisions = [
        decision("WILL_FIX", "2026-01-01T00:00:00+00:00"),
        decision("FIXED", "later"),
        decision("FIXED", "2026-01-05T00:00:00"),  # no zone: UTC
    ]

    assert time_to_resolve(decisions) == {"security": 4.0}


def test_recurring_means_open_again_after_being_resolved() -> None:
    snapshots = [
        _stored("a", open_findings={"security": ["f1", "f2"]}),
        _stored("b", open_findings={"security": ["f2"]}),
        _stored("c", open_findings={"security": ["f1", "f2"]}),
    ]

    rows = _activity(snapshots, "security")

    # columns: revision, model, new, recurring, still open, resolved
    assert rows == [("b", "security", "0", "0", "1", "1"), ("c", "security", "0", "1", "1", "0")]


def test_risk_change_counts_a_side_without_code_as_the_best_rating() -> None:
    grown = FileDelta("src/pkg/__init__.py", "modified", None, 0, 103, None, 2.0)

    assert grown.risk_change == pytest.approx(103 * (2.0 - 5.5))


def test_ratings_show_and_change_as_displayed() -> None:
    before, after = _stored("a"), _stored("b")
    before["ratings"]["maintainability"] = 2.8119
    after["ratings"]["maintainability"] = 2.7898

    assert _change(before, after, "maintainability") == "-0.1"
    assert _value(None) == "not measured"
    assert _value(2.8119) == "2.8"


def test_markdown_breaks_lines_and_email_autolinks() -> None:
    separator = chr(0x2028)
    text = _cell(f"mail admin@attacker.example\r# Injected heading{separator}x")

    assert "\r" not in text
    assert separator not in text
    assert "@" not in text


def test_the_overview_shows_metadata_and_counts_reliability() -> None:
    first = _stored(
        "a",
        metadata={"team": "payments"},
        findings={"reliability": {"RAW": {"high": 2}}, "open-source": {"null": {"critical": 1}}},
    )
    second = {**_stored("b"), "repository": "other", "repository_id": "other"}

    tables = {table.title: table for table in overview({"repo": [first], "other": [second]}).tables}

    rows = {row[0]: row for row in tables["Repositories"].rows}
    assert rows["repo"][1] == "team: payments"
    assert rows["repo"][-1] == "3"


def test_nested_values_of_the_wrong_shape_are_refused(tmp_path: Path) -> None:
    cases: list[dict[str, Any]] = [
        {"objectives": {"maintainability": "x"}},
        {"ratings": {"maintainability": 3.0, "architecture": [1]}},
        {"ratings": {"maintainability": 10**400}},
        {"ratings": {"properties": {"unit_size": "x"}}},
        {"ratings": {"properties": {"unit_size": {"rating": "4"}}}},
        {"open_findings": {"security": 3}},
        {"dependencies": [1]},
        {"findings": {"security": {"RAW": {"high": "2"}}}},
    ]
    for number, change in enumerate(cases):
        path = tmp_path / f"{number}.json"
        path.write_text(json.dumps({**_stored("a"), **change}), encoding="utf-8")
        with pytest.raises(SnapshotError):
            read(path)


def test_a_shallow_snapshot_joins_its_repository() -> None:
    from spokeshave.reports import by_repository  # noqa: PLC0415

    full = _stored("a", repository_id="root")
    shallow = {**_stored("b"), "repository_id": None}

    assert list(by_repository([full, shallow])) == ["repo"]


def test_an_emptied_file_has_a_risk_change() -> None:
    emptied = FileDelta("src/emptied.py", "modified", None, 103, 0, 2.0, None)

    assert emptied.risk_change == pytest.approx(103 * (5.5 - 2.0))


def test_the_overview_moves_on_truncated_ratings() -> None:
    before = _stored("a")
    after = {**_stored("b"), "committed_at": "2026-06-02T08:00:00+00:00"}
    before["ratings"] = {"maintainability": 2.8119}
    after["ratings"] = {"maintainability": 2.7898}

    tables = {table.title: table for table in overview({"repo": [before, after]}).tables}

    assert tables["Improving and declining"].rows == [("repo", "declining", "-0.1")]


def test_an_edited_ledger_is_an_uncommitted_change(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": APP, ".spokeshave/triage.jsonl": ""})
    (repo / ".spokeshave" / "triage.jsonl").write_text('{"x": 1}\n', encoding="utf-8")
    (repo / ".spokeshave" / "snapshots").mkdir()
    (repo / ".spokeshave" / "snapshots" / "a.json").write_text("{}", encoding="utf-8")

    assert git_module.has_uncommitted_changes(repo)


def test_a_markdown_subtitle_cannot_open_a_block() -> None:
    from spokeshave.reports import _line  # noqa: PLC0415

    assert _line("# Owned at abc") == "\\# Owned at abc"
    assert _line("1. item") == "1\\. item"
    assert _line("    code") == "code"


def test_a_snapshot_named_on_the_command_line_may_be_a_link(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    repo = git_repo({"app.py": APP})
    real = tmp_path / "abc.json"
    real.write_text(json.dumps(_stored("a" * 40)), encoding="utf-8")
    latest = tmp_path / "latest.json"
    latest.symlink_to(real)

    assert main(["-C", str(repo), "report", "--format", "markdown", str(latest)]) == EXIT_OK
    assert "1 snapshot(s)" in capsys.readouterr().out
