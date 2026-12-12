"""Manual findings, finding activity and grouping, ratings per component or technology, and
author identities on request (SPEC §9.2.5, §9.3.1, §9.3.5, §12.4, §16.7)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, commit, git, write
from spokeshave.cli import EXIT_OK, EXIT_USAGE, main

APP = (
    "import sqlite3\n\n\n"
    "def find(db, name):\n"
    '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n'
    "    return db.execute(query)\n"
)


def _identify(repo: Path) -> None:
    git(repo, "config", "user.name", "Reviewer")
    git(repo, "config", "user.email", "reviewer@example.com")


def _findings(repo: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> Any:
    capsys.readouterr()
    assert main(["-C", str(repo), "findings", "--format", "json", *extra]) == EXIT_OK
    return json.loads(capsys.readouterr().out)


def _add(repo: Path, *extra: str) -> int:
    arguments = ["-C", str(repo), "findings", "add", "--model", "security", "--path", "app.py"]
    return main([*arguments, *extra])


def test_a_manual_finding_is_listed_and_follows_its_line(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app.py": APP})
    _identify(repo)

    status = _add(
        repo,
        "--line",
        "5",
        "--title",
        "SQL built from the name parameter",
        "--impact",
        "high",
        "--exploitability",
        "HIGH",
        "--cwe",
        "89",
        "--remark",
        "reached from the public search form",
    )
    assert status == EXIT_OK
    [manual] = [item for item in _findings(repo, capsys) if item["rule"] == "security/manual"]
    (repo / "app.py").write_text("# a comment\n" + APP, encoding="utf-8")
    [moved] = [item for item in _findings(repo, capsys) if item["rule"] == "security/manual"]

    assert (manual["status"], manual["severity"], manual["source"]["tool"]) == (
        "REFINED",
        "critical",
        "manual",
    )
    assert manual["classification"]["cwe"] == ["CWE-89"]
    assert manual["activity"] == "new"
    assert (moved["fingerprint"], moved["location"]["start_line"]) == (manual["fingerprint"], 6)
    assert json.loads((repo / ".spokeshave/findings.jsonl").read_text())["actor"].startswith(
        "Reviewer"
    )


@pytest.mark.parametrize(
    "extra",
    [
        ("--line", "99", "--title", "x", "--impact", "LOW", "--exploitability", "LOW"),
        ("--line", "1", "--title", " ", "--impact", "LOW", "--exploitability", "LOW"),
    ],
)
def test_a_manual_finding_needs_real_lines_and_a_title(
    git_repo: GitRepo, extra: tuple[str, ...]
) -> None:
    repo = git_repo({"app.py": APP})
    _identify(repo)

    assert _add(repo, *extra) == EXIT_USAGE
    assert not (repo / ".spokeshave/findings.jsonl").exists()


def test_a_manual_finding_stays_inside_the_repository(git_repo: GitRepo, tmp_path: Path) -> None:
    repo = git_repo({"app.py": APP})
    _identify(repo)
    (tmp_path / "outside.py").write_text("secret = 1\n", encoding="utf-8")
    arguments = ["--line", "1", "--title", "x", "--impact", "LOW", "--exploitability", "LOW"]

    command = ["-C", str(repo), "findings", "add", "--model", "security"]
    status = main([*command, "--path", "../outside.py", *arguments])

    assert status == EXIT_USAGE


def test_findings_group_by_severity_cwe_and_activity(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app.py": APP})
    _identify(repo)
    _add(repo, "--line", "5", "--title", "t", "--impact", "LOW", "--exploitability", "LOW")
    [manual] = [item for item in _findings(repo, capsys) if item["rule"] == "security/manual"]
    ledger = repo / ".spokeshave/triage.jsonl"
    fixed = {
        "fingerprint": manual["fingerprint"],
        "rule": "security/manual",
        "status": "FIXED",
        "actor": "Reviewer",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }
    with ledger.open("a", encoding="utf-8") as handle:  # fixed once; it is back now
        handle.write(json.dumps(fixed) + "\n")
    reopened = {**fixed, "status": "RAW", "timestamp": "2026-01-02T00:00:00+00:00"}
    with ledger.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(reopened) + "\n")

    by_severity = _findings(repo, capsys, "--model", "security", "--group-by", "severity")
    by_activity = _findings(repo, capsys, "--model", "security", "--group-by", "activity")
    by_cwe = _findings(repo, capsys, "--model", "security", "--group-by", "cwe")

    severities = [group["key"] for group in by_severity["groups"]]
    assert severities == sorted(
        severities, key=("critical", "high", "medium", "low", "information").index
    )
    assert {group["key"] for group in by_activity["groups"]} >= {"recurring"}
    assert all(
        group["key"].startswith("CWE-") or group["key"] == "none" for group in by_cwe["groups"]
    )
    assert sum(group["count"] for group in by_severity["groups"]) == len(
        _findings(repo, capsys, "--model", "security")
    )


def test_group_by_is_not_for_sarif(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": APP})

    status = main(["-C", str(repo), "findings", "--group-by", "tool", "--format", "sarif"])

    assert status == EXIT_USAGE


def test_ratings_of_one_component_or_technology(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(
        {
            "src/api/routes.py": "def get():\n    return 1\n",
            "src/db/store.py": "def load():\n    return 2\n",
            "spokeshave.toml": '[project]\nsource_roots = ["src"]\n',
        }
    )

    assert main(["-C", str(repo), "ratings", "--component", "src/api", "--format", "json"]) == 0
    component = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "ratings", "--technology", "python"]) == 0
    technology = capsys.readouterr().out

    assert component["component"] == "src/api"
    assert component["maintainability"] is not None
    assert technology.startswith("technology python: maintainability")
    assert main(["-C", str(repo), "ratings", "--component", "nowhere"]) == EXIT_USAGE


def test_authors_appear_only_on_request(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(
        {
            "src/api/routes.py": "from db.store import load\n\n\ndef get():\n    return load()\n",
            "src/db/store.py": "def load():\n    return 2\n",
            "spokeshave.toml": '[project]\nsource_roots = ["src"]\n',
        }
    )
    write(repo, {"src/db/store.py": "def load():\n    return 3\n"})
    commit(repo, "tweak")
    arguments = ["-C", str(repo), "architecture", "worst", "--format", "json"]

    assert main(arguments) == EXIT_OK
    hidden = capsys.readouterr().out
    assert main([*arguments, "--show-authors"]) == EXIT_OK
    shown = json.loads(capsys.readouterr().out)

    assert "test@example.com" not in hidden
    assert "authors" not in hidden
    authors = [author for item in shown["components"] for author in item["authors"]]
    assert {author["author"] for author in authors} == {"Test <test@example.com>"}
    assert all(0 < author["share"] <= 100 for author in authors)
