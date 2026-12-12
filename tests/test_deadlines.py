"""Remediation deadlines of security findings (SPEC §9.3.5)."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest

from conftest import GitRepo, git, write
from spokeshave.cli import EXIT_OK, main
from spokeshave.config import ConfigError, load_config


def _commit_at(repo: Any, when: str, message: str = "change") -> None:
    environment = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    git(repo, "add", "-A")
    import subprocess  # noqa: PLC0415

    subprocess.run(
        [
            "git",
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
        cwd=repo,
        env=environment,
        check=True,
    )


def test_open_findings_are_due_after_their_remediation_period(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"README.md": "x\n"})
    write(
        repo, {"app.py": "import pickle\n\n\ndef load(blob):\n    return pickle." + "loads(blob)\n"}
    )
    _commit_at(repo, "2026-01-01T12:00:00Z")  # the unsafe line enters here
    write(repo, {"README.md": "y\n"})
    _commit_at(repo, "2026-03-01T12:00:00Z")  # HEAD: 59 days later

    assert main(["-C", str(repo), "ratings", "--format", "json"]) == EXIT_OK
    remediation = json.loads(capsys.readouterr().out)["security"]["remediation"]

    [overdue] = remediation["most_overdue"]
    assert (overdue["severity"], overdue["detected"]) == ("high", "2026-01-01")
    assert (overdue["due"], overdue["overdue_days"]) == ("2026-01-31", 29)
    assert remediation["past_deadline"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}

    assert main(["-C", str(repo), "ratings"]) == EXIT_OK
    assert "past the remediation deadline: 1 high" in capsys.readouterr().out


def test_uncommitted_findings_are_not_overdue(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"README.md": "x\n"})
    write(
        repo, {"app.py": "import pickle\n\n\ndef load(blob):\n    return pickle." + "loads(blob)\n"}
    )

    assert main(["-C", str(repo), "ratings", "--format", "json"]) == EXIT_OK
    remediation = json.loads(capsys.readouterr().out)["security"]["remediation"]

    assert remediation["most_overdue"] == []


@pytest.mark.parametrize("value", ["{ urgent = 3 }", "{ high = 0 }", '{ high = "soon" }'])
def test_sla_days_are_validated(git_repo: GitRepo, value: str) -> None:
    repo = git_repo({"spokeshave.toml": f"[security]\nsla_days = {value}\n"})

    with pytest.raises(ConfigError, match=r"security\.sla_days"):
        load_config(repo, environ={})


def test_mcp_security_findings_carry_their_due_date(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    repo = git_repo({"README.md": "x\n"})
    write(
        repo, {"app.py": "import pickle\n\n\ndef load(blob):\n    return pickle." + "loads(blob)\n"}
    )
    _commit_at(repo, "2026-01-01T12:00:00Z")
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "security_get_findings", "arguments": {}},
    }
    response = repository_server(repo).handle(request)
    assert response is not None
    [finding] = response["result"]["structuredContent"]["findings"]

    assert (finding["due"], finding["overdue_days"]) == ("2026-01-31", 0)
