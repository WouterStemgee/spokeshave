"""Hook contract (SPEC §12.1-§12.5)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, write
from spokeshave import hooks
from spokeshave.hooks import run_hook

COMPLEX = (
    "def complicated(a, b, c, d, e):\n"
    "    if a and b or c:\n        return 1\n"
    "    if d:\n        return 2\n"
    "    for i in range(e):\n        if i:\n            return i\n"
    "    return 0\n"
)


def _hook(
    event: str,
    repo: Path,
    runtime: str = "claude-code",
    environ: dict[str, str] | None = None,
    **payload: Any,
) -> dict[str, Any]:
    body = {"session_id": "s1", "cwd": str(repo), **payload}
    output = run_hook(event, runtime, json.dumps(body), environ or {})
    parsed: dict[str, Any] = json.loads(output) if output.strip() else {}
    return parsed


@pytest.fixture
def repo(git_repo: GitRepo) -> Path:
    path = git_repo({"app.py": "def ok():\n    return 1\n"})
    _hook("session-start", path)
    return path


def test_prompt_adds_the_guardrails_nudge(repo: Path) -> None:
    output = _hook("prompt", repo)
    context = output["hookSpecificOutput"]["additionalContext"]
    assert output["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert "guardrails_quality_check" in context
    assert "architecture-drift" not in context


def test_profile_guidance_is_quoted_in_the_nudge(repo: Path) -> None:
    write(repo, {".spokeshave/profile.md": "Never touch generated/."})
    assert (
        "Never touch generated/."
        in _hook("prompt", repo)["hookSpecificOutput"]["additionalContext"]
    )


def test_disabled_or_outside_a_repository_is_silent(repo: Path, tmp_path: Path) -> None:
    assert _hook("prompt", repo, environ={"SPOKESHAVE_DISABLE": "1"}) == {}
    outside = tmp_path / "plain"
    outside.mkdir()
    assert _hook("prompt", outside) == {}


def test_stop_without_changes_is_silent(repo: Path) -> None:
    assert _hook("stop", repo) == {}


def test_stop_hands_findings_back_once(repo: Path) -> None:
    write(repo, {"app.py": COMPLEX})

    first = _hook("stop", repo, stop_hook_active=False)
    again = _hook("stop", repo, stop_hook_active=False)

    assert first["decision"] == "block"
    assert "complicated" in first["reason"]
    assert "Fix the cause." in first["reason"]
    assert "systemMessage" in first
    assert again == {}


def test_after_continuing_further_findings_wait_for_the_next_prompt(repo: Path) -> None:
    write(repo, {"app.py": COMPLEX})
    assert _hook("stop", repo)["decision"] == "block"
    write(repo, {"app.py": COMPLEX.replace("return 0", "return -1")})

    second = _hook("stop", repo, stop_hook_active=True)
    nudge = _hook("prompt", repo)["hookSpecificOutput"]["additionalContext"]

    assert "decision" not in second
    assert "next prompt" in second["systemMessage"]
    assert "complicated" in nudge


def test_notify_mode_never_continues(repo: Path) -> None:
    write(repo, {"app.py": COMPLEX, "spokeshave.toml": '[agent]\nmode = "notify"\n'})
    output = _hook("stop", repo)
    assert "decision" not in output
    assert "complicated" in _hook("prompt", repo)["hookSpecificOutput"]["additionalContext"]


def test_changes_from_before_the_session_are_not_judged(git_repo: GitRepo) -> None:
    path = git_repo({"app.py": "def ok():\n    return 1\n"})
    write(path, {"app.py": COMPLEX})
    _hook("session-start", path)  # the session starts with the change already present
    assert _hook("stop", path) == {}


def test_post_edit_reports_the_edited_file_when_enabled(repo: Path) -> None:
    write(repo, {"spokeshave.toml": "[agent]\npost_edit = true\n", "app.py": COMPLEX})
    output = _hook(
        "post-edit", repo, tool_name="Edit", tool_input={"file_path": str(repo / "app.py")}
    )
    assert output["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert "complicated" in output["hookSpecificOutput"]["additionalContext"]


def test_post_edit_is_off_by_default(repo: Path) -> None:
    write(repo, {"app.py": COMPLEX})
    assert _hook("post-edit", repo, tool_input={"file_path": "app.py"}) == {}


def test_invalid_configuration_fails_open(repo: Path) -> None:
    write(repo, {"spokeshave.toml": "[agent]\nnonsense = 1\n"})
    output = _hook("prompt", repo)
    assert output["systemMessage"].startswith("spokeshave: check skipped:")


def test_internal_errors_fail_open(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(call: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setitem(hooks._HANDLERS, "prompt", explode)
    assert "boom" in _hook("prompt", repo)["systemMessage"]


def test_git_pre_commit_prints_a_text_report(repo: Path) -> None:
    write(repo, {"app.py": COMPLEX})
    output = run_hook("pre-commit", "git", json.dumps({"cwd": str(repo)}), {})
    assert output.startswith("spokeshave:")


def test_malformed_payload_is_treated_as_empty(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo)
    output = run_hook("prompt", "claude-code", "not json", {})
    assert "additionalContext" in json.loads(output)["hookSpecificOutput"]
