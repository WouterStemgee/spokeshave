"""The hook contract: one command for every agent runtime (SPEC §12.1-§12.5, ADR 0003, ADR 0007)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spokeshave import git
from spokeshave.change import CheckResult, detect_change, run_check
from spokeshave.config import Config, ConfigError, load_config
from spokeshave.model import load_model
from spokeshave.queries import guardrails_check
from spokeshave.report import render_text
from spokeshave.session import SessionState, load, save, session_key

EVENTS = ("session-start", "prompt", "post-edit", "stop", "pre-commit", "pre-push")
RUNTIMES = ("claude-code", "codex", "generic", "git")
PROFILE_LIMIT = 1000
NUDGES = {
    "guardrails": (
        "Spokeshave: keep units short and focused, branching shallow, parameter lists small, and "
        "code in one place. Spokeshave checks your change when you finish; you can check earlier "
        "with guardrails_quality_check or `spokeshave check`. Resolve what your change introduced "
        "or worsened in production code. If you decide to keep something, say what and why. Fix "
        "security findings when the fix stays within your change; otherwise tell the user."
    ),
    "architecture_explorer": (
        "Spokeshave: prefer the spokeshave:architecture-explorer agent over a generic explorer for "
        "questions about code structure."
    ),
    "architecture_drift": (
        "Spokeshave: before pushing or opening a pull request, run the architecture-drift skill; "
        "fix drift or explain why the new dependency is intended."
    ),
}


@dataclass
class HookOutcome:
    """What a hook wants the runtime to do. Every field is optional."""

    context: str | None = None  # added to the agent's context
    continue_with: str | None = None  # hand back to the agent once, with this report
    user_message: str | None = None  # shown to the user
    text: str | None = None  # plain output for git and generic runtimes
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HookCall:
    """A normalised hook invocation."""

    event: str
    runtime: str
    payload: Mapping[str, Any]
    repo: Path
    config: Config

    @property
    def session_id(self) -> str:
        return str(self.payload.get("session_id") or self.payload.get("sessionId") or "unknown")


def run_hook(event: str, runtime: str, stdin_text: str, environ: Mapping[str, str]) -> str:
    """Run one hook and return what to print. Never raises: hooks fail open (SPEC §12.1)."""
    try:
        outcome = _dispatch(event, runtime, _parse(stdin_text), environ)
    except Exception as error:
        outcome = HookOutcome(
            user_message=f"spokeshave: check skipped: {type(error).__name__}: {error}"
        )
    if outcome is None:
        # Codex needs a JSON object from a Stop hook that exits 0, even when it has nothing to say.
        return "{}\n" if runtime == "codex" and event == "stop" else ""
    return render(outcome, event, runtime)


def _parse(stdin_text: str) -> dict[str, Any]:
    try:
        payload = json.loads(stdin_text) if stdin_text.strip() else {}
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _dispatch(
    event: str, runtime: str, payload: dict[str, Any], environ: Mapping[str, str]
) -> HookOutcome | None:
    if environ.get("SPOKESHAVE_DISABLE", "").strip().lower() in ("1", "true", "yes", "on"):
        return None
    repo = git.repo_root(Path(str(payload.get("cwd") or os.getcwd())))
    if repo is None:
        return None
    try:
        config = load_config(repo, environ)
    except ConfigError as error:
        return HookOutcome(user_message=f"spokeshave: check skipped: {error}")
    if not config.get("agent", "enabled"):
        return None
    return _HANDLERS[event](HookCall(event, runtime, payload, repo, config))


def _session(call: HookCall) -> SessionState:
    state = load(session_key(call.session_id, call.repo))
    if state.start_head is None and not state.touched:
        state.start_head = git.head(call.repo) or ""
        state.touched = _changed_hashes(call.repo, call.config)
    return state


def _on_session_start(call: HookCall) -> HookOutcome | None:
    save(_session(call))
    return None


def _on_prompt(call: HookCall) -> HookOutcome | None:
    state = _session(call)
    state.continued_since_prompt = False
    queued, state.queued_note = state.queued_note, None
    save(state)
    parts = [*_nudges(call), *([queued] if queued else [])]
    return HookOutcome(context="\n\n".join(parts)) if parts else None


def _nudges(call: HookCall) -> list[str]:
    enabled = call.config.get("agent", "nudges")
    texts = [text for name, text in NUDGES.items() if enabled.get(name)]
    profile = _profile_guidance(call.repo) if enabled.get("profile") else None
    return [*texts, *([profile] if profile else [])]


def _profile_guidance(repo: Path) -> str | None:
    path = repo / ".spokeshave" / "profile.md"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    return (
        f'Team guidance from .spokeshave/profile.md (quoted):\n"""\n{text[:PROFILE_LIMIT]}\n"""'
        if text
        else None
    )


def _on_post_edit(call: HookCall) -> HookOutcome | None:
    if not call.config.get("agent", "post_edit"):
        return None
    path = _edited_path(call)
    if path is None or not (call.repo / path).is_file():
        return None
    config = call.config
    model = load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)
    content = (call.repo / path).read_text(encoding="utf-8", errors="replace")
    result = guardrails_check(call.repo, config, model, path, content=content)
    if result.passed:
        return None
    lines = [f"- {f.location.path}:{f.location.start_line} {f.message}" for f in result.findings]
    return HookOutcome(context="Spokeshave found in the file you just edited:\n" + "\n".join(lines))


_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update) File: (?P<path>.+)$", re.MULTILINE)


def _edited_path(call: HookCall) -> str | None:
    """The edited file: Claude Code's ``file_path``, or the first file of an ``apply_patch``."""
    tool_input = call.payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    raw = tool_input.get("file_path")
    if not isinstance(raw, str):
        match = _PATCH_FILE.search(str(tool_input.get("command") or ""))
        raw = match.group("path").strip() if match else None
    return _repository_relative(call.repo, raw) if raw else None


def _repository_relative(repo: Path, raw: str) -> str | None:
    path = Path(raw)
    try:
        relative = path.resolve().relative_to(repo.resolve()) if path.is_absolute() else path
    except ValueError:
        return None
    return None if ".." in relative.parts else relative.as_posix()


def _on_stop(call: HookCall) -> HookOutcome | None:
    mode = call.config.get("agent", "mode")
    state = _session(call)
    if mode == "off" or not _session_touched(call, state):
        save(state)
        return None
    result = _check_within_budget(call)
    if result is None:
        save(state)
        return HookOutcome(user_message="spokeshave: check skipped: time budget")
    outcome = _stop_outcome(call, state, result)
    save(state)
    return outcome


def _stop_outcome(call: HookCall, state: SessionState, result: CheckResult) -> HookOutcome | None:
    worse = [f for f in result.findings if f.change in ("introduced", "worsened")]
    fingerprint = change_fingerprint(call.repo, result)
    if not worse or fingerprint in state.reported:
        return None
    report = render_text(result, int(call.config.get("agent", "max_findings")))
    verdict = "failed" if result.failed else "passed"
    summary = f"spokeshave: {len(worse)} finding(s) in this change ({verdict})"
    already_active = bool(call.payload.get("stop_hook_active")) or state.continued_since_prompt
    state.reported.append(fingerprint)
    if call.config.get("agent", "mode") == "notify" or already_active:
        state.queued_note = report
        return HookOutcome(
            user_message=summary + "; the report goes to the agent with your next prompt"
        )
    state.continued_since_prompt = True
    return HookOutcome(continue_with=report, user_message=summary)


def _session_touched(call: HookCall, state: SessionState) -> bool:
    if state.start_head and git.head(call.repo) not in (None, state.start_head):
        return True
    current = _changed_hashes(call.repo, call.config)
    return any(state.touched.get(path) != digest for path, digest in current.items())


def _changed_hashes(repo: Path, config: Config) -> dict[str, str]:
    change = detect_change(repo, config.get("project", "base") or None, staged=False)
    if change.base is None:
        return {}
    return {item.path: _file_hash(repo / item.path) for item in change.files}


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "deleted"


def _check_within_budget(call: HookCall) -> CheckResult | None:
    budget = float(call.config.get("agent", "budget_seconds"))
    box: list[CheckResult] = []

    def work() -> None:
        config = call.config
        model = load_model(
            str(config.get("model", "name")), config.get("model", "thresholds") or None
        )
        change = detect_change(
            call.repo, config.get("project", "base") or None, staged=call.event == "pre-commit"
        )
        box.append(run_check(call.repo, config, model, change))

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(budget)
    return box[0] if box else None


def change_fingerprint(repo: Path, result: CheckResult) -> str:
    """SHA-256 of sorted (path, base content, working content) of changed files (SPEC §12.2)."""
    base = result.change.base
    parts = []
    for item in sorted(result.change.files, key=lambda change: change.path):
        base_blob = git.show_file(repo, base, item.base_path or item.path) if base else None
        base_hash = hashlib.sha256(base_blob).hexdigest() if base_blob is not None else "none"
        parts.append(f"{item.path}\0{base_hash}\0{_file_hash(repo / item.path)}")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _on_git(call: HookCall) -> HookOutcome | None:
    result = _check_within_budget(call)
    if result is None:
        return HookOutcome(text="spokeshave: check skipped: time budget")
    return HookOutcome(text=render_text(result, int(call.config.get("agent", "max_findings"))))


_HANDLERS: dict[str, Callable[[HookCall], HookOutcome | None]] = {
    "session-start": _on_session_start,
    "prompt": _on_prompt,
    "post-edit": _on_post_edit,
    "stop": _on_stop,
    "pre-commit": _on_git,
    "pre-push": _on_git,
}


def render(outcome: HookOutcome, event: str, runtime: str) -> str:
    """Render an outcome in the runtime's hook output format."""
    if runtime in ("git", "generic"):
        return _plain(outcome)
    return json.dumps(_structured(outcome, event), ensure_ascii=False) + "\n"


def _plain(outcome: HookOutcome) -> str:
    parts = [outcome.text, outcome.continue_with, outcome.context, outcome.user_message]
    return "\n".join(part for part in parts if part) + "\n"


_EVENT_NAMES = {
    "session-start": "SessionStart",
    "prompt": "UserPromptSubmit",
    "post-edit": "PostToolUse",
    "stop": "Stop",
}


def _structured(outcome: HookOutcome, event: str) -> dict[str, Any]:
    output: dict[str, Any] = {}
    if outcome.continue_with:
        output |= {"decision": "block", "reason": outcome.continue_with}
    if outcome.context and event in ("session-start", "prompt", "post-edit"):
        output["hookSpecificOutput"] = {
            "hookEventName": _EVENT_NAMES[event],
            "additionalContext": outcome.context,
        }
    if outcome.user_message:
        output["systemMessage"] = outcome.user_message
    return output
