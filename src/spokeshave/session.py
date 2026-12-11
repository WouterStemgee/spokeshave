"""Per-session state for agent hooks, kept outside the repository (SPEC §12.3)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from spokeshave.cache import state_dir

MAX_AGE_SECONDS = 7 * 24 * 60 * 60


@dataclass
class SessionState:
    """What one agent session has seen and been told."""

    key: str
    start_head: str | None = None
    reported: list[str] = field(default_factory=list)
    continued_since_prompt: bool = False
    queued_note: str | None = None
    touched: dict[str, str] = field(default_factory=dict)


def _directory() -> Path:
    return state_dir() / "sessions"


def session_key(session_id: str, repo: Path) -> str:
    """A stable key for a session in one repository; never stores the raw session ID."""
    return hashlib.sha256(f"{session_id}\0{repo}".encode()).hexdigest()[:32]


def load(key: str) -> SessionState:
    """Load a session's state, or a fresh one; a corrupt file counts as fresh."""
    path = _directory() / f"{key}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return SessionState(**data)
    except (OSError, ValueError, TypeError):
        return SessionState(key)


def save(state: SessionState) -> None:
    """Write a session's state atomically and prune old sessions."""
    directory = _directory()
    try:
        directory.mkdir(parents=True, exist_ok=True)
        temporary = directory / f"{state.key}.{os.getpid()}.tmp"
        temporary.write_text(json.dumps(asdict(state), sort_keys=True), encoding="utf-8")
        temporary.replace(directory / f"{state.key}.json")
        prune(directory)
    except OSError:
        return  # state is an optimisation; losing it only repeats a report


def prune(directory: Path, now: float | None = None) -> None:
    """Delete session files not touched for seven days."""
    limit = (time.time() if now is None else now) - MAX_AGE_SECONDS
    for path in directory.glob("*.json"):
        try:
            if path.stat().st_mtime < limit:
                path.unlink()
        except OSError:
            continue
