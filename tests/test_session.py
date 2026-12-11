"""Session state (SPEC §12.3)."""

from __future__ import annotations

import os
import time
from pathlib import Path

from spokeshave.session import MAX_AGE_SECONDS, SessionState, load, prune, save, session_key


def test_state_round_trips(tmp_path: Path) -> None:
    key = session_key("session-1", tmp_path)
    state = SessionState(key, start_head="abc", reported=["f1"], continued_since_prompt=True)
    save(state)
    assert load(key) == state


def test_unknown_or_corrupt_state_is_fresh(tmp_path: Path) -> None:
    assert load("missing") == SessionState("missing")


def test_keys_do_not_contain_the_session_id(tmp_path: Path) -> None:
    key = session_key("secret-session-id", tmp_path)
    assert "secret" not in key
    assert key != session_key("secret-session-id", tmp_path / "other")


def test_old_sessions_are_pruned(tmp_path: Path) -> None:
    old = tmp_path / "old.json"
    fresh = tmp_path / "fresh.json"
    old.write_text("{}", encoding="utf-8")
    fresh.write_text("{}", encoding="utf-8")
    past = time.time() - MAX_AGE_SECONDS - 60
    os.utime(old, (past, past))
    prune(tmp_path)
    assert not old.exists()
    assert fresh.exists()
