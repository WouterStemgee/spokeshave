"""Shared fixtures: an isolated environment and throwaway git repositories."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

GitRepo = Callable[[dict[str, str]], Path]


def _no_network(method: str, url: str, body: bytes | None) -> None:
    """Tests never reach the network: they pass their own fetch function."""
    raise AssertionError(f"a test tried to reach the network: {method} {url}")


@pytest.fixture(autouse=True)
def isolated_environment(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep caches and state out of the user's home and ignore their configuration."""
    monkeypatch.setenv("SPOKESHAVE_CACHE_DIR", str(tmp_path_factory.mktemp("cache")))
    monkeypatch.setenv("SPOKESHAVE_STATE_DIR", str(tmp_path_factory.mktemp("state")))
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setattr("spokeshave.network._urllib_fetch", _no_network)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def git(repo: Path, *args: str) -> str:
    """Run git in a test repository and return its output."""
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )
    return result.stdout


def write(repo: Path, files: dict[str, str]) -> None:
    """Write files relative to the repository root."""
    for path, content in files.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def commit(repo: Path, message: str = "change") -> str:
    """Stage everything and commit it."""
    git(repo, "add", "-A")
    git(
        repo,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-q",
        "-m",
        message,
    )
    return git(repo, "rev-parse", "HEAD").strip()


@pytest.fixture
def git_repo(tmp_path: Path) -> GitRepo:
    """Create a repository on branch ``main`` whose first commit holds the given files."""

    def create(files: dict[str, str]) -> Path:
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        write(repo, files)
        commit(repo, "base")
        return repo

    return create
