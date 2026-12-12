"""Gitignore-style glob patterns for repository-relative paths."""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache

_TOKEN = re.compile(r"\*\*/|/\*\*|\*\*|\*|\?|\[[^\]]*\]|[^*?\[]+")


_WILDCARDS = {
    "**/": "(?:.*/)?",
    "/**": "(?:/.*)?",
    "**": ".*",
    "*": "[^/]*",
    "?": "[^/]",
}


def _translate(piece: str) -> str:
    if piece in _WILDCARDS:
        return _WILDCARDS[piece]
    if piece.startswith("["):
        return piece.replace("[!", "[^", 1)
    return re.escape(piece)


def _regex(pattern: str) -> str:
    anchored = "/" in pattern.rstrip("/")
    body = pattern.strip("/") if anchored else pattern.rstrip("/")
    regex = "".join(_translate(piece) for piece in _TOKEN.findall(body))
    prefix = "" if anchored else "(?:.*/)?"
    return f"^{prefix}{regex}"


@lru_cache(maxsize=1024)
def compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a gitignore-style glob.

    A pattern without a slash matches a file or directory name at any depth. A trailing slash
    matches everything below a directory. ``**`` matches any number of directories.
    """
    return re.compile(f"{_regex(pattern)}(?:/.*)?$")


@lru_cache(maxsize=1024)
def _compile_exact(pattern: str) -> re.Pattern[str]:
    return re.compile(f"{_regex(pattern)}$")


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    """Return whether a repository-relative POSIX path matches any of the patterns."""
    return any(compile_glob(pattern).match(path) for pattern in patterns)


def names_any(path: str, patterns: Iterable[str]) -> bool:
    """Return whether a path is itself what one of the patterns names, not something below it:
    `src/main` names `src/main` but not `src/main/java`."""
    return any(_compile_exact(pattern).match(path) for pattern in patterns)
