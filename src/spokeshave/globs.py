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


@lru_cache(maxsize=1024)
def compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a gitignore-style glob.

    A pattern without a slash matches a file or directory name at any depth. A trailing slash
    matches everything below a directory. ``**`` matches any number of directories.
    """
    anchored = "/" in pattern.rstrip("/")
    body = pattern.strip("/") if anchored else pattern.rstrip("/")
    regex = "".join(_translate(piece) for piece in _TOKEN.findall(body))
    prefix = "" if anchored else "(?:.*/)?"
    return re.compile(f"^{prefix}{regex}(?:/.*)?$")


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    """Return whether a repository-relative POSIX path matches any of the patterns."""
    return any(compile_glob(pattern).match(path) for pattern in patterns)
