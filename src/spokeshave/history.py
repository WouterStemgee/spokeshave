"""Git history for the process properties of the architecture model (SPEC §9.2.5).

Author identities (after `.mailmap`) are reduced to opaque keys in memory and never written to any
output. A shallow clone has no reliable history: its boundary commit appears to add every file, so
process properties are then `not measured`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from spokeshave import git

DAYS_PER_MONTH = 30.4375
_AUTHOR = "\x01"
_NUMSTAT_FIELDS = 3


@dataclass(frozen=True)
class Commit:
    """A non-merge commit: an opaque author key and the changed lines per file."""

    author: str
    files: dict[str, int]


def commits(repo: Path, months: int) -> list[Commit] | None:
    """Non-merge commits of the `months` before the committer date of `HEAD`, or ``None`` when
    the history cannot be measured (no commits, or a shallow clone)."""
    head = git.head(repo)
    if head is None or git.is_shallow(repo):
        return None
    stamp = int(git.log(repo, "-1", "--format=%ct", head).strip())
    since = datetime.fromtimestamp(stamp, UTC) - timedelta(days=months * DAYS_PER_MONTH)
    output = git.log(
        repo,
        "--no-merges",
        "-M",
        "-z",
        f"--since={since.isoformat()}",
        f"--format={_AUTHOR}%aE",
        "--numstat",
        head,
    )
    return parse(output)


def parse(output: str) -> list[Commit]:
    """Parse `git log -z -M --numstat --format=<marker>%aE` output. A moved file's lines count
    for its new path, and a pure move changes no lines."""
    result: list[Commit] = []
    author: str | None = None
    files: dict[str, int] = {}
    tokens = output.split("\0")
    index = 0
    while index < len(tokens):
        token = tokens[index].lstrip("\n")
        index += 1
        if token.startswith(_AUTHOR):
            if author is not None:
                result.append(Commit(author, files))
            author, files = _key(token[1:]), {}
            continue
        fields = token.split("\t", 2)
        if len(fields) != _NUMSTAT_FIELDS or not (fields[0].isdigit() and fields[1].isdigit()):
            continue  # an empty token or a binary file ("-\t-\t...")
        path = fields[2]
        if not path:  # a rename: the old and the new path follow
            path = tokens[index + 1] if index + 1 < len(tokens) else ""
            index += 2
        if path:
            files[path] = files.get(path, 0) + int(fields[0]) + int(fields[1])
    if author is not None:
        result.append(Commit(author, files))
    return result


def _key(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]
