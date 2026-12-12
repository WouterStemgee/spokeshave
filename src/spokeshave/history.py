"""Git history for the process properties of the architecture model (SPEC §9.2.5).

Author identities are reduced to opaque keys in memory and never written to any output.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from spokeshave import git

DAYS_PER_MONTH = 30.4375
_AUTHOR = "\x01"


@dataclass(frozen=True)
class Commit:
    """A non-merge commit: an opaque author key and the changed lines per file."""

    author: str
    files: dict[str, int]


def commits(repo: Path, months: int) -> list[Commit] | None:
    """Non-merge commits of the `months` before the committer date of `HEAD`, or ``None`` when
    the repository has no commits."""
    head = git.head(repo)
    if head is None:
        return None
    stamp = int(git.log(repo, "-1", "--format=%ct", head).strip())
    since = datetime.fromtimestamp(stamp, UTC) - timedelta(days=months * DAYS_PER_MONTH)
    output = git.log(
        repo,
        "--no-merges",
        "--no-renames",
        f"--since={since.isoformat()}",
        f"--format={_AUTHOR}%ae",
        "--numstat",
        head,
    )
    return parse(output)


def parse(output: str) -> list[Commit]:
    """Parse `git log --format=<marker>%ae --numstat` output."""
    result: list[Commit] = []
    author: str | None = None
    files: dict[str, int] = {}
    for line in output.splitlines():
        if line.startswith(_AUTHOR):
            if author is not None:
                result.append(Commit(author, files))
            author, files = _key(line[1:]), {}
            continue
        fields = line.split("\t", 2)
        if len(fields) == 3 and fields[0].isdigit() and fields[1].isdigit():  # noqa: PLR2004
            files[fields[2]] = files.get(fields[2], 0) + int(fields[0]) + int(fields[1])
    if author is not None:
        result.append(Commit(author, files))
    return result


def _key(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]
