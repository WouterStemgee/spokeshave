"""Read-only git plumbing. Spokeshave never fetches, checks out or writes git state."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_BASE_CANDIDATES = ("origin/main", "origin/master", "main", "master")
_BATCH_HEADER_FIELDS = 3  # "<object id> <type> <size>"
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


class GitError(RuntimeError):
    """A git command failed."""


@dataclass(frozen=True)
class FileChange:
    """A file that differs between the base revision and the working side of a change."""

    status: str  # "added", "modified", "deleted" or "renamed"
    path: str
    base_path: str | None


def _git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {' '.join(args)}: {message}")
    return result.stdout


def _text(repo: Path, *args: str) -> str:
    return _git(repo, *args).decode("utf-8", "replace")


def repo_root(path: Path) -> Path | None:
    """Return the root of the git working tree containing ``path``, or ``None``."""
    try:
        return Path(_text(path, "rev-parse", "--show-toplevel").strip())
    except (GitError, OSError):
        return None


def rev_exists(repo: Path, rev: str) -> bool:
    """Return whether ``rev`` names a commit."""
    try:
        _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    except GitError:
        return False
    return True


def head(repo: Path) -> str | None:
    """Return the commit id of ``HEAD``, or ``None`` in a repository without commits."""
    return _commit_of(repo, "HEAD")


def _commit_of(repo: Path, rev: str) -> str | None:
    if not rev_exists(repo, rev):
        return None
    return _text(repo, "rev-parse", f"{rev}^{{commit}}").strip()


def default_remote_branch(repo: Path) -> str | None:
    """Return the remote default branch from ``refs/remotes/origin/HEAD``, if set."""
    try:
        ref = _text(repo, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD").strip()
    except GitError:
        return None
    return ref or None


def resolve_base_ref(repo: Path, configured: str | None) -> str | None:
    """Resolve the base branch: explicit, then origin/HEAD, then the usual names (SPEC §7.1)."""
    candidates = [configured] if configured else []
    remote_default = default_remote_branch(repo)
    candidates += [remote_default] if remote_default else []
    candidates += list(_BASE_CANDIDATES)
    return next((ref for ref in candidates if rev_exists(repo, ref)), None)


def merge_base(repo: Path, ref: str) -> str | None:
    """Return the merge base of ``HEAD`` and ``ref``, or ``None`` if there is none."""
    if head(repo) is None:
        return None
    try:
        return _text(repo, "merge-base", "HEAD", ref).strip() or None
    except GitError:
        return None


def list_files(repo: Path) -> list[str]:
    """Return tracked and untracked, non-ignored files, sorted."""
    output = _text(repo, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    return sorted({path for path in output.split("\0") if path})


def list_tree(repo: Path, rev: str) -> list[str]:
    """Return the files in a commit's tree, sorted."""
    output = _text(repo, "ls-tree", "-r", "-z", "--name-only", rev)
    return sorted(path for path in output.split("\0") if path)


def show_file(repo: Path, rev: str, path: str) -> bytes | None:
    """Return the content of ``path`` at ``rev``, or ``None`` if it does not exist there."""
    try:
        return _git(repo, "show", f"{rev}:{path}")
    except GitError:
        return None


def read_blobs(repo: Path, rev: str, paths: list[str]) -> dict[str, bytes]:
    """Read many files of one revision with a single ``git cat-file --batch`` process."""
    if not paths:
        return {}
    request = "".join(f"{rev}:{path}\n" for path in paths).encode()
    result = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        input=request,
        capture_output=True,
        check=True,
    )
    return _parse_batch(result.stdout, paths)


def _parse_batch(output: bytes, paths: list[str]) -> dict[str, bytes]:
    blobs: dict[str, bytes] = {}
    offset = 0
    for path in paths:
        header_end = output.index(b"\n", offset)
        header = output[offset:header_end].split()
        offset = header_end + 1
        if len(header) < _BATCH_HEADER_FIELDS or header[1] != b"blob":
            continue
        size = int(header[2])
        blobs[path] = output[offset : offset + size]
        offset += size + 1
    return blobs


def changed_files(repo: Path, base: str, *, staged: bool) -> list[FileChange]:
    """List files that differ between ``base`` and the working tree (or the index)."""
    args = ["diff", "--name-status", "-z", "-M50%", "--no-ext-diff"]
    args += ["--cached", base] if staged else [base]
    changes = _parse_name_status(_text(repo, *args))
    if not staged:
        untracked = _text(repo, "ls-files", "--others", "--exclude-standard", "-z")
        changes += [FileChange("added", path, None) for path in untracked.split("\0") if path]
    return sorted(changes, key=lambda change: change.path)


def _parse_name_status(output: str) -> list[FileChange]:
    fields = [field for field in output.split("\0") if field]
    changes: list[FileChange] = []
    index = 0
    while index < len(fields):
        code = fields[index][0]
        if code == "R":
            changes.append(FileChange("renamed", fields[index + 2], fields[index + 1]))
            index += 3
            continue
        status = {"A": "added", "D": "deleted"}.get(code, "modified")
        base_path = None if status == "added" else fields[index + 1]
        changes.append(FileChange(status, fields[index + 1], base_path))
        index += 2
    return changes


def changed_lines(repo: Path, base: str, change: FileChange, *, staged: bool) -> set[int]:
    """Return the added or modified line numbers of a changed file on the working side."""
    if change.status == "added" and change.base_path is None:
        return set()  # the caller treats every line of a new file as changed
    args = ["diff", "-U0", "--no-ext-diff", "-M50%"]
    args += ["--cached", base] if staged else [base]
    paths = [change.base_path, change.path] if change.base_path else [change.path]
    diff = _text(repo, *args, "--", *paths)
    return _hunk_lines(diff)


def _hunk_lines(diff: str) -> set[int]:
    lines: set[int] = set()
    for match in _HUNK.finditer(diff):
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        # A pure deletion ("+start,0") removed lines after line ``start``: mark both neighbours.
        lines.update(range(start, start + count) if count else (start, start + 1))
    return lines


def index_content(repo: Path, path: str) -> bytes | None:
    """Return the staged content of ``path``."""
    try:
        return _git(repo, "show", f":{path}")
    except GitError:
        return None
