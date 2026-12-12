"""Read-only git plumbing. Spokeshave never fetches, checks out or writes repository state."""

from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

_BASE_CANDIDATES = ("origin/main", "origin/master", "main", "master")
_BATCH_HEADER_FIELDS = 3  # "<object id> <type> <size>"
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
# Diffs must look the same whatever the user's git configuration says.
_DIFF_OPTIONS = ("--no-color", "--no-ext-diff", "--no-textconv", "-M50%")
_GLOBAL_OPTIONS = ("--literal-pathspecs", "-c", "core.quotePath=false", "-c", "color.ui=never")


class PartialCloneError(RuntimeError):
    """A partial clone that git could only read by downloading objects. Not a `GitError`, so no
    caller takes it for a missing revision."""


class GitError(RuntimeError):
    """A git command failed."""


class BaseRefError(ValueError):
    """The base branch named on the command line or in configuration does not exist."""


@dataclass(frozen=True)
class FileChange:
    """A file that differs between the base revision and the working side of a change."""

    status: str  # "added", "modified", "deleted" or "renamed"
    path: str
    base_path: str | None


@dataclass(frozen=True)
class Diff:
    """How to diff the working side against the base: the index, a commit (`head`) or the
    working tree, and the environment for git."""

    staged: bool
    env: Mapping[str, str] = field(default_factory=dict)
    head: str | None = None

    def target(self, base: str) -> list[str]:
        """The revision arguments of `git diff` for this side."""
        if self.head is not None:
            return [base, self.head]
        return ["--cached", base] if self.staged else [base]


# Git never fetches missing objects of a partial clone on Spokeshave's behalf: reading a revision
# stays local (SPEC §16.2). A git without the switch refuses to run in a partial clone.
OFFLINE = {"GIT_NO_LAZY_FETCH": "1"}


def _git(
    repo: Path, *args: str, env: Mapping[str, str] | None = None, stdin: bytes | None = None
) -> bytes:
    _refuse_lazy_fetch(str(repo))
    environment = {**os.environ, **OFFLINE, **(env or {})}
    result = subprocess.run(
        ["git", *_GLOBAL_OPTIONS, "-C", str(repo), *args],
        capture_output=True,
        check=False,
        env=environment,
        input=stdin,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {' '.join(args)}: {message}")
    return result.stdout


def _text(repo: Path, *args: str, env: Mapping[str, str] | None = None) -> str:
    return _git(repo, *args, env=env).decode("utf-8", "replace")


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


def committed_at(repo: Path, rev: str = "HEAD") -> str | None:
    """The committer date of a revision in ISO 8601, or ``None`` without commits."""
    if not rev_exists(repo, rev):
        return None
    return _text(repo, "log", "-1", "--format=%cI", rev).strip() or None


def root_commit(repo: Path, rev: str = "HEAD") -> str | None:
    """The first root commit of a revision's history (the oldest commit without parents, by
    hash order when there are several): it identifies the repository across clones."""
    if not rev_exists(repo, rev):
        return None
    roots = _text(repo, "rev-list", "--max-parents=0", rev).split()
    return min(roots) if roots else None


def line_times(repo: Path, path: str, lines: list[int]) -> dict[int, int]:
    """The committer time (Unix seconds) of the commit that last changed each line of a working
    tree file; uncommitted lines get the current time. Lines git cannot blame are left out."""
    wanted = sorted({line for line in lines if line > 0})
    if not wanted:
        return {}
    ranges = [argument for line in wanted for argument in ("-L", f"{line},{line}")]
    try:
        output = _text(repo, "blame", "--porcelain", *ranges, "--", path)
    except (GitError, OSError):
        return {}
    times: dict[int, int] = {}
    commits: dict[str, int] = {}
    current: tuple[str, int] | None = None
    for line in output.splitlines():
        header = _BLAME_HEADER.match(line)
        if header:
            current = (header.group(1), int(header.group(2)))
            if current[0] in commits:
                times[current[1]] = commits[current[0]]
        elif line.startswith("committer-time ") and current is not None:
            commits[current[0]] = int(line.split()[1])
            times[current[1]] = commits[current[0]]
    return times


_BLAME_HEADER = re.compile(r"^([0-9a-f]{40}) \d+ (\d+)")


@cache
def _refuse_lazy_fetch(repo: str) -> None:
    """In a partial clone, a git that cannot switch lazy fetching off would download missing
    objects to read them: refuse instead."""
    if _is_partial(repo) and not _can_stay_offline():
        raise PartialCloneError(
            "this is a partial clone, and this git cannot read it without downloading missing "
            "objects (git --no-lazy-fetch is not supported); upgrade git, or analyse a full clone"
        )


def _is_partial(repo: str) -> bool:
    """A partial clone: a promisor remote, `extensions.partialClone`, or promisor packs."""
    config = subprocess.run(
        [
            "git",
            "-C",
            repo,
            "config",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.promisor)$",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in config.stdout.splitlines():
        key, _, value = line.partition(" ")
        if key.endswith(".promisor") and value.strip().lower() in ("true", "yes", "on", "1"):
            return True
        if key == "extensions.partialclone" and value.strip():
            return True
    common = subprocess.run(
        ["git", "-C", repo, "rev-parse", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    packs = (Path(repo) / common / "objects" / "pack") if common else None
    return packs is not None and packs.is_dir() and any(packs.glob("*.promisor"))


@cache
def _can_stay_offline() -> bool:
    """Whether git supports switching lazy fetching off (`--no-lazy-fetch`, `GIT_NO_LAZY_FETCH`)."""
    probe = subprocess.run(["git", "--no-lazy-fetch", "version"], capture_output=True, check=False)
    return probe.returncode == 0


def is_ignored(repo: Path, path: str) -> bool:
    """Whether git ignores an untracked path (tracked files are never ignored). `check-ignore`
    takes plain paths, so it runs without the global `--literal-pathspecs`."""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "check-ignore", "-q", "--", path],
            capture_output=True,
            check=False,
            env={**os.environ, **OFFLINE},
        )
    except OSError:
        return False
    return result.returncode == 0


def head(repo: Path) -> str | None:
    """Return the commit id of ``HEAD``, or ``None`` in a repository without commits."""
    if not rev_exists(repo, "HEAD"):
        return None
    return _text(repo, "rev-parse", "HEAD^{commit}").strip()


def default_remote_branch(repo: Path) -> str | None:
    """Return the remote default branch from ``refs/remotes/origin/HEAD``, if set."""
    try:
        ref = _text(repo, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD").strip()
    except GitError:
        return None
    return ref or None


def resolve(repo: Path, rev: str) -> str:
    """The commit a revision names; raises ``GitError`` when it names none."""
    return _text(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").strip()


def resolve_base_ref(repo: Path, configured: str | None) -> str | None:
    """Resolve the base branch (SPEC §7.1). An explicit base that does not exist is an error."""
    if configured:
        if not rev_exists(repo, configured):
            raise BaseRefError(f"base branch not found: {configured}")
        return configured
    remote_default = default_remote_branch(repo)
    candidates = ([remote_default] if remote_default else []) + list(_BASE_CANDIDATES)
    return next((ref for ref in candidates if rev_exists(repo, ref)), None)


def has_uncommitted_changes(repo: Path) -> bool:
    """Whether the working tree or the index differ from `HEAD`, untracked files included;
    Spokeshave's own `.spokeshave/` folder (snapshots, reports) does not count."""
    lines = _text(repo, "status", "--porcelain", "--untracked-files=normal").splitlines()
    return any(line.strip() and not _own_output(line) for line in lines)


def _own_output(line: str) -> bool:
    """Spokeshave's own output: untracked files under `.spokeshave/`, and its snapshots. The
    committed triage ledger and manual findings do count: they change what a snapshot says."""
    path = line[3:]
    return (line.startswith("??") and path.startswith(".spokeshave/")) or path.startswith(
        ".spokeshave/snapshots/"
    )


def is_shallow(repo: Path) -> bool:
    """Whether the repository is a shallow clone."""
    return _text(repo, "rev-parse", "--is-shallow-repository").strip() == "true"


def log(repo: Path, *args: str) -> str:
    """The output of `git log` with the given arguments."""
    return _text(repo, "log", *args)


def empty_tree(repo: Path) -> str:
    """The id of the empty tree in this repository's hash algorithm."""
    return _git(repo, "hash-object", "-t", "tree", "--stdin", stdin=b"").decode().strip()


def merge_base(repo: Path, ref: str, tip: str = "HEAD") -> str | None:
    """Return the merge base of ``tip`` (default ``HEAD``) and ``ref``, or ``None``."""
    if head(repo) is None:
        return None
    try:
        return _text(repo, "merge-base", tip, ref).strip() or None
    except GitError:
        return None


def list_files(repo: Path, *, staged: bool = False) -> list[str]:
    """Return tracked and untracked, non-ignored files (only the index when ``staged``)."""
    args = ["ls-files", "--cached", "-z"]
    if not staged:
        args[2:2] = ["--others", "--exclude-standard"]
    return sorted({path for path in _text(repo, *args).split("\0") if path})


def _untracked(repo: Path) -> list[str]:
    output = _text(repo, "ls-files", "--others", "--exclude-standard", "-z")
    return [path for path in output.split("\0") if path]


def list_tree(repo: Path, rev: str) -> dict[str, int]:
    """Return the files (blobs) in a commit's tree with their sizes; submodules are left out."""
    sizes = {}
    for entry in _text(repo, "ls-tree", "-r", "-l", "-z", rev).split("\0"):
        info, _, path = entry.partition("\t")
        fields = info.split()
        if path and fields[1] == "blob":
            sizes[path] = int(fields[3])
    return dict(sorted(sizes.items()))


def show_file(repo: Path, rev: str, path: str) -> bytes | None:
    """Return the content of ``path`` at ``rev`` (``""`` for the index), or ``None``."""
    try:
        return _git(repo, "cat-file", "blob", f"{rev}:{path}")
    except GitError:
        return None


def index_content(repo: Path, path: str) -> bytes | None:
    """Return the staged content of ``path``."""
    return show_file(repo, "", path)


def read_blobs(repo: Path, rev: str, paths: list[str]) -> dict[str, bytes]:
    """Read many files of one revision with a single ``git cat-file --batch`` process."""
    simple = [path for path in paths if "\n" not in path]
    blobs = _parse_batch(_batch(repo, rev, simple), simple) if simple else {}
    for path in paths:
        if "\n" in path and (content := show_file(repo, rev, path)) is not None:
            blobs[path] = content
    return blobs


def _batch(repo: Path, rev: str, paths: list[str]) -> bytes:
    request = "".join(f"{rev}:{path}\n" for path in paths).encode()
    return _git(repo, "cat-file", "--batch", stdin=request)


def _parse_batch(output: bytes, paths: list[str]) -> dict[str, bytes]:
    blobs: dict[str, bytes] = {}
    offset = 0
    for path in paths:
        header_end = output.index(b"\n", offset)
        header = output[offset:header_end].split()
        offset = header_end + 1
        if len(header) != _BATCH_HEADER_FIELDS:
            continue  # "<name> missing" or "<name> ambiguous": no payload follows
        size = int(header[2])
        if header[1] == b"blob":
            blobs[path] = output[offset : offset + size]
        offset += size + 1
    return blobs


@contextmanager
def diff_session(repo: Path, *, staged: bool) -> Iterator[Diff]:
    """Prepare diffs of the working side against a base.

    For the working tree, untracked files are added to a temporary copy of the index as
    intent-to-add entries, so git detects renames to them and reports them as added. The
    repository's own index is never touched.
    """
    untracked = [] if staged else _untracked(repo)
    if not untracked:
        yield Diff(staged=staged)
        return
    directory = Path(tempfile.mkdtemp(prefix="spokeshave-index-"))
    _TEMPORARY.add(directory)
    try:
        yield Diff(staged=False, env=_intent_index(repo, directory, untracked))
    finally:
        shutil.rmtree(directory, ignore_errors=True)
        _TEMPORARY.discard(directory)


# Temporary index copies still in use when the process exits, for example by a check that ran
# out of its time budget in a hook (SPEC §12.1), are removed at exit.
_TEMPORARY: set[Path] = set()


@atexit.register
def _remove_temporary() -> None:
    for directory in list(_TEMPORARY):
        shutil.rmtree(directory, ignore_errors=True)


def _intent_index(repo: Path, directory: Path, untracked: list[str]) -> dict[str, str]:
    index = directory / "index"
    git_path = _text(repo, "rev-parse", "--path-format=absolute", "--git-path", "index").strip()
    if Path(git_path).is_file():
        shutil.copyfile(git_path, index)
    env = {"GIT_INDEX_FILE": str(index)}
    _git(repo, "add", "--intent-to-add", "--", *untracked, env=env)
    return env


def changed_files(repo: Path, base: str, diff: Diff) -> list[FileChange]:
    """List files that differ between ``base`` and the working tree (or the index)."""
    args = ["diff", "--name-status", "-z", *_DIFF_OPTIONS, *diff.target(base)]
    changes = _parse_name_status(_text(repo, *args, env=diff.env))
    return sorted(changes, key=lambda change: change.path)


def _parse_name_status(output: str) -> list[FileChange]:
    fields = [field for field in output.split("\0") if field]
    changes: list[FileChange] = []
    index = 0
    while index < len(fields):
        code = fields[index][0]
        if code in ("R", "C"):
            base_path = fields[index + 1] if code == "R" else None
            changes.append(
                FileChange("renamed" if base_path else "added", fields[index + 2], base_path)
            )
            index += 3
            continue
        status = {"A": "added", "D": "deleted"}.get(code, "modified")
        base_path = None if status == "added" else fields[index + 1]
        changes.append(FileChange(status, fields[index + 1], base_path))
        index += 2
    return changes


def changed_lines(repo: Path, base: str, change: FileChange, diff: Diff) -> set[int]:
    """The added or modified lines of a changed file, and the neighbours of deleted lines."""
    args = ["diff", "-U0", "--inter-hunk-context=0", *_DIFF_OPTIONS, *diff.target(base)]
    paths = [change.base_path, change.path] if change.base_path else [change.path]
    return _hunk_lines(_text(repo, *args, "--", *paths, env=diff.env))


def _hunk_lines(diff: str) -> set[int]:
    lines: set[int] = set()
    for match in _HUNK.finditer(diff):
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        # A pure deletion ("+start,0") removed lines after line ``start``: mark both neighbours.
        lines.update(range(start, start + count) if count else (start, start + 1))
    return lines


def author_identity(repo: Path) -> str:
    """The configured git author as ``Name <email>``."""
    ident = _text(repo, "var", "GIT_AUTHOR_IDENT").strip()
    name_and_email, _, _ = ident.rpartition(">")
    return f"{name_and_email}>" if name_and_email else ident
