"""Duplication: literal clones of at least six lines of code (SPEC §9.1.3)."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

WINDOW = 6
MIN_MEANINGFUL_LINES = 3


@dataclass(frozen=True)
class CodeLines:
    """The comparable lines of one file: (line number, normalised text), imports removed."""

    path: str
    lines: tuple[tuple[int, str], ...]


@dataclass(frozen=True, order=True)
class CloneInstance:
    """One occurrence of a clone class: a run of duplicated lines in one file."""

    path: str
    start_line: int
    end_line: int
    loc: int


@dataclass(frozen=True)
class CloneClass:
    """Instances connected by sharing at least one duplicated window."""

    instances: tuple[CloneInstance, ...]
    redundant_loc: int
    window_hashes: tuple[str, ...]

    @property
    def occurrences(self) -> int:
        return len(self.instances)

    @property
    def loc(self) -> int:
        return max(instance.loc for instance in self.instances)

    @property
    def same_file(self) -> bool:
        return len({instance.path for instance in self.instances}) == 1


@dataclass
class DuplicationResult:
    """Clone classes and the redundant lines per file."""

    classes: list[CloneClass]
    redundant_lines: dict[str, set[int]] = field(default_factory=dict)
    duplicated_windows: frozenset[tuple[str, ...]] = frozenset()

    @property
    def redundant_loc(self) -> int:
        return sum(len(lines) for lines in self.redundant_lines.values())


def comparable_lines(
    path: str, text_lines: Sequence[str], code_lines: Iterable[int], import_prefixes: Sequence[str]
) -> CodeLines:
    """Normalise the code lines of a file: strip whitespace and drop import declarations.

    An import that opens a bracket it does not close (``import (``, ``import {``,
    ``from x import (``) is skipped up to and including the line that closes it.
    """
    selected = []
    closing: str | None = None
    for number in sorted(code_lines):
        if number > len(text_lines):
            continue
        text = text_lines[number - 1].strip()
        if closing is not None:
            closing = None if closing in text else closing
            continue
        if text.startswith(tuple(import_prefixes)):
            closing = _unclosed(text)
        elif text:
            selected.append((number, text))
    return CodeLines(path, tuple(selected))


_PAIRS = {"(": ")", "{": "}", "[": "]"}


def _unclosed(text: str) -> str | None:
    """The bracket an import line leaves open, if any."""
    for opening, closing in _PAIRS.items():
        if text.count(opening) > text.count(closing):
            return closing
    return None


@dataclass(frozen=True)
class _Occurrence:
    path: str
    index: int  # position of the window's first line in the file's comparable lines


def detect(files: Sequence[CodeLines]) -> DuplicationResult:
    """Find clone classes and redundant lines across files."""
    by_path = {file.path: file for file in files}
    occurrences = _duplicated_windows(files)
    redundant = _redundant_lines(by_path, occurrences)
    classes = _clone_classes(by_path, occurrences, redundant)
    return DuplicationResult(classes, redundant, frozenset(occurrences))


def _duplicated_windows(files: Sequence[CodeLines]) -> dict[tuple[str, ...], list[_Occurrence]]:
    windows: dict[tuple[str, ...], list[_Occurrence]] = defaultdict(list)
    for file in sorted(files, key=lambda item: item.path):
        texts = [text for _, text in file.lines]
        for index in range(len(texts) - WINDOW + 1):
            key = tuple(texts[index : index + WINDOW])
            if _is_meaningful(key) and not _overlaps_previous(windows[key], file.path, index):
                windows[key].append(_Occurrence(file.path, index))
    return {key: found for key, found in windows.items() if len(found) > 1}


def _is_meaningful(window: tuple[str, ...]) -> bool:
    return sum(any(char.isalnum() for char in line) for line in window) >= MIN_MEANINGFUL_LINES


def _overlaps_previous(found: list[_Occurrence], path: str, index: int) -> bool:
    return bool(found) and found[-1].path == path and index - found[-1].index < WINDOW


def _redundant_lines(
    by_path: dict[str, CodeLines], occurrences: dict[tuple[str, ...], list[_Occurrence]]
) -> dict[str, set[int]]:
    """Every occurrence of a duplicated window except the first is redundant."""
    redundant: dict[str, set[int]] = defaultdict(set)
    for found in occurrences.values():
        for occurrence in found[1:]:
            redundant[occurrence.path].update(_window_lines(by_path, occurrence))
    return dict(redundant)


def _window_lines(by_path: dict[str, CodeLines], occurrence: _Occurrence) -> list[int]:
    lines = by_path[occurrence.path].lines[occurrence.index : occurrence.index + WINDOW]
    return [number for number, _ in lines]


def _clone_classes(
    by_path: dict[str, CodeLines],
    occurrences: dict[tuple[str, ...], list[_Occurrence]],
    redundant: dict[str, set[int]],
) -> list[CloneClass]:
    runs = _runs(by_path, occurrences)
    groups = _connect(runs, occurrences)
    classes = [_clone_class(by_path, members, redundant) for members in groups]
    return sorted(classes, key=lambda clone: (-clone.redundant_loc, clone.instances[0].path))


@dataclass
class _Run:
    path: str
    first: int
    last: int
    keys: set[tuple[str, ...]] = field(default_factory=set)


def _runs(
    by_path: dict[str, CodeLines], occurrences: dict[tuple[str, ...], list[_Occurrence]]
) -> list[_Run]:
    """Maximal runs of comparable lines covered by duplicated windows, per file."""
    covered: dict[str, dict[int, set[tuple[str, ...]]]] = defaultdict(lambda: defaultdict(set))
    for key, found in occurrences.items():
        for occurrence in found:
            for index in range(occurrence.index, occurrence.index + WINDOW):
                covered[occurrence.path][index].add(key)
    return [run for path in sorted(covered) for run in _split_runs(path, covered[path])]


def _split_runs(path: str, positions: dict[int, set[tuple[str, ...]]]) -> list[_Run]:
    runs: list[_Run] = []
    for index in sorted(positions):
        if not runs or index != runs[-1].last + 1:
            runs.append(_Run(path, index, index))
        runs[-1].last = index
        runs[-1].keys.update(positions[index])
    return runs


def _connect(
    runs: list[_Run], occurrences: dict[tuple[str, ...], list[_Occurrence]]
) -> list[list[_Run]]:
    parent = list(range(len(runs)))

    def find(item: int) -> int:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    owners: dict[tuple[str, ...], int] = {}
    for number, run in enumerate(runs):
        for key in run.keys & occurrences.keys():
            if key in owners:
                parent[find(number)] = find(owners[key])
            else:
                owners[key] = number
    groups: dict[int, list[_Run]] = defaultdict(list)
    for number, run in enumerate(runs):
        groups[find(number)].append(run)
    return list(groups.values())


def _clone_class(
    by_path: dict[str, CodeLines], members: list[_Run], redundant: dict[str, set[int]]
) -> CloneClass:
    instances = tuple(sorted(_instance(by_path, run) for run in members))
    keys = set().union(*(run.keys for run in members))
    hashes = tuple(sorted(_hash(key) for key in keys))
    redundant_loc = sum(
        len(
            redundant.get(instance.path, set())
            & set(range(instance.start_line, instance.end_line + 1))
        )
        for instance in instances
    )
    return CloneClass(instances, redundant_loc, hashes)


def _instance(by_path: dict[str, CodeLines], run: _Run) -> CloneInstance:
    lines = by_path[run.path].lines[run.first : run.last + 1]
    return CloneInstance(run.path, lines[0][0], lines[-1][0], len(lines))


def window_hash(key: tuple[str, ...]) -> str:
    """A stable hash of a window's normalised lines."""
    return _hash(key)


def _hash(key: tuple[str, ...]) -> str:
    return hashlib.sha256("\n".join(key).encode("utf-8")).hexdigest()[:16]
