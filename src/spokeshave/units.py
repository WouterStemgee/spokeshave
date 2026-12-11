"""Unit extraction and lines of code, using Lizard as the reference extractor (ADR 0002)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import lizard
from lizard_languages import CLikeReader, get_reader_for

_RECEIVERS = frozenset({"self", "cls", "this"})


@dataclass(frozen=True)
class Unit:
    """A function, method or constructor with its metrics (SPEC §4, §8)."""

    name: str
    start_line: int
    end_line: int
    loc: int
    mccabe: int
    parameters: int


@dataclass(frozen=True)
class SourceFacts:
    """Everything the maintainability model needs from one source file."""

    loc: int
    code_lines: frozenset[int]
    units: tuple[Unit, ...]


class _CodeLineRecorder:
    """A Lizard extension that records which lines carry code tokens.

    It runs after Lizard's own comment, preprocessor and line counters, so the lines it records
    are exactly the lines Lizard counts as lines of code.
    """

    def __init__(self) -> None:
        self.lines: set[int] = set()

    def __call__(self, tokens: Iterator[str], reader: Any) -> Iterator[str]:
        for token in tokens:
            if token != "\n" and not token.isspace():
                last = int(reader.context.current_line)
                self.lines.update(range(last - token.count("\n"), last + 1))
            yield token


class _Builder(lizard.FileInfoBuilder):  # type: ignore[misc] # Lizard has no type stubs
    """Lizard's file builder, also remembering lines Lizard takes back out of its line count.

    Lizard decides that some tokens are not code only after counting them (for example Python
    docstrings and standalone triple-quoted strings) and then subtracts their lines.
    """

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.uncounted: set[int] = set()

    def add_nloc(self, count: int) -> None:
        if count < 0:
            last = int(self.current_line)
            self.uncounted.update(range(last + count + 1, last + 1))
        super().add_nloc(count)


def extract(path: str, text: str) -> SourceFacts:
    """Extract units and code lines from a file's text. Never executes the code."""
    recorder = _CodeLineRecorder()
    builder = _Builder(path)
    reader = (get_reader_for(path) or CLikeReader)(builder)
    tokens = reader.generate_tokens(text)
    for processor in lizard.get_extensions([recorder]):
        tokens = processor(tokens, reader)
    for _ in reader(tokens, reader):
        pass
    lines = frozenset(recorder.lines - builder.uncounted)
    functions = builder.fileinfo.function_list
    units = tuple(sorted((_unit(function) for function in functions), key=_unit_order))
    return SourceFacts(loc=len(lines), code_lines=lines, units=units)


def _unit_order(unit: Unit) -> tuple[int, str]:
    return (unit.start_line, unit.name)


def _unit(function: Any) -> Unit:
    return Unit(
        name=str(function.name),
        start_line=int(function.start_line),
        end_line=int(function.end_line),
        loc=int(function.nloc),
        mccabe=int(function.cyclomatic_complexity),
        parameters=_parameter_count(list(function.parameters), int(function.parameter_count)),
    )


def _parameter_count(names: list[str], count: int) -> int:
    """Drop a leading receiver parameter (SPEC §8)."""
    if not names:
        return count
    first = names[0].replace("&", " ").replace("mut ", " ").strip()
    return count - 1 if first in _RECEIVERS else count
