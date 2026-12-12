"""Unit extraction and lines of code, using Lizard as the reference extractor (ADR 0002)."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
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


def extract(path: str, text: str, reader_path: str | None = None) -> SourceFacts:
    """Extract units and code lines from a file's text. Never executes the code.

    ``reader_path`` picks the reference extractor's language reader by a representative file name
    when the real extension is one it does not know (for example ``.mts``).
    """
    recorder = _CodeLineRecorder()
    builder = _Builder(path)
    reader = (get_reader_for(reader_path or path) or CLikeReader)(builder)
    tokens = reader.generate_tokens(text)
    for processor in lizard.get_extensions([recorder]):
        tokens = processor(tokens, reader)
    for _ in reader(tokens, reader):
        pass
    lines = frozenset(recorder.lines - builder.uncounted)
    source = text.split("\n")
    style = Path(reader_path or path).suffix.lower()
    units = [
        _corrected(
            _unit(function, _qualified(function, source, style)), function, (source, style, lines)
        )
        for function in builder.fileinfo.function_list
    ]
    return SourceFacts(
        loc=len(lines), code_lines=lines, units=tuple(sorted(units, key=_unit_order))
    )


def _unit_order(unit: Unit) -> tuple[int, str]:
    return (unit.start_line, unit.name)


def _unit(function: Any, name: str) -> Unit:
    return Unit(
        name=name,
        start_line=int(function.start_line),
        end_line=int(function.end_line),
        loc=int(function.nloc),
        mccabe=int(function.cyclomatic_complexity),
        parameters=_parameter_count(list(function.parameters), int(function.parameter_count)),
    )


_PYTHON_CLASS = re.compile(r"^(?P<indent>[ \t]*)class\s+(?P<name>[A-Za-z_]\w*)")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")


def _qualified(function: Any, source: list[str], style: str) -> str:
    """The unit's name, qualified with its class or receiver type where Lizard leaves it out."""
    name = str(function.name)
    if style == ".py":
        owners = _python_owners(source, int(function.start_line))
        return ".".join([*owners, name]) if owners else name
    if style == ".go":
        receiver = _go_receiver(str(function.long_name))
        return f"{receiver}.{name}" if receiver else name
    return name


def _go_receiver(long_name: str) -> str | None:
    """The receiver type of a Go method from Lizard's long name, such as ``(r *Repo[T])Save``."""
    if not long_name.startswith("(") or ")" not in long_name:
        return None
    inner = re.sub(r"\[.*?\]", "", long_name[1 : long_name.index(")")])
    identifiers = _IDENTIFIER.findall(inner)
    return identifiers[-1] if identifiers else None


def _python_owners(source: list[str], start_line: int) -> list[str]:
    """The classes enclosing a Python ``def`` at ``start_line``, outermost first."""
    owners: list[str] = []
    limit = _indent(source[start_line - 1]) if start_line <= len(source) else 0
    for line in reversed(source[: start_line - 1]):
        if limit == 0:
            break
        if not line.strip() or _indent(line) >= limit or line.lstrip().startswith(("#", "@")):
            continue
        limit = _indent(line)
        match = _PYTHON_CLASS.match(line)
        if match:
            owners.insert(0, match.group("name"))
    return owners


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _corrected(unit: Unit, function: Any, context: tuple[list[str], str, frozenset[int]]) -> Unit:
    """Where Lizard deviates from SPEC §8, documented next to the fixtures:

    - PHP: a parameter with a default value swallows the next one (`$a, $b = 1` counts 1); the
      declared parameters are the `$variables` in the parameter list.
    - Scala: a method ends on the line of the next token, which belongs to the next definition
      or the enclosing type; it ends at its own closing brace (or, for an expression body, on the
      last code line before)."""
    source, style, code_lines = context
    if style == ".php":
        declared = len(re.findall(r"\$[A-Za-z_]\w*", " ".join(map(str, function.full_parameters))))
        return dataclasses.replace(unit, parameters=declared)
    if style == ".scala" and unit.end_line > unit.start_line:
        end = _scala_end(source, unit.start_line, unit.end_line, code_lines)
        loc = sum(1 for line in code_lines if unit.start_line <= line <= end)
        return dataclasses.replace(unit, end_line=end, loc=loc)
    return unit


def _scala_end(source: list[str], start: int, end: int, code_lines: frozenset[int]) -> int:
    """The line of the brace that closes a method's body, or the last code line before Lizard's
    end for a body without braces."""
    depth_round = 0
    for number in range(start, end):  # Lizard's end line holds the next definition's tokens
        line = _without_strings_and_comments(source[number - 1]) if number <= len(source) else ""
        for column, char in enumerate(line):
            if char in "([":
                depth_round += 1
            elif char in ")]":
                depth_round -= 1
            elif char == "{" and depth_round == 0:
                return _closing_brace(source, number, column) or end
    before = [line for line in code_lines if start <= line < end]
    return max(before, default=start)


def _closing_brace(source: list[str], line_number: int, column: int) -> int | None:
    depth = 0
    for number in range(line_number, len(source) + 1):
        line = _without_strings_and_comments(source[number - 1])
        for index, char in enumerate(line):
            if number == line_number and index < column:
                continue
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return number
    return None


_STRING_OR_COMMENT = re.compile(
    r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'|//.*$|/\*.*?\*/'
)


def _without_strings_and_comments(line: str) -> str:
    """A line with string literals and comments blanked out, so their braces do not count."""
    return _STRING_OR_COMMENT.sub(lambda match: " " * len(match.group(0)), line)


def _parameter_count(names: list[str], count: int) -> int:
    """Drop a leading receiver parameter (SPEC §8)."""
    if not names:
        return count
    first = names[0].replace("&", " ").replace("mut ", " ").strip()
    return count - 1 if first in _RECEIVERS else count
