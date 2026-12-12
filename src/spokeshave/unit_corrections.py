"""Corrections to the reference extractor where it deviates from SPEC §4 and §8, documented next
to the fixtures in `tests/fixtures/units/`:

- **PHP parameters.** Lizard merges a parameter with a default value into the next one and drops
  heredoc markers, so `$a, $b = 1` counts 1. The declared parameters are counted from the source:
  the top-level parts of the parameter list, with string literals and comments blanked.
- **Scala ends.** Lizard ends a method on the line of the next token, which belongs to the next
  definition or the enclosing type. A braced body (`= {` or procedure syntax) ends at its own
  closing brace; an expression body (`= if (c) {...} else {...}`, `= x match {...}`) on the last
  code line before the next definition. A nested method's lines leave the enclosing method's LOC,
  except the line it starts on.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from spokeshave.units import Unit

CORRECTED = (".php", ".scala")


@dataclass(frozen=True)
class Source:
    """A file as the corrections need it."""

    blanked: list[str]  # its lines, with string literals and comments blanked
    style: str  # the file suffix
    code_lines: frozenset[int]


def source(text: str, style: str, code_lines: frozenset[int]) -> Source:
    return Source(blanked(text, style).split("\n"), style, code_lines)


def corrected(units: list[Unit], file: Source) -> list[Unit]:
    """The units of a file with the corrections for its language."""
    if file.style == ".php":
        return [_php(unit, file) for unit in units]
    if file.style == ".scala":
        return _without_nested([_scala(unit, file) for unit in units], file.code_lines)
    return units


# -- PHP --------------------------------------------------------------------------------------

_SIGNATURE_LINES = 50
_PHP_SIGNATURE = re.compile(r"\b(?:function|fn)\b[^(;{]*\(", re.IGNORECASE)
_BRACKETS = {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}


def _php(unit: Unit, file: Source) -> Unit:
    text = "\n".join(file.blanked[unit.start_line - 1 : unit.start_line + _SIGNATURE_LINES])
    opening = _PHP_SIGNATURE.search(text)
    if opening is None:
        return unit
    parts = _segments(text, opening.end())
    return replace(unit, parameters=sum(1 for part in parts if part.strip()))


def _segments(text: str, position: int) -> list[str]:
    """The top-level comma-separated parts of a bracketed list that opens just before
    `position`."""
    depth = 1
    parts: list[str] = []
    current: list[str] = []
    for char in text[position:]:
        depth += _BRACKETS.get(char, 0)
        if depth == 0:
            break
        if char == "," and depth == 1:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


# -- Scala ------------------------------------------------------------------------------------

_DEPTH = {"(": 1, "[": 1, ")": -1, "]": -1}
Position = tuple[int, int, str]  # line, column, character


def _scala(unit: Unit, file: Source) -> Unit:
    if unit.end_line <= unit.start_line:
        return unit
    brace = _body_brace(file.blanked, unit.start_line, unit.end_line)
    end = _closing_line(file.blanked, brace) if brace else None
    if end is None:  # an expression body: up to the next definition
        end = max(
            (line for line in file.code_lines if unit.start_line <= line < unit.end_line),
            default=unit.start_line,
        )
    loc = sum(1 for line in file.code_lines if unit.start_line <= line <= end)
    return replace(unit, end_line=end, loc=loc)


def _body_brace(lines: list[str], start: int, limit: int) -> Position | None:
    """Where a braced body opens: the first `{` after the signature's `=`, or, without `=`, the
    signature's own `{` (procedure syntax). ``None`` for an expression body."""
    chars = list(_chars(lines, start, limit))
    index = _signature_end(chars)
    if index is not None and chars[index][2] == "=":
        index = next(
            (at for at in range(index + 1, len(chars)) if not chars[at][2].isspace()), None
        )
    if index is None or chars[index][2] != "{":
        return None
    return chars[index]


def _signature_end(chars: Sequence[Position]) -> int | None:
    """The index of the `=` or `{` that ends a definition's signature, outside brackets."""
    depth = 0
    for index, (_, _, char) in enumerate(chars):
        depth += _DEPTH.get(char, 0)
        if depth == 0 and (char == "{" or _assignment(chars, index)):
            return index
    return None


def _assignment(chars: Sequence[Position], index: int) -> bool:
    """An `=` that is neither part of `==`, `!=`, `<=`, `>=` nor of `=>`."""
    if chars[index][2] != "=":
        return False
    before = chars[index - 1][2] if index else " "
    after = chars[index + 1][2] if index + 1 < len(chars) else " "
    return before not in ("=", "!", "<", ">") and after not in ("=", ">")


def _closing_line(lines: list[str], opening: Position) -> int | None:
    """The line of the brace that closes the one at `opening`."""
    depth = 0
    for line, column, char in _chars(lines, opening[0], len(lines) + 1):
        if (line, column) < opening[:2]:
            continue
        depth += {"{": 1, "}": -1}.get(char, 0)
        if depth == 0:
            return line
    return None


def _chars(lines: list[str], start: int, limit: int) -> Iterator[Position]:
    """Every character of lines `start` up to (not including) `limit`, with a newline after each
    line."""
    for number in range(start, min(limit, len(lines) + 1)):
        for column, char in enumerate(lines[number - 1] + "\n"):
            yield number, column, char


def _without_nested(units: list[Unit], code_lines: frozenset[int]) -> list[Unit]:
    """Units whose LOC leaves out the lines of the units nested in them, except the line each
    nested unit starts on (SPEC §4)."""
    return [replace(unit, loc=len(_own_lines(unit, units, code_lines))) for unit in units]


def _own_lines(unit: Unit, units: list[Unit], code_lines: frozenset[int]) -> set[int]:
    lines = {line for line in code_lines if unit.start_line <= line <= unit.end_line}
    for inner in units:
        if unit.start_line < inner.start_line and inner.end_line <= unit.end_line:
            lines -= set(range(inner.start_line + 1, inner.end_line + 1))
    return lines


# -- string literals and comments -------------------------------------------------------------

_COMMON = r'"""|/\*|//|"|\'(?:\\.|[^\'\\\n])\'|\''
_LITERALS = {
    ".php": re.compile(r"#(?!\[)|" + _COMMON),  # `#[...]` is an attribute, not a comment
    ".scala": re.compile(_COMMON),
}
# PHP heredoc and nowdoc: `<<<EOT` or `<<<'EOT'` up to the line that closes it (PHP 7.3+ allows
# the closing label to be indented).
_HEREDOC = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_]\w*)\1[^\n]*\n.*?^[ \t]*\2\b", re.S | re.M)


def blanked(text: str, style: str) -> str:
    """`text` with string literals and comments replaced by spaces, keeping line breaks, so the
    braces, commas and `$` signs inside them do not count."""
    if style == ".php":
        text = _HEREDOC.sub(_spaces, text)
    pattern = _LITERALS.get(style, _LITERALS[".scala"])
    out: list[str] = []
    position = 0
    while (match := pattern.search(text, position)) is not None:
        out.append(text[position : match.start()])
        close = _literal_end(text, match, style)
        out.append(re.sub(r"[^\n]", " ", text[match.start() : close]))
        position = close
    out.append(text[position:])
    return "".join(out)


def _spaces(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def _line_end(text: str, position: int, style: str) -> int:
    newline = text.find("\n", position)
    return len(text) if newline < 0 else newline


def _triple_end(text: str, position: int, style: str) -> int:
    close = text.find('"""', position)
    return len(text) if close < 0 else close + 3


def _block_comment_end(text: str, position: int, style: str) -> int:
    """The end of a block comment; Scala's nest."""
    marks = _COMMENT_MARK if style == ".scala" else _COMMENT_CLOSE
    depth = 1
    while depth:
        found = marks.search(text, position)
        if found is None:
            return len(text)
        depth += 1 if found.group(0) == "/*" else -1
        position = found.end()
    return position


_COMMENT_MARK = re.compile(r"/\*|\*/")
_COMMENT_CLOSE = re.compile(r"\*/")
_ENDS: dict[str, Callable[[str, int, str], int]] = {
    "//": _line_end,
    "#": _line_end,
    "/*": _block_comment_end,
    '"""': _triple_end,
}


def _literal_end(text: str, match: re.Match[str], style: str) -> int:
    """Where the literal or comment that `match` opens ends (exclusive)."""
    opener = match.group(0)
    if opener in _ENDS:
        return _ENDS[opener](text, match.end(), style)
    if len(opener) > 1 or (opener == "'" and style == ".scala"):  # a character or symbol literal
        return match.end()
    return _quoted_end(text, match.end(), opener)


def _quoted_end(text: str, position: int, quote: str) -> int:
    """The end of a string opened by `quote`, honouring backslash escapes."""
    while position < len(text):
        char = text[position]
        position += 2 if char == "\\" else 1
        if char == quote:
            return position
    return len(text)
