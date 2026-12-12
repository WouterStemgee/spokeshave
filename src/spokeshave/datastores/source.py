"""A source file with its comments blanked and its string literals collected (SPEC §9.2.3).

Entity declarations are found in the code with its comments blanked, so a commented-out
declaration declares nothing; SQL is found in string literals only. Both come from one walk over
the tree-sitter syntax tree of the file.
"""

from __future__ import annotations

from dataclasses import dataclass

from spokeshave.dependencies import SourceModule, javascript
from spokeshave.dependencies.syntax import line, parser, text

_GRAMMARS = {
    "python": "python",
    "java": "java",
    "kotlin": "kotlin",
    "csharp": "c_sharp",
    "go": "go",
    "rust": "rust",
    "php": "php",
    "ruby": "ruby",
}
_PREFIXES = "rRbBuUfF@$"


@dataclass(frozen=True)
class Literal:
    """A string literal: the line it starts on and its text without prefix and quotes."""

    line: int
    value: str


@dataclass(frozen=True)
class Source:
    """A module's text with comments replaced by spaces, and its string literals."""

    path: str
    language: str
    code: str
    literals: tuple[Literal, ...]


def grammar_of(module: SourceModule) -> str | None:
    if module.language in javascript.LANGUAGES:
        return javascript.grammar_for(module.path)
    return _GRAMMARS.get(module.language)


def read(module: SourceModule) -> Source:
    """Blank the comments of a module and collect its outermost string literals."""
    grammar = grammar_of(module)
    if grammar is None:
        return Source(module.path, module.language, module.text, ())
    data = module.text.encode("utf-8", "replace")
    blanked = bytearray(data)
    literals: list[Literal] = []
    nodes = [parser(grammar).parse(data).root_node]
    while nodes:
        node = nodes.pop()
        if "comment" in node.type:
            blanked[node.start_byte : node.end_byte] = _spaces(
                data[node.start_byte : node.end_byte]
            )
        elif "string" in node.type:
            literals.append(Literal(line(node), _value(text(node))))
        else:
            nodes.extend(node.children)
    literals.sort(key=lambda literal: literal.line)
    return Source(module.path, module.language, blanked.decode("utf-8", "replace"), tuple(literals))


def _spaces(data: bytes) -> bytes:
    return bytes(byte if byte == ord("\n") else ord(" ") for byte in data)


def _value(literal: str) -> str:
    return literal.lstrip(_PREFIXES).strip("'\"`")
