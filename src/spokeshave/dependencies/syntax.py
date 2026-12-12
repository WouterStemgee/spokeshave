"""What the dependency extractor reads from one source file, and how it is cached (SPEC §9.2.1).

Each language reads a file into a `ModuleSyntax`: the names its imports bind, the names it defines
at the top level, and the uses of names that can refer to another module. Resolvers then turn uses
into references between modules. Reading a file depends on nothing but its content, so the result is
cached by content hash.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import cache
from importlib import import_module
from importlib.metadata import version
from pathlib import Path
from typing import Any

from tree_sitter import Language, Node, Parser, Query, QueryCursor

from spokeshave import __version__
from spokeshave.cache import cache_dir


@dataclass(frozen=True)
class Import:
    """A name an import or export statement binds or forwards.

    `kind` is one of:

    - `import`: binds `local` to `member` of module `source`, or to the module itself when
      `member` is ``None``;
    - `star`: makes every public name of module `source` available (Python `from m import *`);
    - `reexport`: exports `member` of module `source` as `exported` (``None`` member: the module);
    - `reexport-star`: exports every name of module `source`;
    - `export`: exports the local name `local` as `exported`.
    """

    local: str
    source: str
    member: str | None
    line: int
    kind: str = "import"
    exported: str = ""


@dataclass(frozen=True)
class Use:
    """A use of a name, with the members accessed on it (`name.member...`)."""

    name: str
    members: tuple[str, ...]
    line: int


@dataclass(frozen=True)
class ModuleSyntax:
    """The dependency-relevant facts of one source file."""

    package: str = ""
    imports: tuple[Import, ...] = ()
    definitions: dict[str, int] = field(default_factory=dict)
    uses: tuple[Use, ...] = ()
    members: dict[str, int] = field(default_factory=dict)
    shadowed: frozenset[str] = frozenset()

    def to_json(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "imports": [
                [item.local, item.source, item.member, item.line, item.kind, item.exported]
                for item in self.imports
            ],
            "definitions": self.definitions,
            "uses": [[use.name, list(use.members), use.line] for use in self.uses],
            "members": self.members,
            "shadowed": sorted(self.shadowed),
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> ModuleSyntax:
        return cls(
            package=data["package"],
            imports=tuple(Import(*item) for item in data["imports"]),
            definitions={str(key): int(value) for key, value in data["definitions"].items()},
            uses=tuple(Use(name, tuple(members), line) for name, members, line in data["uses"]),
            members={str(key): int(value) for key, value in data["members"].items()},
            shadowed=frozenset(data["shadowed"]),
        )


# -- tree-sitter helpers -----------------------------------------------------------------------


@cache
def parser(grammar: str) -> Parser:
    """A parser for a grammar shipped as a wheel; nothing is downloaded at run time (ADR 0002)."""
    return Parser(language(grammar))


@cache
def language(grammar: str) -> Language:
    """A grammar, imported on first use."""
    loaders: dict[str, Callable[[], object]] = {
        "python": lambda: import_module("tree_sitter_python").language(),
        "typescript": lambda: import_module("tree_sitter_typescript").language_typescript(),
        "tsx": lambda: import_module("tree_sitter_typescript").language_tsx(),
        "javascript": lambda: import_module("tree_sitter_javascript").language(),
        "java": lambda: import_module("tree_sitter_java").language(),
        "go": lambda: import_module("tree_sitter_go").language(),
        "kotlin": lambda: import_module("tree_sitter_kotlin").language(),
        "c_sharp": lambda: import_module("tree_sitter_c_sharp").language(),
        "rust": lambda: import_module("tree_sitter_rust").language(),
        "php": lambda: import_module("tree_sitter_php").language_php(),
        "ruby": lambda: import_module("tree_sitter_ruby").language(),
    }
    if grammar not in loaders:
        raise ValueError(f"no grammar for {grammar}")
    return Language(loaders[grammar]())


@cache
def query(grammar: str, source: str) -> Query:
    return Query(language(grammar), source)


def captures(grammar: str, source: str, root: Node) -> dict[str, list[Node]]:
    """Nodes captured by a query, in document order per capture name."""
    found = QueryCursor(query(grammar, source)).captures(root)
    return {name: sorted(nodes, key=lambda node: node.start_byte) for name, nodes in found.items()}


def text(node: Node | None) -> str:
    """The source text of a node."""
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def line(node: Node) -> int:
    """The 1-based line a node starts on."""
    return node.start_point[0] + 1


def unquote(literal: str) -> str:
    """The value of a simple string literal."""
    if len(literal) >= 2 and literal[0] == literal[-1] and literal[0] in "'\"`":  # noqa: PLR2004
        return literal[1:-1]
    return literal


def ancestors(node: Node) -> Iterator[Node]:
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def is_field(node: Node, parent: Node | None, name: str) -> bool:
    """Whether `node` is the child of `parent` in field `name`."""
    if parent is None:
        return False
    child = parent.child_by_field_name(name)
    return child is not None and child.start_byte == node.start_byte and child.type == node.type


# -- cache -------------------------------------------------------------------------------------


# Bump whenever what a parser extracts changes, so cached results from before are not reused.
SYNTAX_SCHEMA = 2


@cache
def _extractor() -> str:
    grammars = ",".join(
        f"{name}-{version(name)}"
        for name in (
            "tree-sitter",
            "tree-sitter-python",
            "tree-sitter-typescript",
            "tree-sitter-javascript",
            "tree-sitter-java",
            "tree-sitter-go",
            "tree-sitter-kotlin",
            "tree-sitter-c-sharp",
            "tree-sitter-rust",
            "tree-sitter-php",
            "tree-sitter-ruby",
        )
    )
    return f"spokeshave-{__version__}/syntax-{SYNTAX_SCHEMA}/{grammars}"


def cached_syntax(dialect: str, source: str, read: Callable[[str], ModuleSyntax]) -> ModuleSyntax:
    """Read a file's syntax, reusing an earlier result for identical content and dialect."""
    key = hashlib.sha256(f"{_extractor()}\0{dialect}\0{source}".encode()).hexdigest()
    entry = cache_dir() / "syntax" / key[:2] / f"{key}.json"
    try:
        return ModuleSyntax.from_json(json.loads(entry.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    syntax = read(source)
    _store(entry, syntax)
    return syntax


def _store(entry: Path, syntax: ModuleSyntax) -> None:
    try:
        entry.parent.mkdir(parents=True, exist_ok=True)
        temporary = entry.with_suffix(f".{os.getpid()}.tmp")
        temporary.write_text(json.dumps(syntax.to_json()), encoding="utf-8")
        temporary.replace(entry)
    except OSError:
        return  # a cache that cannot be written is only slower, never wrong
