"""Ruby: constants, their lexical scope, and `require` (SPEC §9.2.1).

Classes, modules and constant assignments are indexed by their full name (`Shop::Orders`), so
autoloading conventions need no configuration. A constant resolves as Ruby looks it up lexically:
in each scope of the nesting, innermost first (`module Shop; class Orders` looks in
`Shop::Orders`, then `Shop`, then the top level; `class Shop::Orders` looks in `Shop::Orders`,
then the top level), and `::User` only at the top level. A constant defined in several files (a
class reopened elsewhere) creates no edge. `require_relative` and `require` of a file in the
repository are references to that file.

Not resolved: constants reached through inheritance or `include`, `const_get` and other dynamic
lookups, and methods called on values.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.syntax import Import, ModuleSyntax, Use, line, parser, text, unquote

LANGUAGES = ("ruby",)
_REQUIRES = frozenset({"require", "require_relative"})
# Standard libraries and default gems: a `require` of these is not an external dependency.
_STANDARD = frozenset(
    {
        "json",
        "set",
        "yaml",
        "psych",
        "date",
        "time",
        "fileutils",
        "pathname",
        "securerandom",
        "digest",
        "openssl",
        "net",
        "uri",
        "open3",
        "logger",
        "erb",
        "csv",
        "stringio",
        "tempfile",
        "tmpdir",
        "optparse",
        "ostruct",
        "benchmark",
        "forwardable",
        "singleton",
        "socket",
        "timeout",
        "zlib",
        "base64",
        "bigdecimal",
        "English",
        "etc",
        "io",
        "pp",
        "prettyprint",
        "rbconfig",
        "shellwords",
        "monitor",
        "observer",
        "delegate",
        "find",
        "abbrev",
        "objspace",
        "ripper",
        "coverage",
        "weakref",
        "open-uri",
        "resolv",
        "ipaddr",
        "matrix",
        "prime",
    }
)


def parse(source: str) -> ModuleSyntax:
    """Read a Ruby file's class, module and constant definitions, constant references with the
    scopes they are seen from, and `require` calls."""
    root = parser("ruby").parse(source.encode("utf-8")).root_node
    reader = _Reader()
    reader.read(root, ())
    return ModuleSyntax(
        imports=tuple(reader.requires),
        definitions=reader.definitions,
        uses=tuple(reader.uses),
    )


class _Reader:
    """Walks a file once, tracking the lexical scopes (innermost first)."""

    def __init__(self) -> None:
        self.definitions: dict[str, int] = {}
        self.uses: list[Use] = []
        self.requires: list[Import] = []

    def read(self, node: Node, scopes: tuple[str, ...]) -> None:
        for child in node.children:
            self._node(child, scopes)

    def _node(self, node: Node, scopes: tuple[str, ...]) -> None:
        target = _constant_target(node) if node.type == "assignment" else None
        required = _required(node) if node.type == "call" else None
        if node.type in ("class", "module"):
            self._namespace(node, scopes)
        elif target is not None:  # `Config = Struct.new(...)` defines a constant
            self.definitions.setdefault(_join(scopes[0] if scopes else "", target), line(node))
            self._expression(node.child_by_field_name("right"), scopes)
        elif required is not None:
            self.requires.append(Import("", required[1], None, line(node), kind=required[0]))
        elif node.type in ("constant", "scope_resolution"):
            self._reference(node, scopes)
        else:
            self.read(node, scopes)

    def _namespace(self, node: Node, scopes: tuple[str, ...]) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        written = text(name)
        full = (
            written.removeprefix("::")
            if written.startswith("::")
            else _join(scopes[0] if scopes else "", written)
        )
        self.definitions.setdefault(full, line(node))
        superclass = node.child_by_field_name("superclass")
        if superclass is not None:
            self._expression(superclass, scopes)
        if name.type == "scope_resolution":  # `class A::B` scopes the name, not `A`
            self._expression(name.child_by_field_name("scope"), scopes)
        body = node.child_by_field_name("body")
        if body is not None:
            self.read(body, (full, *scopes))

    def _expression(self, node: Node | None, scopes: tuple[str, ...]) -> None:
        if node is not None:
            self._node(node, scopes)

    def _reference(self, node: Node, scopes: tuple[str, ...]) -> None:
        """A constant path seen from the current scopes; nested parts are part of it."""
        path = text(node).replace(" ", "")
        if node.type == "scope_resolution" and node.child_by_field_name("scope") is not None:
            scope = node.child_by_field_name("scope")
            if scope is not None and scope.type not in ("constant", "scope_resolution"):
                self._expression(scope, scopes)  # `foo::Bar`: an expression, then a constant
                return
        if path[:1].isupper() or path.startswith("::"):
            self.uses.append(Use(path, scopes, line(node)))


def _constant_target(node: Node) -> str | None:
    left = node.child_by_field_name("left")
    return text(left) if left is not None and left.type == "constant" else None


def _required(node: Node) -> tuple[str, str] | None:
    method = node.child_by_field_name("method")
    arguments = node.child_by_field_name("arguments")
    if method is None or text(method) not in _REQUIRES or node.child_by_field_name("receiver"):
        return None
    strings = [child for child in arguments.children if child.type == "string"] if arguments else []
    if len(strings) != 1 or any(child.type == "interpolation" for child in strings[0].children):
        return None
    return text(method), unquote(text(strings[0]))


def _join(scope: str, name: str) -> str:
    return f"{scope}::{name}" if scope else name


class RubyResolver:
    """Resolves Ruby constants and required files to the files that define them."""

    def __init__(self, modules: Mapping[str, ModuleSyntax]) -> None:
        self.modules = modules
        self.defined: dict[str, set[tuple[str, int]]] = defaultdict(set)
        for path, syntax in modules.items():
            for name, defined_line in syntax.definitions.items():
                self.defined[name].add((path, defined_line))
        self.known = {
            prefix
            for name in self.defined
            for prefix in (
                "::".join(name.split("::")[: count + 1]) for count in range(name.count("::") + 1)
            )
        }

    def references(self, path: str) -> Iterator[Reference]:
        syntax = self.modules[path]
        for use in syntax.uses:
            target = self._constant(use.name, use.members)
            if target is not None and target[0] != path:
                yield Reference(use.line, *target)
        for item in syntax.imports:
            required = self._file(path, item)
            if required is not None and required != path:
                yield Reference(item.line, required, None)

    def _constant(self, name: str, scopes: tuple[str, ...]) -> tuple[str, int] | None:
        """The definition a constant path names, looked up from each scope, innermost first."""
        if name.startswith("::"):
            return self._unique(name[2:])
        first = name.split("::", 1)[0]
        for scope in (*scopes, ""):
            if _join(scope, first) in self.known:
                return self._unique(_join(scope, name))
        return None

    def _unique(self, name: str) -> tuple[str, int] | None:
        found = self.defined.get(name)
        return next(iter(found)) if found and len(found) == 1 else None

    def _file(self, path: str, item: Import) -> str | None:
        """The repository file a `require` or `require_relative` loads."""
        relative = item.source if item.source.endswith(".rb") else f"{item.source}.rb"
        if item.kind == "require_relative":
            candidate = str(PurePosixPath(path).parent / relative)
            normalised = str(PurePosixPath(*_normalised(PurePosixPath(candidate).parts)))
            return normalised if normalised in self.modules else None
        matches = [
            module
            for module in self.modules
            if module == relative
            or module.endswith(f"/lib/{relative}")
            or module == f"lib/{relative}"
        ]
        return matches[0] if len(matches) == 1 else None

    def externals(self, path: str) -> set[str]:
        """Gems a file requires that are neither in the repository nor standard libraries."""
        found = set()
        for item in self.modules[path].imports:
            if item.kind != "require" or self._file(path, item) is not None:
                continue
            first = item.source.split("/", 1)[0]
            if first not in _STANDARD:
                found.add(first)
        return found


def _normalised(parts: tuple[str, ...]) -> list[str]:
    """Path parts with `.` and `..` resolved."""
    result: list[str] = []
    for part in parts:
        if part == "..":
            if result:
                result.pop()
        elif part != ".":
            result.append(part)
    return result
