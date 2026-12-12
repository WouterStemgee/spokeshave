"""Python: imports, top-level definitions and their resolution to modules (SPEC §9.2.1)."""

from __future__ import annotations

import sys
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.syntax import (
    Import,
    ModuleSyntax,
    Use,
    captures,
    is_field,
    line,
    parser,
    text,
)

LANGUAGES = ("python",)
MAX_GUARD_DEPTH = 2

_QUERY = """
(import_statement) @import
(import_from_statement) @from
(identifier) @id
(parameters) @binder
(lambda_parameters) @binder
(assignment left: (_) @binder)
(augmented_assignment left: (_) @binder)
(named_expression name: (identifier) @binder)
(for_statement left: (_) @binder)
(for_in_clause left: (_) @binder)
(as_pattern_target) @binder
(function_definition name: (identifier) @binder)
(class_definition name: (identifier) @binder)
(global_statement) @binder
"""
_PARAMETER_PARENTS = frozenset(
    {
        "parameters",
        "lambda_parameters",
        "default_parameter",
        "typed_parameter",
        "typed_default_parameter",
        "list_splat_pattern",
        "dictionary_splat_pattern",
    }
)
_DEFINITION_PARENTS = frozenset({"function_definition", "class_definition"})
_BLOCKS = frozenset({"if_statement", "try_statement", "with_statement"})
_NOT_BOUND = frozenset({"attribute", "subscript", "call", "keyword_argument", "type"})


def parse(source: str) -> ModuleSyntax:
    """Read the imports, top-level definitions and uses of imported names of a Python file.

    Names the file binds itself (parameters, assignments, loop and `with` targets, functions and
    classes, in any scope) shadow imports of the same name and are dropped file-wide: the graph
    under-reports rather than over-reports.
    """
    root = parser("python").parse(source.encode("utf-8")).root_node
    found = captures("python", _QUERY, root)
    imports = [*_imports(found.get("import", [])), *_from_imports(found.get("from", []))]
    spans = sorted(
        (node.start_byte, node.end_byte)
        for node in [*found.get("import", []), *found.get("from", [])]
    )
    shadowed = _bound_names(found.get("binder", []))
    bound = {item.local for item in imports if item.local} - shadowed
    star = any(item.kind == "star" for item in imports)
    uses = [
        use
        for node in found.get("id", [])
        if (name := text(node)) not in shadowed
        and (star or name in bound)
        and (use := _use(node, spans)) is not None
    ]
    return ModuleSyntax(
        imports=tuple(imports),
        definitions=_definitions(root),
        uses=tuple(uses),
        members=_public_names(root),
        shadowed=frozenset(shadowed),
    )


def _public_names(root: Node) -> dict[str, int]:
    """The names a literal `__all__ = [...]` at the top level lists (what `import *` takes)."""
    names: dict[str, int] = {}
    for statement in root.children:
        for assignment in statement.children if statement.type == "expression_statement" else []:
            left = assignment.child_by_field_name("left")
            right = assignment.child_by_field_name("right")
            if (
                assignment.type == "assignment"
                and text(left) == "__all__"
                and right is not None
                and right.type in ("list", "tuple")
            ):
                for item in right.children:
                    if item.type == "string":
                        value = text(item).strip("'\"")
                        if value.isidentifier():
                            names.setdefault(value, line(item))
    return names


def _bound_names(binders: list[Node]) -> set[str]:
    """Identifiers bound by the given nodes, outside attribute and subscript targets."""
    names: set[str] = set()
    for binder in binders:
        stack = [binder]
        while stack:
            node = stack.pop()
            if node.type == "identifier":
                names.add(text(node))
            elif node.type not in _NOT_BOUND:
                stack.extend(_binding_children(node))
    return names


def _binding_children(node: Node) -> list[Node]:
    """Children that can hold bound names: for a default parameter only its name, not its value."""
    if node.type in ("default_parameter", "typed_default_parameter", "keyword_separator"):
        name = node.child_by_field_name("name")
        return [name] if name is not None else []
    if node.type == "typed_parameter":
        return [child for child in node.children if child.type == "identifier"][:1]
    return list(node.children)


def _imports(statements: list[Node]) -> Iterator[Import]:
    for statement in statements:
        for name in statement.children_by_field_name("name"):
            if name.type == "aliased_import":
                module = text(name.child_by_field_name("name"))
                yield Import(text(name.child_by_field_name("alias")), module, None, line(name))
            else:
                module = text(name)
                yield Import(module.split(".")[0], module, None, line(name), kind="dotted")


def _from_imports(statements: list[Node]) -> Iterator[Import]:
    for statement in statements:
        module = "".join(text(statement.child_by_field_name("module_name")).split())
        if any(child.type == "wildcard_import" for child in statement.children):
            yield Import("", module, None, line(statement), kind="star")
            continue
        for name in statement.children_by_field_name("name"):
            if name.type == "aliased_import":
                member = text(name.child_by_field_name("name"))
                local = text(name.child_by_field_name("alias"))
            else:
                member = local = text(name)
            yield Import(local, module, member, line(name))


def _definitions(root: Node) -> dict[str, int]:
    definitions: dict[str, int] = {}
    _collect_definitions(root.children, definitions, depth=0)
    return definitions


def _collect_definitions(nodes: list[Node], definitions: dict[str, int], depth: int) -> None:
    for node in nodes:
        target = node
        if node.type == "decorated_definition":
            target = node.child_by_field_name("definition") or node
        if target.type in _DEFINITION_PARENTS:
            definitions.setdefault(text(target.child_by_field_name("name")), line(target))
        elif target.type == "expression_statement":
            for child in target.children:
                _assigned_names(child, definitions)
        elif target.type in _BLOCKS and depth < MAX_GUARD_DEPTH:  # definitions under `if`/`try`
            for body in _bodies(target):
                _collect_definitions(body.children, definitions, depth + 1)


def _bodies(statement: Node) -> Iterator[Node]:
    """The blocks of an `if`, `try` or `with` statement, including its other clauses."""
    for child in statement.children:
        if child.type == "block":
            yield child
        elif child.type in ("else_clause", "except_clause", "finally_clause", "elif_clause"):
            yield from (grand for grand in child.children if grand.type == "block")


def _assigned_names(node: Node, definitions: dict[str, int]) -> None:
    if node.type not in ("assignment", "augmented_assignment"):
        return
    left = node.child_by_field_name("left")
    if left is None:
        return
    names = [left] if left.type == "identifier" else left.children
    for name in names:
        if name.type == "identifier":
            definitions.setdefault(text(name), line(name))


def _use(node: Node, spans: list[tuple[int, int]]) -> Use | None:
    index = bisect_right(spans, (node.start_byte, sys.maxsize)) - 1
    if index >= 0 and spans[index][0] <= node.start_byte < spans[index][1]:
        return None  # the import statement itself
    parent = node.parent
    if parent is None or parent.type in _PARAMETER_PARENTS:
        return None
    if (
        (parent.type == "attribute" and is_field(node, parent, "attribute"))
        or (parent.type == "keyword_argument" and is_field(node, parent, "name"))
        or (parent.type in _DEFINITION_PARENTS and is_field(node, parent, "name"))
    ):
        return None
    members: list[str] = []
    current = node
    while (
        current.parent is not None
        and current.parent.type == "attribute"
        and is_field(current, current.parent, "object")
    ):
        members.append(text(current.parent.child_by_field_name("attribute")))
        current = current.parent
    return Use(text(node), tuple(members), line(node))


# -- resolution --------------------------------------------------------------------------------

Target = tuple[str, int | None, bool]  # module path, definition line, whether it is the module


class PythonResolver:
    """Resolves Python imports to the repository's modules.

    Module names are taken relative to each source root, and, for files inside a package (a
    directory with `__init__.py`), relative to the package's root. Loose scripts are reachable
    only from their siblings, so a script named like a library never captures that library's
    imports. Resolutions are memoised; re-export chains are followed with a guard against cycles.
    """

    def __init__(self, modules: Mapping[str, ModuleSyntax], source_roots: tuple[str, ...]) -> None:
        self.modules = modules
        self.index: dict[str, set[str]] = defaultdict(set)
        for path in modules:
            for name in self._names(path, source_roots):
                self.index[name].add(path)
        self.top_level = {name.split(".")[0] for name in self.index}
        self._resolved: dict[tuple[str, str], str | None] = {}
        self._members: dict[tuple[str, str], Target] = {}
        self._visiting: set[tuple[str, str]] = set()

    def _names(self, path: str, source_roots: tuple[str, ...]) -> set[str]:
        file = PurePosixPath(path)
        parts = file.parent.parts if file.stem == "__init__" else (*file.parent.parts, file.stem)
        roots = {PurePosixPath(root) for root in source_roots}
        if self._is_package(file.parent):
            package_root = file.parent
            while package_root != PurePosixPath(".") and self._is_package(package_root):
                package_root = package_root.parent
            roots.add(package_root)
        names = set()
        for root in roots:
            depth = 0 if root == PurePosixPath(".") else len(root.parts)
            if root == PurePosixPath(".") or file.parts[:depth] == root.parts:
                relative = parts[depth:]
                if relative and all(part.isidentifier() for part in relative):
                    names.add(".".join(relative))
        return names

    def _is_package(self, directory: PurePosixPath) -> bool:
        return f"{directory.as_posix()}/__init__.py" in self.modules

    def resolve_module(self, importer: str, source: str) -> str | None:
        """The module file an import of `source` in `importer` loads, when it is unambiguous."""
        key = (posix_parent(importer), source)
        if key not in self._resolved:
            self._resolved[key] = self._resolve(importer, source)
        return self._resolved[key]

    def _resolve(self, importer: str, source: str) -> str | None:
        if source.startswith("."):
            return self._relative(importer, source)
        directory = PurePosixPath(importer).parent
        if not self._is_package(directory):  # a script imports its siblings first
            sibling = self._file_of(directory.joinpath(*source.split(".")))
            if sibling is not None:
                return sibling
        if source.split(".", maxsplit=1)[0] in sys.stdlib_module_names:
            return None  # the standard library, not a repository file named like it
        candidates = self.index.get(source, set())
        return next(iter(candidates)) if len(candidates) == 1 else None

    def _relative(self, importer: str, source: str) -> str | None:
        level = len(source) - len(source.lstrip("."))
        base = PurePosixPath(importer).parent
        for _ in range(level - 1):
            if base == PurePosixPath("."):
                return None
            base = base.parent
        rest = source[level:]
        return self._file_of(
            base.joinpath(*rest.split(".")) if rest else base, package_only=not rest
        )

    def _file_of(self, stem: PurePosixPath, *, package_only: bool = False) -> str | None:
        candidates = [f"{stem.as_posix()}/__init__.py"]
        if not package_only:
            candidates.insert(0, f"{stem.as_posix()}.py")
        candidates = [candidate.removeprefix("./") for candidate in candidates]
        return next((candidate for candidate in candidates if candidate in self.modules), None)

    def member(self, module: str, name: str) -> Target:
        """Where `name` of a module is defined, following re-exports (memoised, cycle-safe)."""
        key = (module, name)
        if key in self._members:
            return self._members[key]
        if key in self._visiting:
            return (module, None, False)  # a re-export cycle: stop at this module
        self._visiting.add(key)
        try:
            found = self._member(module, name)
        finally:
            self._visiting.discard(key)
        self._members[key] = found
        return found

    def _member(self, module: str, name: str) -> Target:
        syntax = self.modules[module]
        if name in syntax.definitions:
            return (module, syntax.definitions[name], False)
        found = self._reexported(module, name)
        if found is not None:
            return found
        if module.endswith("__init__.py"):
            sub = self._file_of(PurePosixPath(module).parent / name)
            if sub is not None:
                return (sub, None, True)
        return (module, None, False)

    def _reexported(self, module: str, name: str) -> Target | None:
        """A name a module imports (and so re-exports), directly or through `import *`."""
        imports = self.modules[module].imports
        for item in imports:
            if item.local == name and item.kind in ("import", "dotted"):
                target = self._binding(module, item)
                if target is not None:
                    return target
        for item in imports:
            star = self.resolve_module(module, item.source) if item.kind == "star" else None
            if star is not None and star != module and self._exports(star, name):
                found = self.member(star, name)
                if found[1] is not None:
                    return found
        return None

    def _exports(self, module: str, name: str) -> bool:
        """Whether `from module import *` takes the name: its `__all__`, or any public name."""
        public = self.modules[module].members
        return name in public if public else not name.startswith("_")

    def _binding(self, importer: str, item: Import) -> Target | None:
        if item.member is None:
            module = self.resolve_module(importer, item.source)
            return None if module is None else (module, None, True)
        module = self.resolve_module(importer, item.source)
        if module is None:  # a namespace package has no file of its own
            joined = (
                f"{item.source}.{item.member}"
                if not item.source.endswith(".")
                else (item.source + item.member)
            )
            sub = self.resolve_module(importer, joined)
            return None if sub is None else (sub, None, True)
        return self.member(module, item.member)

    def references(self, path: str) -> Iterator[Reference]:
        syntax = self.modules[path]
        bindings: dict[str, list[Import]] = defaultdict(list)
        for item in syntax.imports:
            if item.kind != "star" and item.local and item.local not in syntax.definitions:
                bindings[item.local].append(item)
        stars = [
            module
            for item in syntax.imports
            if item.kind == "star" and (module := self.resolve_module(path, item.source))
        ]
        for use in syntax.uses:
            target = (
                self._bound(path, bindings[use.name], use)
                if use.name in bindings
                else self._starred(stars, syntax, use)
            )
            if target is not None:
                yield Reference(use.line, *target)

    def _bound(self, path: str, items: list[Import], use: Use) -> tuple[str, int | None] | None:
        targets = {self._use_target(path, item, use) for item in items}
        return targets.pop() if len(targets) == 1 else None

    def _starred(
        self, stars: list[str], syntax: ModuleSyntax, use: Use
    ) -> tuple[str, int | None] | None:
        """A name that only a `from m import *` can provide."""
        if (
            not stars
            or use.name in syntax.definitions
            or use.name in syntax.shadowed
            or use.name.startswith("_")
        ):
            return None
        found = [
            (module, self.modules[module].definitions[use.name])
            for module in stars
            if use.name in self.modules[module].definitions and self._exports(module, use.name)
        ]
        return found[0] if len(found) == 1 else None

    def _use_target(self, path: str, item: Import, use: Use) -> tuple[str, int | None] | None:
        if item.kind == "dotted":
            return self._dotted(path, (use.name, *use.members))
        target = self._binding(path, item)
        if target is None:
            return None
        module, definition, is_module = target
        if is_module and use.members:
            if item.member is None and not item.source.startswith("."):
                deeper = self._dotted(path, (*item.source.split("."), *use.members))
                if deeper is not None:
                    return deeper
            found = self.member(module, use.members[0])
            return (found[0], found[1])
        return (module, definition)

    def _dotted(self, path: str, chain: tuple[str, ...]) -> tuple[str, int | None] | None:
        """Resolve `a.b.c.name` to the longest module prefix and the member after it."""
        for length in range(len(chain), 0, -1):
            module = self.resolve_module(path, ".".join(chain[:length]))
            if module is not None:
                if length == len(chain):
                    return (module, None)
                found = self.member(module, chain[length])
                return (found[0], found[1])
        return None

    def externals(self, path: str) -> set[str]:
        """Top-level packages imported from outside the repository and the standard library."""
        packages = set()
        for item in self.modules[path].imports:
            if item.source.startswith(".") or item.kind not in ("import", "dotted", "star"):
                continue
            top = item.source.split(".")[0]
            if (
                top
                and top not in sys.stdlib_module_names
                and self.resolve_module(path, item.source) is None
                and self.resolve_module(path, top) is None
            ):
                packages.add(top)
        return packages


def posix_parent(path: str) -> str:
    """The directory of a repository path."""
    return PurePosixPath(path).parent.as_posix()
