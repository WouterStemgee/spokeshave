"""Go: module-local imports, package selectors and references within a package (SPEC §9.2.1).

A Go package is a directory, and its files use each other's top-level declarations without imports.
Such references count between files when they call a function or name a type; plain identifiers
(variables and constants) are left out because a local variable can shadow them.
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterator, Mapping

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.syntax import (
    Import,
    ModuleSyntax,
    Use,
    captures,
    line,
    parser,
    text,
    unquote,
)

LANGUAGES = ("go",)
_KNOWN_HOSTS = ("github.com/", "gitlab.com/", "bitbucket.org/")
_MODULE = re.compile(r"^\s*module\s+(\S+)", re.MULTILINE)
PACKAGE_SELF = ""  # the `Use.members` marker for a reference within the package

_QUERY = """
(package_clause (package_identifier) @package)
(import_spec) @import
(selector_expression operand: (identifier) field: (field_identifier)) @selector
(qualified_type package: (package_identifier) name: (type_identifier)) @selector
(call_expression function: (identifier) @call)
(call_expression function: (index_expression operand: (identifier) @call))
(type_identifier) @type
(type_parameter_declaration name: (identifier) @parameter)
"""


def parse(source: str) -> ModuleSyntax:
    """Read the package, imports, top-level declarations and references of a Go file."""
    root = parser("go").parse(source.encode("utf-8")).root_node
    found = captures("go", _QUERY, root)
    package = text(found["package"][0]) if found.get("package") else ""
    imports = [_import(node) for node in found.get("import", [])]
    locals_ = {item.local for item in imports if item.local}
    uses = [
        Use(operand, (text(node.children[-1]),), line(node))
        for node in found.get("selector", [])
        if (operand := text(node.children[0])) in locals_
    ]
    uses += [Use(text(node), (PACKAGE_SELF,), line(node)) for node in found.get("call", [])]
    uses += [
        Use(text(node), (PACKAGE_SELF,), line(node))
        for node in found.get("type", [])
        if node.parent is None or node.parent.type not in ("qualified_type", "type_spec")
    ]
    return ModuleSyntax(
        package=package,
        imports=tuple(imports),
        definitions=_declarations(root),
        uses=tuple(uses),
        shadowed=frozenset(text(node) for node in found.get("parameter", [])),
    )


def _import(node: Node) -> Import:
    path = unquote(text(node.child_by_field_name("path")))
    name = node.child_by_field_name("name")
    local = text(name) if name is not None else ""
    if local in ("_", "."):
        return Import("", path, None, line(node), kind="side-effect")
    return Import(local, path, None, line(node))


def _declarations(root: Node) -> dict[str, int]:
    declarations: dict[str, int] = {}
    for node in root.children:
        if node.type == "function_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                declarations.setdefault(text(name), line(node))
        elif node.type in ("type_declaration", "var_declaration", "const_declaration"):
            for spec in _specs(node):
                for name in spec.children_by_field_name("name"):
                    declarations.setdefault(text(name), line(spec))
    return declarations


def _specs(node: Node) -> Iterator[Node]:
    for child in node.children:
        if child.type in ("type_spec", "type_alias", "var_spec", "const_spec"):
            yield child
        elif child.type in ("var_spec_list", "const_spec_list", "type_spec_list"):
            yield from _specs(child)


class GoResolver:
    """Resolves Go import paths through the repository's `go.mod` files."""

    def __init__(
        self, modules: Mapping[str, ModuleSyntax], config_files: Mapping[str, bytes]
    ) -> None:
        self.modules = modules
        self.roots: list[tuple[str, str]] = []  # (module path, directory), longest module first
        for path, data in config_files.items():
            if posixpath.basename(path) == "go.mod":
                match = _MODULE.search(data.decode("utf-8", "replace"))
                if match:
                    self.roots.append((match.group(1), posixpath.dirname(path)))
        self.roots.sort(key=lambda root: -len(root[0]))
        self.declared: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        for path, syntax in modules.items():
            for name in syntax.definitions:
                self.declared[(posixpath.dirname(path), syntax.package)][name].add(path)

    def directory(self, import_path: str) -> str | None:
        """The repository directory of an import path, when it belongs to one of its modules."""
        for module, root in self.roots:
            if import_path == module or import_path.startswith(module + "/"):
                rest = import_path[len(module) + 1 :]
                return posixpath.join(root, rest) if root and rest else (root or rest or ".")
        return None

    def _package(self, directory: str) -> tuple[str, dict[str, set[str]]] | None:
        packages = [
            (package, names)
            for (folder, package), names in self.declared.items()
            if folder == ("" if directory == "." else directory)
        ]
        return packages[0] if len(packages) == 1 else None

    def references(self, path: str) -> Iterator[Reference]:
        syntax = self.modules[path]
        imported: dict[str, dict[str, set[str]]] = {}
        for item in syntax.imports:
            directory = self.directory(item.source) if item.kind == "import" else None
            found = self._package(directory) if directory is not None else None
            if found is not None:
                package, names = found
                imported[item.local or package] = names
        own = self.declared.get((posixpath.dirname(path), syntax.package), {})
        for use in syntax.uses:
            member = use.members[0] if use.members else None
            if member == PACKAGE_SELF:
                if use.name in syntax.definitions or use.name in syntax.shadowed:
                    continue
                paths = own.get(use.name, set()) - {path}
                name = use.name
            elif use.name in imported and member is not None:
                paths = imported[use.name].get(member, set())
                name = member
            else:
                continue
            if len(paths) == 1:
                target = next(iter(paths))
                yield Reference(use.line, target, self.modules[target].definitions.get(name))

    def externals(self, path: str) -> set[str]:
        """Imported modules from outside the repository and the standard library."""
        packages = set()
        for item in self.modules[path].imports:
            first = item.source.split("/")[0]
            if "." not in first or self.directory(item.source) is not None:
                continue
            if item.source.startswith(_KNOWN_HOSTS):
                packages.add("/".join(item.source.split("/")[:3]))
            else:
                packages.add(item.source)
        return packages
