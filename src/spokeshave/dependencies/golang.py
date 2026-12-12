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
# `require x v1` and the lines of a `require ( ... )` block: a module path and a version.
_REQUIRE = re.compile(r"^\s*(?:require\s+)?([\w.\-~]+(?:/[\w.\-~]+)+)\s+v\d", re.MULTILINE)
PACKAGE_SELF = ""  # the `Use.members` marker for a reference within the package

_QUERY = """
(package_clause (package_identifier) @package)
(import_spec) @import
(selector_expression operand: (identifier) field: (field_identifier)) @selector
(qualified_type package: (package_identifier) name: (type_identifier)) @selector
(call_expression function: (identifier) @call)
(call_expression function: (index_expression operand: (identifier) @call))
(type_identifier) @type
(type_parameter_declaration name: (identifier) @local)
(parameter_declaration name: (identifier) @local)
(variadic_parameter_declaration name: (identifier) @local)
(short_var_declaration left: (expression_list (identifier) @local))
(range_clause left: (expression_list (identifier) @local))
(var_spec name: (identifier) @spec)
(const_spec name: (identifier) @spec)
(type_spec name: (type_identifier) @spec)
"""


def parse(source: str) -> ModuleSyntax:
    """Read the package, imports, top-level declarations and references of a Go file."""
    root = parser("go").parse(source.encode("utf-8")).root_node
    found = captures("go", _QUERY, root)
    package = text(found["package"][0]) if found.get("package") else ""
    imports = [_import(node) for node in found.get("import", [])]
    definitions = _declarations(root)
    # Names bound inside functions shadow package names and package-level declarations alike.
    shadowed = {text(node) for node in found.get("local", [])} | {
        text(node) for node in found.get("spec", []) if not _top_level(node)
    }
    uses = [
        Use(operand, (text(node.children[-1]),), line(node))
        for node in found.get("selector", [])
        if (operand := text(node.children[0])) not in shadowed and operand not in definitions
    ]
    uses += [
        Use(name, (PACKAGE_SELF,), line(node))
        for node in found.get("call", [])
        if (name := text(node)) not in shadowed
    ]
    uses += [
        Use(name, (PACKAGE_SELF,), line(node))
        for node in found.get("type", [])
        if (node.parent is None or node.parent.type not in ("qualified_type", "type_spec"))
        and (name := text(node)) not in shadowed
    ]
    return ModuleSyntax(
        package=package,
        imports=tuple(imports),
        definitions=definitions,
        uses=tuple(uses),
        shadowed=frozenset(shadowed),
    )


def _top_level(spec: Node) -> bool:
    """Whether a `var`, `const` or `type` spec is declared at the top level of the file."""
    node = spec.parent
    while node is not None and node.type in (
        "var_declaration",
        "const_declaration",
        "type_declaration",
        "var_spec_list",
        "const_spec_list",
        "type_spec_list",
    ):
        node = node.parent
    return node is not None and node.type == "source_file"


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
        self.required: set[str] = set()  # modules the go.mod files require
        for path, data in config_files.items():
            if posixpath.basename(path) == "go.mod":
                content = data.decode("utf-8-sig", "replace")
                match = _MODULE.search(content)
                if match:
                    self.roots.append((match.group(1), posixpath.dirname(path)))
                self.required |= set(_REQUIRE.findall(content))
        self.roots.sort(key=lambda root: -len(root[0]))
        self.declared: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self.by_directory: dict[str, list[tuple[str, dict[str, set[str]]]]] = defaultdict(list)
        for path, syntax in modules.items():
            for name in syntax.definitions:
                self.declared[(posixpath.dirname(path), syntax.package)][name].add(path)
        for (folder, package), names in self.declared.items():
            self.by_directory[folder].append((package, names))

    def directory(self, import_path: str) -> str | None:
        """The repository directory of an import path, when it belongs to one of its modules."""
        for module, root in self.roots:
            if import_path == module or import_path.startswith(module + "/"):
                rest = import_path[len(module) + 1 :]
                directory = posixpath.join(root, rest) if root and rest else (root or rest or ".")
                return None if self._in_nested_module(directory, root) else directory
        return None

    def _in_nested_module(self, directory: str, root: str) -> bool:
        """Whether a directory belongs to a module nested below `root` (with its own go.mod),
        which the outer module's import paths cannot reach."""
        for _, other in self.roots:
            inside_root = not root or other.startswith(root + "/")
            if (
                other != root
                and inside_root
                and (directory == other or directory.startswith(other + "/"))
            ):
                return True
        return False

    def _package(self, directory: str) -> tuple[str, dict[str, set[str]]] | None:
        packages = self.by_directory.get("" if directory == "." else directory, [])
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
            packages.add(self._module_of(item.source))
        return packages

    def _module_of(self, import_path: str) -> str:
        """The module an external import path belongs to: the longest module the go.mod files
        require, else the first three parts on well-known hosts, else the path itself."""
        required = [
            module
            for module in self.required
            if import_path == module or import_path.startswith(module + "/")
        ]
        if required:
            return max(required, key=len)
        if import_path.startswith(_KNOWN_HOSTS):
            return "/".join(import_path.split("/")[:3])
        return import_path
