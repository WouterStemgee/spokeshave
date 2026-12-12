"""Java: packages, imports and type references (SPEC §9.2.1).

A Java file refers to a type by its simple name when it imports the type, when the type is in the
same package, or when it imports the type's package on demand (`import a.b.*`), in that order of
precedence. References by fully qualified name in code are not resolved (they are rare and the graph
may under-report).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping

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

LANGUAGES = ("java",)

_QUERY = """
(package_declaration) @package
(import_declaration) @import
(type_identifier) @type
(method_invocation) @call
(method_invocation object: (identifier) @object)
(field_access object: (identifier) @object)
(method_reference . (identifier) @object)
(marker_annotation name: (identifier) @object)
(annotation name: (identifier) @object)
(type_parameter (type_identifier) @parameter)
(method_declaration name: (identifier) @local)
(formal_parameter name: (identifier) @local)
(spread_parameter (variable_declarator name: (identifier) @local))
(catch_formal_parameter name: (identifier) @local)
(local_variable_declaration declarator: (variable_declarator name: (identifier) @local))
(lambda_expression parameters: (identifier) @local)
(inferred_parameters (identifier) @local)
(enhanced_for_statement name: (identifier) @local)
(resource name: (identifier) @local)
[(class_declaration) (interface_declaration) (enum_declaration) (record_declaration)
 (annotation_type_declaration)] @declaration
(identifier) @id
"""
_TOP_LEVEL = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "annotation_type_declaration",
    }
)


def parse(source: str) -> ModuleSyntax:
    """Read the package, imports, top-level types and type references of a Java file."""
    root = parser("java").parse(source.encode("utf-8")).root_node
    found = captures("java", _QUERY, root)
    package = ""
    for node in found.get("package", []):
        names = [
            child for child in node.children if child.type in ("scoped_identifier", "identifier")
        ]
        package = text(names[0]) if names else ""
    imports = [_import(node) for node in found.get("import", [])]
    # A static import is shadowed by the file's own methods, parameters and locals.
    locals_ = {text(node) for node in found.get("local", [])}
    statics = {item.local for item in imports if item.kind == "import" and item.local} - locals_
    shadowed = {text(node) for node in found.get("parameter", [])} | {
        text(node.child_by_field_name("name"))
        for node in found.get("declaration", [])
        if node.parent is not None and node.parent.type != "program"
    }
    uses = [Use(text(node), (), line(node)) for node in found.get("type", []) if _is_type_use(node)]
    uses += [
        Use(text(node), (), line(node)) for node in found.get("object", []) if _capitalised(node)
    ]
    for call in found.get("call", []):
        name = call.child_by_field_name("name")
        if (
            call.child_by_field_name("object") is None
            and name is not None
            and text(name) in statics
        ):
            uses.append(Use(text(name), (), line(name)))
    for node in found.get("id", []):
        if text(node) in statics and _is_static_value(node):
            uses.append(Use(text(node), (), line(node)))
    return ModuleSyntax(
        package=package,
        imports=tuple(imports),
        definitions=_types(root),
        uses=tuple(uses),
        members=_members(root),
        shadowed=frozenset(shadowed),
    )


def _import(node: Node) -> Import:
    words = text(node).removeprefix("import").removesuffix(";").split()
    static = bool(words) and words[0] == "static"
    name = "".join(words[1:] if static else words)
    if name.endswith(".*"):
        return Import("", name[:-2], None, line(node), kind="star" if not static else "static-star")
    owner, _, member = name.rpartition(".")
    if static:
        return Import(member, owner, member, line(node))
    return Import(member, owner, member, line(node), kind="type")


def _capitalised(node: Node) -> bool:
    name = text(node)
    return bool(name) and name[0].isupper()


def _is_type_use(node: Node) -> bool:
    parent = node.parent
    if parent is None or parent.type == "type_parameter":
        return False
    if parent.type == "scoped_type_identifier":  # only the outermost name of `Outer.Inner`
        return parent.children[0].start_byte == node.start_byte
    return _capitalised(node)


def _is_static_value(node: Node) -> bool:
    parent = node.parent
    if parent is None or parent.type == "scoped_identifier":  # part of an import or package name
        return False
    if parent.type in ("method_invocation", "field_access") and not is_field(
        node, parent, "object"
    ):
        return False
    return not (
        parent.type in ("variable_declarator", "formal_parameter", "method_declaration")
        and is_field(node, parent, "name")
    )


def _types(root: Node) -> dict[str, int]:
    return {
        text(name): line(node)
        for node in root.children
        if node.type in _TOP_LEVEL and (name := node.child_by_field_name("name")) is not None
    }


def _members(root: Node) -> dict[str, int]:
    """Methods and fields of top-level types, for static imports."""
    members: dict[str, int] = {}
    for node in root.children:
        body = node.child_by_field_name("body") if node.type in _TOP_LEVEL else None
        for member in body.children if body is not None else []:
            if member.type == "method_declaration":
                name = member.child_by_field_name("name")
                if name is not None:
                    members.setdefault(text(name), line(member))
            elif member.type in ("field_declaration", "constant_declaration"):
                for declarator in member.children_by_field_name("declarator"):
                    name = declarator.child_by_field_name("name")
                    if name is not None:
                        members.setdefault(text(name), line(declarator))
    return members


# Packages of the JDK and the Kotlin standard library: not external dependencies.
_PLATFORM = frozenset({"java", "javax", "jdk", "sun", "kotlin"})


class JavaResolver:
    """Resolves Java and Kotlin names to the files that declare them."""

    def __init__(self, modules: Mapping[str, ModuleSyntax]) -> None:
        self.modules = modules
        self.types: dict[str, set[str]] = defaultdict(set)
        self.packages: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for path, syntax in modules.items():
            for name in syntax.definitions:
                qualified = f"{syntax.package}.{name}" if syntax.package else name
                self.types[qualified].add(path)
                self.packages[syntax.package][name].add(path)

    def _type(self, qualified: str) -> str | None:
        """The file declaring a type, also for nested types (`a.b.Outer.Inner` is in `Outer`)."""
        parts = qualified.split(".")
        for length in range(len(parts), 0, -1):
            paths = self.types.get(".".join(parts[:length]))
            if paths:
                return next(iter(paths)) if len(paths) == 1 else None
        return None

    def scope(self, path: str) -> dict[str, tuple[str, int | None]]:
        """What each simple name a file can use refers to, by Java's precedence: single-type
        imports over types of the same package over on-demand imports. A name at a higher level
        blocks the lower levels even when it is external or ambiguous there."""
        syntax = self.modules[path]
        imported, single = self._imported(syntax)
        same_package = {
            name: paths
            for name, paths in self.packages.get(syntax.package, {}).items()
            if path not in paths
        }
        on_demand = self._on_demand(syntax)
        names = {
            name: target
            for name, target in self._unique(on_demand).items()
            if name not in single and name not in same_package
        }
        names.update(
            {
                name: target
                for name, target in self._unique(same_package).items()
                if name not in single
            }
        )
        names.update(imported)
        for name in syntax.shadowed | set(syntax.definitions):
            names.pop(name, None)
        return names

    def _on_demand(self, syntax: ModuleSyntax) -> dict[str, set[str]]:
        candidates: dict[str, set[str]] = defaultdict(set)
        for item in syntax.imports:
            if item.kind == "star":
                for name, paths in self.packages.get(item.source, {}).items():
                    candidates[name] |= paths
        return candidates

    def _unique(self, candidates: Mapping[str, set[str]]) -> dict[str, tuple[str, int | None]]:
        return {
            name: self._located(next(iter(paths)), name)
            for name, paths in candidates.items()
            if len(paths) == 1
        }

    def _imported(self, syntax: ModuleSyntax) -> tuple[dict[str, tuple[str, int | None]], set[str]]:
        """Resolved single-type and static imports, and every simple name a single-type import
        claims (resolved or not)."""
        names: dict[str, tuple[str, int | None]] = {}
        single: set[str] = set()
        for item in syntax.imports:
            if item.kind == "type":
                single.add(item.local)
                target = self._type(f"{item.source}.{item.member}")
                if target is not None:  # `import a.B as C` (Kotlin) binds C to B
                    names[item.local] = self._located(target, item.member or item.local)
            elif item.kind == "import" and item.member is not None:
                owner = self._type(item.source)
                if owner is not None:
                    names[item.local] = (owner, self.modules[owner].members.get(item.member))
        return names, single

    def _located(self, path: str, name: str) -> tuple[str, int | None]:
        return (path, self.modules[path].definitions.get(name))

    def references(self, path: str) -> Iterator[Reference]:
        names = self.scope(path)
        for use in self.modules[path].uses:
            target = names.get(use.name)
            if target is not None:
                yield Reference(use.line, *target)

    def externals(self, path: str) -> set[str]:
        """Imported packages from outside the repository, by their first two name parts."""
        packages = set()
        for item in self.modules[path].imports:
            qualified = item.source if item.member is None else f"{item.source}.{item.member}"
            if item.source in self.packages or self._type(qualified) is not None:
                continue
            parts = item.source.split(".")
            if parts[0] in _PLATFORM:
                continue
            packages.add(".".join(parts[:2]))
        return packages
