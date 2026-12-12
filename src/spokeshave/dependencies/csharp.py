"""C#: namespaces, using directives and type references (SPEC §9.2.1).

A simple name refers, by precedence, to a type of the file's namespace or an enclosing one (the
innermost first), else to a `using` alias, else to a type of a namespace imported with `using`
(also `global using`, from any file of the repository), else to a member of a type imported with
`using static`. A name that is ambiguous at the level that decides it creates no edge. A type
declared in several files (`partial`) is ambiguous too.

C# writes types, methods and properties alike in PascalCase. To under-report rather than
over-report, a file's own members, parameters, locals and type parameters shadow imported names.

Not resolved: fully qualified names in code, extension methods, and members inherited from a base
type in another file.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.java import JavaResolver
from spokeshave.dependencies.syntax import Import, ModuleSyntax, Use, captures, line, parser, text

LANGUAGES = ("csharp",)

_QUERY = """
(using_directive) @using
[(namespace_declaration name: (_) @namespace)
 (file_scoped_namespace_declaration name: (_) @namespace)]
(identifier) @id
(type_parameter name: (identifier) @local)
(parameter name: (identifier) @local)
(variable_declarator name: (identifier) @local)
(foreach_statement left: (identifier) @local)
(catch_declaration name: (identifier) @local)
"""
_TYPES = frozenset(
    {
        "class_declaration",
        "struct_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "record_struct_declaration",
        "delegate_declaration",
    }
)
_MEMBERS = frozenset(
    {
        "method_declaration",
        "property_declaration",
        "event_declaration",
        "field_declaration",
        "event_field_declaration",
        "constant_declaration",
    }
)
# Identifiers that are names being declared, members after a dot, or parts of a using or
# namespace name: never uses of a type.
_NOT_USES = {
    "member_access_expression": "name",
    "qualified_name": "name",
    "named_argument": "name",
}
_PLATFORM = ("System", "Microsoft.Win32", "Microsoft.CSharp", "Microsoft.VisualBasic")


def parse(source: str) -> ModuleSyntax:
    """Read the namespace, using directives, types, members and type references of a C# file."""
    root = parser("c_sharp").parse(source.encode("utf-8")).root_node
    found = captures("c_sharp", _QUERY, root)
    namespace = next((text(node) for node in found.get("namespace", [])), "")
    types, nested, members = _declarations(root)
    shadowed = nested | members | {text(node) for node in found.get("local", [])}
    uses = [Use(text(node), (), line(node)) for node in found.get("id", []) if _is_use(node)]
    return ModuleSyntax(
        package=namespace,
        imports=tuple(item for node in found.get("using", []) if (item := _using(node))),
        definitions=types,
        uses=tuple(uses),
        members=_static_members(root),
        shadowed=frozenset(shadowed),
    )


def _using(node: Node) -> Import | None:
    """`using A.B;`, `global using A.B;`, `using X = A.B.C;` or `using static A.B.C;`."""
    words = {child.type for child in node.children}
    target = next(
        (
            child
            for child in node.children
            if child.type in ("qualified_name", "identifier")
            and node.field_name_for_child(node.children.index(child)) != "name"
        ),
        None,
    )
    if target is None:
        return None
    name = text(target)
    scope = "global-" if "global" in words else ""
    alias = node.child_by_field_name("name")
    if alias is not None and "=" in words:
        owner, _, member = name.rpartition(".")
        return Import(text(alias), owner, member, line(node), kind="type")
    if "static" in words:
        return Import("", name, None, line(node), kind=f"{scope}static-star")
    return Import("", name, None, line(node), kind=f"{scope}star")


def _is_use(node: Node) -> bool:
    """A capitalised identifier in code that may name a type of another file."""
    name = text(node)
    parent = node.parent
    if not name[:1].isupper() or parent is None:
        return False
    if any(
        kind in ("using_directive", "namespace_declaration", "file_scoped_namespace_declaration")
        for kind in _kinds(node)
    ):
        return False
    field = parent.field_name_for_child(parent.children.index(node))
    if field == "name" and parent.type not in ("generic_name",):
        return False  # a declaration's own name, or a member after a dot
    if parent.type == "qualified_name":  # only the leftmost part of `Outer.Inner`
        return field == "qualifier" and parent.children[0].start_byte == node.start_byte
    return _NOT_USES.get(parent.type) != field


def _kinds(node: Node) -> Iterator[str]:
    parent = node.parent
    while parent is not None:
        yield parent.type
        parent = parent.parent


def _declarations(root: Node) -> tuple[dict[str, int], set[str], set[str]]:
    """Top-level types by name, nested types, and every member name the file declares."""
    types: dict[str, int] = {}
    nested: set[str] = set()
    members: set[str] = set()
    pending = [(child, 0) for child in root.children]
    while pending:
        node, depth = pending.pop()
        if node.type in _TYPES:
            name = node.child_by_field_name("name")
            if name is not None:
                (nested.add(text(name)) if depth else types.setdefault(text(name), line(node)))
            depth += 1
        elif node.type in _MEMBERS:
            members |= _member_names(node)
        pending += [(child, depth) for child in node.children]
    return types, nested, members


def _member_names(node: Node) -> set[str]:
    name = node.child_by_field_name("name")
    if name is not None:
        return {text(name)}
    declarators = [
        child
        for declaration in node.children
        if declaration.type == "variable_declaration"
        for child in declaration.children
        if child.type == "variable_declarator"
    ]
    return {text(found) for item in declarators if (found := item.child_by_field_name("name"))}


def _static_members(root: Node) -> dict[str, int]:
    """Members of top-level types, for `using static`."""
    found: dict[str, int] = {}
    pending = list(root.children)
    while pending:
        node = pending.pop()
        if node.type in _TYPES:
            body = node.child_by_field_name("body")
            for member in body.children if body is not None else []:
                if member.type in _MEMBERS:
                    for name in _member_names(member):
                        found.setdefault(name, line(member))
        elif (
            node.type in ("namespace_declaration", "declaration_list")
            or node.type == "file_scoped_namespace_declaration"
        ):
            pending += node.children
    return found


class CSharpResolver(JavaResolver):
    """Resolves C# type names to the files that declare them."""

    def __init__(self, modules: Mapping[str, ModuleSyntax]) -> None:
        super().__init__(modules)
        self.global_usings = tuple(
            item
            for syntax in modules.values()
            for item in syntax.imports
            if item.kind.startswith("global-")
        )

    def scope(self, path: str) -> dict[str, tuple[str, int | None]]:
        """Each name the file can use, decided by the highest level that knows it."""
        syntax = self.modules[path]
        decided: dict[str, tuple[str, int | None] | None] = {}
        for layer in self._layers(path, syntax):
            for name, targets in layer.items():
                if name not in decided:
                    decided[name] = next(iter(targets)) if len(targets) == 1 else None
        for name in syntax.shadowed | set(syntax.definitions):
            decided.pop(name, None)
        return {name: target for name, target in decided.items() if target is not None}

    def _layers(
        self, path: str, syntax: ModuleSyntax
    ) -> Iterator[dict[str, set[tuple[str, int | None]]]]:
        """Candidates per name, highest precedence first."""
        parts = syntax.package.split(".") if syntax.package else []
        for length in range(len(parts), -1, -1):  # this namespace, then the enclosing ones
            namespace = ".".join(parts[:length])
            yield {
                name: {self._located(target, name) for target in paths}
                for name, paths in self.packages.get(namespace, {}).items()
                if path not in paths
            }
        imports = (*syntax.imports, *self.global_usings)
        yield self._aliases(imports)
        yield self._namespaces(imports, "star")
        yield self._statics(imports)

    def _aliases(self, imports: tuple[Import, ...]) -> dict[str, set[tuple[str, int | None]]]:
        found: dict[str, set[tuple[str, int | None]]] = {}
        for item in imports:
            target = self._type(f"{item.source}.{item.member}") if item.kind == "type" else None
            if target is not None:
                found[item.local] = {self._located(target, item.member or item.local)}
        return found

    def _namespaces(
        self, imports: tuple[Import, ...], kind: str
    ) -> dict[str, set[tuple[str, int | None]]]:
        found: dict[str, set[tuple[str, int | None]]] = defaultdict(set)
        for item in imports:
            if item.kind.removeprefix("global-") == kind:
                for name, paths in self.packages.get(item.source, {}).items():
                    found[name] |= {self._located(target, name) for target in paths}
        return found

    def _statics(self, imports: tuple[Import, ...]) -> dict[str, set[tuple[str, int | None]]]:
        found: dict[str, set[tuple[str, int | None]]] = defaultdict(set)
        for item in imports:
            owner = self._type(item.source) if item.kind.endswith("static-star") else None
            if owner is not None:
                for member, member_line in self.modules[owner].members.items():
                    found[member].add((owner, member_line))
        return found

    def references(self, path: str) -> Iterator[Reference]:
        names = self.scope(path)
        for use in self.modules[path].uses:
            target = names.get(use.name)
            if target is not None:
                yield Reference(use.line, *target)

    def externals(self, path: str) -> set[str]:
        """Imported namespaces from outside the repository, by their first two name parts."""
        found = set()
        for item in self.modules[path].imports:
            source = f"{item.source}.{item.member}" if item.kind == "type" else item.source
            if item.source in self.packages or self._type(source) is not None:
                continue
            if any(source == root or source.startswith(f"{root}.") for root in _PLATFORM):
                continue
            found.add(".".join(source.split(".")[:2]))
        return found
