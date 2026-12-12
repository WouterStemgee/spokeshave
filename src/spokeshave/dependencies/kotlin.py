"""Kotlin: packages, imports and references (SPEC §9.2.1).

Kotlin resolves names as Java does: an explicitly imported declaration, else a declaration of the
same package, else one of a package imported with `*`. Besides classes, interfaces and objects,
top-level functions, properties and type aliases are declarations, so `import a.b.function` and a
call to a function of the same package resolve. Kotlin and Java files of one repository share one
index (see `java.JavaResolver`), so each can refer to the other's types.

Not resolved: fully qualified names in code, extension functions called on a receiver
(`value.extension()`), and members reached through inheritance.
"""

from __future__ import annotations

from tree_sitter import Node

from spokeshave.dependencies.syntax import (
    Import,
    ModuleSyntax,
    Use,
    captures,
    line,
    parser,
    text,
)

LANGUAGES = ("kotlin",)

_QUERY = """
(package_header (qualified_identifier) @package)
(import) @import
(user_type . (identifier) @type)
(call_expression . (identifier) @call)
(callable_reference (identifier) @call)
(navigation_expression . (identifier) @object)
(type_parameter (identifier) @parameter)
(variable_declaration (identifier) @local)
(parameter (identifier) @local)
(class_parameter (identifier) @local)
"""
_DECLARATIONS = ("class_declaration", "object_declaration", "type_alias", "function_declaration")


def parse(source: str) -> ModuleSyntax:
    """Read the package, imports, top-level declarations and references of a Kotlin file."""
    root = parser("kotlin").parse(source.encode("utf-8")).root_node
    found = captures("kotlin", _QUERY, root)
    package = next((text(node) for node in found.get("package", [])), "")
    locals_ = {text(node) for node in found.get("local", [])}
    definitions = _definitions(root)
    nested = _nested_types(root)
    uses = [Use(text(node), (), line(node)) for node in found.get("type", [])]
    uses += [
        Use(text(node), (), line(node))
        for node in found.get("call", [])
        if text(node) not in locals_
    ]
    uses += [
        Use(text(node), (), line(node)) for node in found.get("object", []) if _capitalised(node)
    ]
    return ModuleSyntax(
        package=package,
        imports=tuple(_import(node) for node in found.get("import", [])),
        definitions=definitions,
        uses=tuple(uses),
        shadowed=frozenset({text(node) for node in found.get("parameter", [])} | nested),
    )


def _import(node: Node) -> Import:
    """`import a.b.C`, `import a.b.C as D` (a type, object, function or property) or
    `import a.b.*`."""
    qualified = next(
        (child for child in node.children if child.type == "qualified_identifier"), None
    )
    name = text(qualified)
    if any(child.type == "*" for child in node.children):
        return Import("", name, None, line(node), kind="star")
    owner, _, member = name.rpartition(".")
    alias = next((text(child) for child in node.children if child.type == "identifier"), member)
    return Import(alias, owner, member, line(node), kind="type")


def _definitions(root: Node) -> dict[str, int]:
    """Top-level declarations: types, objects, type aliases, functions and properties."""
    found: dict[str, int] = {}
    for node in root.children:
        if node.type in _DECLARATIONS:
            name = next((child for child in node.children if child.type == "identifier"), None)
            if name is not None:
                found.setdefault(text(name), line(node))
        elif node.type == "property_declaration":
            for declaration in (c for c in node.children if c.type == "variable_declaration"):
                name = next((c for c in declaration.children if c.type == "identifier"), None)
                if name is not None:
                    found.setdefault(text(name), line(node))
    return found


def _nested_types(root: Node) -> set[str]:
    """Types declared inside other declarations: they shadow imported names of the same name."""
    nested: set[str] = set()
    stack = [child for node in root.children for child in node.children]
    while stack:
        node = stack.pop()
        if node.type in ("class_declaration", "object_declaration"):
            name = next((child for child in node.children if child.type == "identifier"), None)
            if name is not None:
                nested.add(text(name))
        stack.extend(node.children)
    return nested


def _capitalised(node: Node) -> bool:
    name = text(node)
    return bool(name) and name[0].isupper()
