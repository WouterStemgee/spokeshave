"""PHP: namespaces, `use` imports and class and function references (SPEC §9.2.1).

Declarations are indexed by their fully qualified name, so no autoloader configuration is needed.
A class name resolves as PHP resolves it: `\\A\\B` is fully qualified; `A\\B` starts at an
imported alias `A` or else at the current namespace; `B` is an imported alias or a class of the
current namespace. A function name resolves the same way, and an unqualified one falls back to the
global namespace. Class names ignore case. A name declared in several files creates no edge.

Not resolved: dynamic names (`new $class`, `$f()`), `include` and `require` of files, and methods
reached through a variable.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.syntax import Import, ModuleSyntax, Use, line, parser, text

LANGUAGES = ("php",)
_TYPES = frozenset(
    {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"}
)
_SPECIAL = frozenset({"self", "static", "parent"})
_FUNCTION = "function"  # the member marking a function call among the uses


def parse(source: str) -> ModuleSyntax:
    """Read a PHP file's namespace, `use` imports, declarations and references."""
    root = parser("php").parse(source.encode("utf-8")).root_node
    reader = _Reader()
    reader.read(root)
    return ModuleSyntax(
        package=reader.first_namespace,
        imports=tuple(reader.imports),
        definitions=reader.definitions,
        uses=tuple(reader.uses),
    )


class _Reader:
    """Walks a file once, tracking the namespace in effect."""

    def __init__(self) -> None:
        self.namespace = ""
        self.first_namespace: str = ""
        self.imports: list[Import] = []
        self.definitions: dict[str, int] = {}  # `class:A\\B` and `function:a\\f`, lower case
        self.uses: list[Use] = []

    def read(self, node: Node) -> None:
        for child in node.children:
            self._statement(child)

    def _statement(self, node: Node) -> None:
        if node.type == "namespace_definition":
            self._namespace(node)
        elif node.type == "namespace_use_declaration":
            self.imports += _imports(node)  # always fully qualified
        else:
            self._declarations(node)
            self._references(node)

    def _namespace(self, node: Node) -> None:
        name = node.child_by_field_name("name")
        self.namespace = text(name).strip("\\") if name is not None else ""
        if not self.first_namespace:
            self.first_namespace = self.namespace
        body = node.child_by_field_name("body")
        if body is not None:  # `namespace A { ... }`
            self.read(body)

    def _declarations(self, node: Node) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        qualified = _join(self.namespace, text(name)).lower()
        if node.type in _TYPES:
            self.definitions.setdefault(f"class:{qualified}", line(node))
        elif node.type == "function_definition":
            self.definitions.setdefault(f"function:{qualified}", line(node))

    def _references(self, node: Node) -> None:
        pending = [node]
        while pending:
            current = pending.pop()
            reference = _reference(current)
            if reference is not None:
                kind, name = reference
                self.uses.append(Use(f"{self.namespace}|{name}", kind, line(current)))
            pending.extend(current.children)


def _imports(node: Node) -> list[Import]:
    """`use A\\B;`, `use A\\B as C;`, `use A\\{B, C as D};`, `use function A\\f;`."""
    kind = "class"
    prefix = ""
    found: list[Import] = []
    for child in node.children:
        if child.type in ("function", "const"):
            kind = child.type
        elif child.type == "namespace_name":  # the prefix of a group
            prefix = text(child)
        elif child.type == "namespace_use_clause":
            found += _clause(child, prefix, kind)
        elif child.type == "namespace_use_group":
            clauses = [item for item in child.children if item.type == "namespace_use_clause"]
            found += [entry for clause in clauses for entry in _clause(clause, prefix, kind)]
    return found


def _clause(node: Node, prefix: str, kind: str) -> list[Import]:
    own = node.child_by_field_name("type")
    if own is not None:
        kind = text(own)
    target = next(
        (child for child in node.children if child.type in ("qualified_name", "name")), None
    )
    if target is None:
        return []
    full = _join(prefix, text(target)).strip("\\")
    alias = node.child_by_field_name("alias")
    local = text(alias) if alias is not None else full.rsplit("\\", 1)[-1]
    return [Import(local, full, None, line(node), kind=kind)]


def _reference(node: Node) -> tuple[tuple[str, ...], str] | None:
    """A class or function a node names: (members, name), with members `("function",)` for a
    function call."""
    if node.type not in ("name", "qualified_name"):
        return None
    parent = node.parent
    if parent is None or parent.type in {"qualified_name", "namespace_name"}:
        return None
    name = text(node)
    if name.lower() in _SPECIAL:
        return None
    field = parent.field_name_for_child(parent.children.index(node))
    if parent.type == "function_call_expression" and field == "function":
        return ((_FUNCTION,), name)
    if _names_class(parent, field):
        return ((), name)
    return None


def _names_class(parent: Node, field: str | None) -> bool:
    if parent.type in ("named_type", "base_clause", "class_interface_clause", "catch_clause"):
        return True
    if parent.type == "object_creation_expression":
        return True
    if parent.type in ("scoped_call_expression", "class_constant_access_expression"):
        return field == "scope" or parent.children[0].type in ("name", "qualified_name")
    if parent.type in ("use_declaration", "attribute"):  # a trait used in a class; an attribute
        return True
    return parent.type == "binary_expression" and any(
        child.type == "instanceof" for child in parent.children
    )


def _join(prefix: str, name: str) -> str:
    return f"{prefix}\\{name}" if prefix else name


class PhpResolver:
    """Resolves PHP class and function names to the files that declare them."""

    def __init__(self, modules: Mapping[str, ModuleSyntax]) -> None:
        self.modules = modules
        self.declared: dict[str, set[tuple[str, int]]] = defaultdict(set)
        for path, syntax in modules.items():
            for key, declared_line in syntax.definitions.items():
                self.declared[key].add((path, declared_line))

    def references(self, path: str) -> Iterator[Reference]:
        syntax = self.modules[path]
        aliases = {(item.kind, item.local.lower()): item.source for item in syntax.imports}
        for use in syntax.uses:
            namespace, _, name = use.name.partition("|")
            kind = "function" if use.members == (_FUNCTION,) else "class"
            for candidate in _candidates(name, namespace, kind, aliases):
                found = self.declared.get(f"{kind}:{candidate.lower()}")
                if found:
                    if len(found) == 1:
                        target, target_line = next(iter(found))
                        if target != path:
                            yield Reference(use.line, target, target_line)
                    break  # the name is decided, even when ambiguous or the file's own

    def externals(self, path: str) -> set[str]:
        """Imported namespaces from outside the repository, by their first two parts."""
        found = set()
        for item in self.modules[path].imports:
            key = f"{'function' if item.kind == 'function' else 'class'}:{item.source.lower()}"
            if item.kind == "const" or key in self.declared:
                continue
            parts = item.source.split("\\")
            if len(parts) > 1:
                found.add("\\".join(parts[:2]))
        return found


def _candidates(
    name: str, namespace: str, kind: str, aliases: Mapping[tuple[str, str], str]
) -> list[str]:
    """The fully qualified names a reference may mean, in PHP's order."""
    if name.startswith("\\"):
        return [name.strip("\\")]
    first, _, rest = name.partition("\\")
    if rest:  # qualified: an alias of the first part, else relative to the namespace
        target = aliases.get(("class", first.lower()))
        return [f"{target}\\{rest}" if target else _join(namespace, name)]
    imported = aliases.get((kind, name.lower()))
    if imported:
        return [imported]
    if kind == "function":  # unqualified functions fall back to the global namespace
        return [_join(namespace, name), name] if namespace else [name]
    return [_join(namespace, name)]
