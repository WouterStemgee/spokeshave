"""Rust: crates, modules, `use` declarations and paths (SPEC §9.2.1).

Each file is a module of a crate. The crate is that of the nearest `Cargo.toml` (its
`[package] name`, or `[lib] name`), and the module path comes from the file's place under `src/`:
`src/lib.rs` and `src/main.rs` are the crate root, `src/a.rs` and `src/a/mod.rs` are `a`, and
`src/a/b.rs` is `a::b`. Files under `src/bin/` are crate roots of their own. Inline modules
(`mod x { ... }`) belong to their file.

A path in code (`Settings::load`, `crate::db::connect`, `helpers::go`) or a type resolves through
the file's `use` declarations (with `as` aliases and `*` globs), its child modules, `crate::`,
`self::`, `super::` and the other crates of the workspace, following re-exports (`pub use`) to the
defining module.

Not resolved: macros and what they expand to, method calls on values (`value.method()`), trait
methods called through a type, and modules declared with a `#[path]` attribute.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath

from tree_sitter import Node

from spokeshave.dependencies.graph import Reference
from spokeshave.dependencies.syntax import Import, ModuleSyntax, Use, line, parser, text

LANGUAGES = ("rust",)
_ITEMS = frozenset(
    {
        "function_item",
        "struct_item",
        "enum_item",
        "union_item",
        "trait_item",
        "type_item",
        "const_item",
        "static_item",
        "macro_definition",
    }
)
_PLATFORM = frozenset({"std", "core", "alloc", "proc_macro", "test"})
_DEPTH = 8  # re-exports followed at most this deep


def parse(source: str) -> ModuleSyntax:
    """Read a Rust file's items (also of inline modules, as `inner::Item`), child modules, `use`
    declarations and the paths and types it uses."""
    root = parser("rust").parse(source.encode("utf-8")).root_node
    reader = _Reader()
    reader.read(root, ())
    return ModuleSyntax(
        imports=tuple(reader.imports),
        definitions=reader.definitions,
        uses=tuple(reader.uses),
        members=reader.modules,
        shadowed=frozenset(reader.locals),
    )


class _Reader:
    """Walks a file once, keeping track of the inline module it is in."""

    def __init__(self) -> None:
        self.imports: list[Import] = []
        self.definitions: dict[str, int] = {}
        self.modules: dict[str, int] = {}  # child modules declared with `mod x;`, by name
        self.uses: list[Use] = []
        self.locals: set[str] = set()

    def read(self, node: Node, inner: tuple[str, ...]) -> None:
        for child in node.children:
            self._item(child, inner)

    def _item(self, node: Node, inner: tuple[str, ...]) -> None:
        prefix = "::".join(inner)
        if node.type == "use_declaration":
            argument = node.child_by_field_name("argument")
            if argument is not None:
                for local, path, kind in _use_tree(argument, ""):
                    self.imports.append(Import(local, f"{prefix}|{path}", None, line(node), kind))
            return
        if node.type == "mod_item":
            self._module(node, inner)
            return
        name = node.child_by_field_name("name")
        if node.type in _ITEMS and name is not None:
            self.definitions.setdefault(_qualified(inner, text(name)), line(node))
        self._uses(node)

    def _module(self, node: Node, inner: tuple[str, ...]) -> None:
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name is None:
            return
        if body is None:  # `mod x;`: a child module in its own file
            if not inner:
                self.modules.setdefault(text(name), line(node))
            return
        self.definitions.setdefault(_qualified(inner, text(name)), line(node))
        self.read(body, (*inner, text(name)))

    def _uses(self, node: Node) -> None:
        """Paths and types in an item, and the names its bindings shadow."""
        pending = [node]
        while pending:
            current = pending.pop()
            if current.type == "scoped_identifier" and _outermost(current):
                path = _path_parts(current)
                if path:
                    self.uses.append(Use(path[0], tuple(path[1:]), line(current)))
                continue
            if current.type in ("type_identifier", "identifier") and _is_use(current):
                self.uses.append(Use(text(current), (), line(current)))
            if current.type in ("let_declaration", "parameter", "closure_parameters"):
                self.locals |= _bindings(current)
            if current.type == "macro_invocation":
                continue  # macro bodies are token trees, not paths
            pending.extend(current.children)


def _qualified(inner: tuple[str, ...], name: str) -> str:
    return "::".join((*inner, name))


def _use_tree(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    """(local name, path, kind) for each name a use tree binds; kind `star` for a glob."""
    reader = _USE_TREES.get(node.type)
    if reader is not None:
        yield from reader(node, prefix)


def _use_name(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    name = text(node)
    if name == "self":  # `use a::b::{self}` binds `b`
        yield prefix.rsplit("::", 1)[-1], prefix, "import"
    else:
        yield name, _join(prefix, name), "import"


def _use_scoped(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    yield text(node.child_by_field_name("name")), _join(prefix, text(node)), "import"


def _use_alias(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    path, alias = node.child_by_field_name("path"), node.child_by_field_name("alias")
    if path is not None and alias is not None and text(alias) != "_":
        yield text(alias), _join(prefix, text(path)), "import"


def _use_glob(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    base = next((child for child in node.children if child.type not in {"::", "*"}), None)
    yield "", _join(prefix, text(base)) if base is not None else prefix, "star"


def _use_scoped_list(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    path, items = node.child_by_field_name("path"), node.child_by_field_name("list")
    if items is not None:
        yield from _use_tree(items, _join(prefix, text(path)) if path is not None else prefix)


def _use_list(node: Node, prefix: str) -> Iterator[tuple[str, str, str]]:
    for child in node.children:
        if child.type not in ("{", "}", ","):
            yield from _use_tree(child, prefix)


_USE_TREES: dict[str, Callable[[Node, str], Iterator[tuple[str, str, str]]]] = {
    "identifier": _use_name,
    "self": _use_name,
    "crate": _use_name,
    "super": _use_name,
    "scoped_identifier": _use_scoped,
    "use_as_clause": _use_alias,
    "use_wildcard": _use_glob,
    "scoped_use_list": _use_scoped_list,
    "use_list": _use_list,
}


def _join(prefix: str, path: str) -> str:
    return f"{prefix}::{path}" if prefix else path


def _outermost(node: Node) -> bool:
    parent = node.parent
    return parent is None or parent.type not in ("scoped_identifier", "scoped_type_identifier")


def _path_parts(node: Node) -> list[str]:
    return [part for part in re.split(r"\s*::\s*", text(node)) if part and "<" not in part]


def _is_use(node: Node) -> bool:
    """A type, or a function called by a bare name (`connect()`), that may be imported."""
    parent = node.parent
    if parent is None:
        return False
    if node.type == "type_identifier":
        field = parent.field_name_for_child(parent.children.index(node))
        return not (field == "name" and parent.type.endswith(("_item", "_parameter")))
    if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
        return True
    if parent.type == "struct_expression":
        return True
    # A capitalised name used as a value: a unit struct, an enum variant or a constant; not the
    # name a binding or a field declares.
    name = text(node)
    field = parent.field_name_for_child(parent.children.index(node))
    if field in ("pattern", "name", "field", "alias"):
        return False
    return name[:1].isupper() and parent.type not in _BINDING_PARENTS


_BINDING_PARENTS = frozenset(
    {
        "field_expression",
        "field_initializer",
        "shorthand_field_initializer",
        "use_as_clause",
        "tuple_struct_pattern",
        "struct_pattern",
        "attribute",
        "meta_item",
        "token_tree",
    }
)


def _bindings(node: Node) -> set[str]:
    pattern = node.child_by_field_name("pattern")
    found = {text(item) for item in _identifiers(pattern)} if pattern is not None else set()
    if node.type == "closure_parameters":
        found |= {text(item) for item in _identifiers(node)}
    return found


def _identifiers(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type == "identifier":
            yield current
        pending.extend(current.children)


# -- resolution --------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Module:
    crate: str
    path: tuple[str, ...]


class RustResolver:
    """Resolves Rust paths to the files that define the items they name."""

    def __init__(self, modules: Mapping[str, ModuleSyntax], config_files: Mapping[str, bytes]):
        self.syntax = modules
        crates = _crates(config_files)
        self.place: dict[str, _Module] = {}
        self.files: dict[tuple[str, tuple[str, ...]], str] = {}
        for path in sorted(modules):
            found = _module_of(path, crates)
            if found is not None:
                self.place[path] = found
                self.files.setdefault((found.crate, found.path), path)
        self.crates = {crate for crate, _ in self.files}

    def references(self, path: str) -> Iterator[Reference]:
        module = self.place.get(path)
        if module is None:
            return
        shadowed = self.syntax[path].shadowed
        for use in self.syntax[path].uses:
            if use.name in shadowed and not use.members:
                continue
            target = self._resolve(module, (use.name, *use.members), _DEPTH)
            if target is not None and target[0] != path:
                yield Reference(use.line, *target)

    def externals(self, path: str) -> set[str]:
        """Crates outside the repository that the file names in a `use`, other than the standard
        library."""
        module = self.place.get(path)
        found = set()
        for item in self.syntax[path].imports:
            first = item.source.split("|", 1)[1].split("::", 1)[0]
            if first in ("crate", "self", "super") or first in _PLATFORM or first in self.crates:
                continue
            if module is not None and next(self._meanings(module, first, globs=False), None):
                continue
            found.add(first)
        return found

    def _resolve(
        self, module: _Module, parts: tuple[str, ...], depth: int
    ) -> tuple[str, int | None] | None:
        """The file (and line) of the item a path names, seen from a module."""
        if depth <= 0 or not parts:
            return None
        head, rest = parts[0], parts[1:]
        anchor = {
            "crate": _Module(module.crate, ()),
            "self": module,
            "super": _Module(module.crate, module.path[:-1]),
        }.get(head)
        if anchor is not None:
            return self._within(anchor, rest, depth)
        found = self._first(module, head, rest, depth)
        if found is not None:
            return found
        if head in self.crates:
            return self._within(_Module(head, ()), rest, depth)
        return None

    def _within(
        self, module: _Module, parts: tuple[str, ...], depth: int
    ) -> tuple[str, int | None] | None:
        """A path inside a module: through child modules, then an item, a binding or a glob."""
        file = self.files.get((module.crate, module.path))
        if file is None:
            return None
        if not parts:
            return (file, None)
        if parts[0] == "super":  # `super::super::x` climbs again
            return self._within(_Module(module.crate, module.path[:-1]), parts[1:], depth)
        return self._first(module, parts[0], parts[1:], depth)

    def _first(
        self, module: _Module, name: str, rest: tuple[str, ...], depth: int
    ) -> tuple[str, int | None] | None:
        """The first meaning of a name in a module that resolves the rest of the path."""
        for meaning in self._meanings(module, name, globs=True):
            found = self._from(meaning, rest, depth)
            if found is not None:
                return found
        return None

    def _meanings(self, module: _Module, name: str, *, globs: bool) -> Iterator[_Meaning]:
        """What a name can mean in a module, by precedence: its own item, a child module, a
        `use` binding, then (with `globs`) each glob import that may provide it."""
        file = self.files.get((module.crate, module.path))
        if file is None:
            return
        syntax = self.syntax[file]
        if name in syntax.definitions:
            yield (file, syntax.definitions[name])
            return
        if (module.crate, (*module.path, name)) in self.files:
            yield (_Module(module.crate, (*module.path, name)), "")
            return
        bound = [item for item in syntax.imports if item.local == name and item.kind == "import"]
        if bound:
            yield (module, bound[0].source.split("|", 1)[1])
            return
        for item in syntax.imports if globs else ():
            if item.kind == "star":
                yield (module, f"{item.source.split('|', 1)[1]}::{name}")

    def _from(self, meaning: _Meaning, rest: tuple[str, ...], depth: int) -> _Target | None:
        first, second = meaning
        if isinstance(first, str):  # an item of a file
            return (first, second if isinstance(second, int) else None)
        if not isinstance(second, str):
            return None
        if second == "":  # a child module
            return self._within(first, rest, depth)
        parts = tuple(part for part in second.split("::") if part)
        return self._resolve(first, (*parts, *rest), depth - 1)


_Target = tuple[str, int | None]
_Meaning = tuple[str, int | None] | tuple[_Module, str]


def _crates(config_files: Mapping[str, bytes]) -> dict[str, str]:
    """Crate names by the folder of their `Cargo.toml`, as Rust code writes them."""
    crates: dict[str, str] = {}
    for path, content in config_files.items():
        if PurePosixPath(path).name != "Cargo.toml":
            continue
        try:
            data = tomllib.loads(content.decode("utf-8", "replace"))
        except (tomllib.TOMLDecodeError, ValueError):
            continue
        name = (data.get("lib") or {}).get("name") or (data.get("package") or {}).get("name")
        if isinstance(name, str):
            crates[str(PurePosixPath(path).parent)] = name.replace("-", "_")
    return crates


def _module_of(path: str, crates: Mapping[str, str]) -> _Module | None:
    """A file's crate and module path, from the nearest `Cargo.toml` and its place in `src/`."""
    file = PurePosixPath(path)
    folder = next((str(parent) for parent in file.parents if str(parent) in crates), None)
    crate_dir = PurePosixPath(folder) if folder is not None else _crate_root(file)
    if crate_dir is None:
        return None
    crate = crates.get(str(crate_dir), f"<{crate_dir}>")
    try:
        parts = list(file.relative_to(crate_dir / "src").with_suffix("").parts)
    except ValueError:
        return None
    if parts[:1] == ["bin"]:
        return _Module(f"{crate}<bin:{'/'.join(parts[1:])}>", ())
    if parts and parts[-1] == "mod":
        parts.pop()
    if parts in (["lib"], ["main"]):
        parts = []
    return _Module(crate, tuple(parts))


def _crate_root(file: PurePosixPath) -> PurePosixPath | None:
    """Without a `Cargo.toml`: the folder above the nearest `src/`."""
    return next((parent.parent for parent in file.parents if parent.name == "src"), None)
