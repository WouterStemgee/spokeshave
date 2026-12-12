"""JavaScript and TypeScript: ES modules, CommonJS and re-exports (SPEC §9.2.1)."""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath
from typing import Any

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
    unquote,
)

LANGUAGES = ("typescript", "javascript")
MAX_DEPTH = 8
# The order TypeScript and bundlers try extensions in.
EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".d.ts", ".js", ".jsx", ".mjs", ".cjs")
_TYPESCRIPT = (".ts", ".tsx", ".mts", ".cts")
_JS_TO_TS = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}

_QUERY = """
(import_statement) @import
(export_statement) @export
(call_expression function: (identifier) @require (#eq? @require "require")) @call
[(identifier) (shorthand_property_identifier)] @id
"""
_TYPE_QUERY = "(type_identifier) @id\n"  # TypeScript only: plain JavaScript has no types
_BINDER_QUERY = """
(formal_parameters) @binder
(arrow_function parameter: (identifier) @binder)
(catch_clause parameter: (_) @binder)
(for_in_statement left: (_) @binder)
(variable_declarator name: (_) @declared)
"""
_NOT_BINDING_FIELDS = ("value", "type", "right", "default")
_DECLARATIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "interface_declaration",
        "type_alias_declaration",
        "enum_declaration",
        "internal_module",
        "module",
    }
)
_NAME_PARENTS = _DECLARATIONS | {
    "variable_declarator",
    "method_definition",
    "public_field_definition",
    "required_parameter",
    "optional_parameter",
    "formal_parameters",
    "type_parameter",
}


def grammar_for(path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix == ".tsx":
        return "tsx"
    if suffix in (".ts", ".mts", ".cts"):
        return "typescript"
    return "javascript"


def parse(grammar: str, source: str) -> ModuleSyntax:
    """Read the imports, exports, top-level definitions and uses of imported names of a file."""
    root = parser(grammar).parse(source.encode("utf-8")).root_node
    query = _QUERY + _BINDER_QUERY + (_TYPE_QUERY if grammar != "javascript" else "")
    found = captures(grammar, query, root)
    imports = [
        *_es_imports(found.get("import", [])),
        *_exports(found.get("export", [])),
        *_requires(found.get("call", [])),
    ]
    statements = [
        (node.start_byte, node.end_byte)
        for node in found.get("import", []) + found.get("export", [])
        if node.type == "import_statement" or _forwards(node)
    ]
    shadowed, declarations = _bindings(found.get("binder", []), found.get("declared", []))
    bound = {item.local for item in imports if item.local and item.kind == "import"} - shadowed
    uses = [
        use
        for node in found.get("id", [])
        if text(node) in bound and (use := _use(node, [*statements, *declarations])) is not None
    ]
    definitions = _definitions(root, imports)
    return ModuleSyntax(
        imports=tuple(imports),
        definitions=definitions,
        uses=tuple(uses),
        shadowed=frozenset(shadowed),
    )


def _forwards(statement: Node) -> bool:
    """An export that only forwards names: `export {a}`, `export *` or `export default a`."""
    children = statement.children
    return any(child.type in ("export_clause", "*", "namespace_export") for child in children) or (
        any(child.type == "default" for child in children)
        and _default_identifier(statement) is not None
    )


def _default_identifier(statement: Node) -> Node | None:
    value = statement.child_by_field_name("value")
    return value if value is not None and value.type == "identifier" else None


def _bindings(binders: list[Node], declared: list[Node]) -> tuple[set[str], list[tuple[int, int]]]:
    """Names the file binds besides its imports (parameters, `catch` and loop variables, and
    declarations other than `require` bindings), and the spans of all declaration sites."""
    shadowed: set[str] = set()
    spans = [(node.start_byte, node.end_byte) for node in [*binders, *declared]]
    for node in binders:
        shadowed |= _names_in(node)
    for node in declared:
        declarator = node.parent
        value = declarator.child_by_field_name("value") if declarator is not None else None
        if not _is_require(value):
            shadowed |= _names_in(node)
    return shadowed, spans


def _is_require(node: Node | None) -> bool:
    if node is None or node.type != "call_expression":
        return False
    return text(node.child_by_field_name("function")) == "require"


def _names_in(node: Node) -> set[str]:
    """Identifiers a binding pattern binds; default values and type annotations are skipped."""
    names: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in ("identifier", "shorthand_property_identifier_pattern"):
            names.add(text(current))
            continue
        for index, child in enumerate(current.children):
            if current.field_name_for_child(index) not in _NOT_BINDING_FIELDS:
                stack.append(child)
    return names


def _source(statement: Node) -> str:
    return unquote(text(statement.child_by_field_name("source")))


def _es_imports(statements: list[Node]) -> Iterator[Import]:
    for statement in statements:
        source = _source(statement) or _import_require(statement)
        if not source:
            continue
        for clause in statement.children:
            if clause.type == "import_require_clause":  # import x = require("y")
                yield Import(text(clause.children[0]), source, None, line(clause))
            elif clause.type == "import_clause":
                yield from _clause_imports(clause, source)


def _clause_imports(clause: Node, source: str) -> Iterator[Import]:
    for child in clause.children:
        if child.type == "identifier":
            yield Import(text(child), source, "default", line(child))
        elif child.type == "namespace_import":
            names = [grand for grand in child.children if grand.type == "identifier"]
            if names:
                yield Import(text(names[0]), source, None, line(child))
        elif child.type == "named_imports":
            for specifier in child.children:
                if specifier.type == "import_specifier":
                    name = text(specifier.child_by_field_name("name"))
                    alias = text(specifier.child_by_field_name("alias")) or name
                    yield Import(alias, source, name, line(specifier))


def _import_require(statement: Node) -> str:
    for clause in statement.children:
        if clause.type == "import_require_clause":
            source = clause.child_by_field_name("source")
            strings = [child for child in clause.children if child.type == "string"]
            return unquote(text(source or (strings[0] if strings else None)))
    return ""


def _exports(statements: list[Node]) -> Iterator[Import]:
    for statement in statements:
        default = _default_identifier(statement)
        if default is not None and any(child.type == "default" for child in statement.children):
            local = text(default)
            yield Import(local, "", None, line(statement), kind="export", exported="default")
            continue
        source = _source(statement)
        for child in statement.children:
            if child.type == "*" and source:
                yield Import("", source, None, line(statement), kind="reexport-star")
            elif child.type == "namespace_export":
                names = [
                    grand for grand in child.children if grand.type in ("identifier", "string")
                ]
                exported = unquote(text(names[0])) if names else ""
                yield Import("", source, None, line(child), kind="reexport", exported=exported)
            elif child.type == "export_clause":
                yield from _export_clause(child, source)


def _export_clause(clause: Node, source: str) -> Iterator[Import]:
    for specifier in clause.children:
        if specifier.type != "export_specifier":
            continue
        name = unquote(text(specifier.child_by_field_name("name")))
        exported = unquote(text(specifier.child_by_field_name("alias"))) or name
        if source:
            yield Import("", source, name, line(specifier), kind="reexport", exported=exported)
        else:
            yield Import(name, "", None, line(specifier), kind="export", exported=exported)


def _requires(calls: list[Node]) -> Iterator[Import]:
    """`const x = require("y")` and `const { a, b: c } = require("y")`."""
    for call in calls:
        source = _required(call)
        declarator = call.parent
        if not source or declarator is None or declarator.type != "variable_declarator":
            continue
        name = declarator.child_by_field_name("name")
        if name is not None and name.type == "identifier":
            yield Import(text(name), source, None, line(name))
        elif name is not None and name.type == "object_pattern":
            yield from _destructured(name, source)


def _required(call: Node) -> str:
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.named_child_count != 1:
        return ""
    argument = arguments.named_children[0]
    return unquote(text(argument)) if argument.type == "string" else ""


def _destructured(pattern: Node, source: str) -> Iterator[Import]:
    for child in pattern.children:
        if child.type == "shorthand_property_identifier_pattern":
            yield Import(text(child), source, text(child), line(child))
        elif child.type == "pair_pattern":
            key = text(child.child_by_field_name("key"))
            value = child.child_by_field_name("value")
            if value is not None and value.type == "identifier":
                yield Import(text(value), source, key, line(child))


def _definitions(root: Node, imports: list[Import]) -> dict[str, int]:
    definitions: dict[str, int] = {}
    for node in root.children:
        declaration = node
        if node.type == "export_statement":
            default = any(child.type == "default" for child in node.children)
            if default and _default_identifier(node) is None:
                definitions.setdefault("default", line(node))
            declaration = node.child_by_field_name("declaration") or node
        _declared(declaration, definitions)
        if node.type == "expression_statement":
            _commonjs_export(node, definitions)
    return definitions


def _declared(node: Node, definitions: dict[str, int]) -> None:
    if node.type in _DECLARATIONS:
        name = node.child_by_field_name("name")
        if name is not None:
            definitions.setdefault(text(name), line(node))
    elif node.type in ("lexical_declaration", "variable_declaration"):
        for declarator in node.children:
            if declarator.type == "variable_declarator":
                name = declarator.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    definitions.setdefault(text(name), line(declarator))


def _commonjs_export(statement: Node, definitions: dict[str, int]) -> None:
    """`module.exports = ...`, `module.exports.x = ...` and `exports.x = ...`."""
    for assignment in statement.children:
        if assignment.type != "assignment_expression":
            continue
        target = text(assignment.child_by_field_name("left"))
        if target == "module.exports":
            definitions.setdefault("default", line(assignment))
        for prefix in ("module.exports.", "exports."):
            if target.startswith(prefix) and target[len(prefix) :].isidentifier():
                definitions.setdefault(target[len(prefix) :], line(assignment))


def _use(node: Node, statements: list[tuple[int, int]]) -> Use | None:
    if any(start <= node.start_byte < end for start, end in statements):
        return None
    parent = node.parent
    if parent is None:
        return None
    if parent.type in _NAME_PARENTS and (
        is_field(node, parent, "name") or parent.type in ("formal_parameters", "type_parameter")
    ):
        return None
    if parent.type in ("pair", "pair_pattern") and is_field(node, parent, "key"):
        return None
    members: tuple[str, ...] = ()
    if parent.type == "member_expression" and is_field(node, parent, "object"):
        members = (text(parent.child_by_field_name("property")),)
    elif parent.type == "nested_type_identifier" and is_field(node, parent, "module"):
        members = (text(parent.child_by_field_name("name")),)
    return Use(text(node), members, line(node))


# -- resolution --------------------------------------------------------------------------------

Target = tuple[str, int | None]
_Options = tuple[str, str, dict[str, Any]]  # config directory, baseUrl, paths


class JavaScriptResolver:
    """Resolves module specifiers to repository files: relative paths, `tsconfig` paths and
    workspace packages."""

    def __init__(
        self, modules: Mapping[str, ModuleSyntax], config_files: Mapping[str, bytes]
    ) -> None:
        self.modules = modules
        self.configs = {
            path: _json(data) for path, data in config_files.items() if _is_config(path)
        }
        self.packages = self._workspace_packages()
        self._nearest: dict[str, _Options | None] = {}
        self._resolved: dict[tuple[str, str], str | None] = {}
        self._members: dict[tuple[str, str], Target] = {}
        self._visiting: set[tuple[str, str]] = set()

    def _workspace_packages(self) -> dict[str, tuple[str, dict[str, Any]]]:
        """Workspace packages by name; a name that two manifests claim is left out."""
        claims: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        for path, manifest in self.configs.items():
            if PurePosixPath(path).name == "package.json":
                name = manifest.get("name")
                if isinstance(name, str) and name:
                    claims[name].append((posixpath.dirname(path), manifest))
        self.claimed = set(claims)  # every workspace name, ambiguous ones included
        return {name: found[0] for name, found in claims.items() if len(found) == 1}

    def resolve(self, importer: str, specifier: str) -> str | None:
        """The repository file a specifier refers to, or ``None`` (external or not found)."""
        key = (posixpath.dirname(importer), specifier)
        if key not in self._resolved:
            self._resolved[key] = self._resolve(importer, specifier)
        return self._resolved[key]

    def _resolve(self, importer: str, specifier: str) -> str | None:
        specifier = specifier.split("?", maxsplit=1)[0]
        if specifier.startswith((".", "/")):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
            return self._file(base, typescript=importer.endswith(_TYPESCRIPT))
        for candidate in self._aliases(importer, specifier):
            found = self._file(candidate)
            if found is not None:
                return found
        return self._workspace(specifier)

    def _file(self, base: str, *, typescript: bool = False) -> str | None:
        """The module a path names, trying extensions and `index` files. TypeScript resolves
        `./a.js` to `a.ts` before `a.js`."""
        if base.startswith("../") or base == "..":
            return None
        base = base.removeprefix("./")
        stem, suffix = posixpath.splitext(base)
        swapped = [stem + replacement for replacement in _JS_TO_TS.get(suffix, ())]
        candidates = [*swapped, base] if typescript else [base, *swapped]
        candidates += [base + extension for extension in EXTENSIONS]
        candidates += [posixpath.join(base, "index" + extension) for extension in EXTENSIONS]
        return next((candidate for candidate in candidates if candidate in self.modules), None)

    def _aliases(self, importer: str, specifier: str) -> Iterator[str]:
        """Candidate paths from the nearest `tsconfig.json` or `jsconfig.json`."""
        options = self._compiler_options(posixpath.dirname(importer) or ".")
        if options is None:
            return
        base_dir, base_url, paths = options
        root = posixpath.normpath(posixpath.join(base_dir, base_url)) if base_url else base_dir
        # TypeScript tries an exact pattern first, then the one with the longest prefix.
        ranked = sorted(paths.items(), key=lambda item: _pattern_rank(item[0]))
        for pattern, targets in ranked:
            match = _match(pattern, specifier)
            if match is None or not isinstance(targets, list):
                continue
            for target in targets:
                if isinstance(target, str):
                    yield posixpath.normpath(posixpath.join(root, target.replace("*", match, 1)))
        if base_url:
            yield posixpath.normpath(posixpath.join(root, specifier))

    def _compiler_options(self, directory: str) -> _Options | None:
        """The compiler options of the nearest `tsconfig.json` or `jsconfig.json` above a file."""
        if directory not in self._nearest:
            own = self._options_at(directory)
            parent = posixpath.dirname(directory) or "."
            self._nearest[directory] = (
                own if own is not None or directory == "." else self._compiler_options(parent)
            )
        return self._nearest[directory]

    def _options_at(self, directory: str) -> _Options | None:
        for name in ("tsconfig.json", "jsconfig.json"):
            path = posixpath.join(directory, name).removeprefix("./")
            if path in self.configs:
                return self._options(path, depth=0)
        return None

    def _options(self, path: str, depth: int) -> _Options:
        config = self.configs.get(path, {})
        directory = posixpath.dirname(path)
        options = config.get("compilerOptions")
        options = options if isinstance(options, dict) else {}
        base_url = str(options["baseUrl"]) if isinstance(options.get("baseUrl"), str) else ""
        paths: dict[str, Any] = options["paths"] if isinstance(options.get("paths"), dict) else {}
        extends = config.get("extends")
        if isinstance(extends, str) and extends.startswith(".") and depth < MAX_DEPTH:
            parent = posixpath.normpath(posixpath.join(directory, extends))
            if not parent.endswith(".json"):
                parent += ".json"
            if parent in self.configs:
                parent_dir, parent_base, parent_paths = self._options(parent, depth + 1)
                if not base_url and not paths:  # both inherited: relative to the parent
                    return (parent_dir, parent_base, parent_paths)
                if not base_url and parent_base:
                    return (parent_dir, parent_base, paths)
                if not paths:
                    paths = parent_paths
        return (directory, base_url, paths)

    def _workspace(self, specifier: str) -> str | None:
        for name, (directory, manifest) in self.packages.items():
            if specifier == name:
                return self._package_entry(directory, manifest)
            if specifier.startswith(name + "/"):
                return self._file(posixpath.join(directory, specifier[len(name) + 1 :]))
        return None

    def _package_entry(self, directory: str, manifest: dict[str, Any]) -> str | None:
        for field in ("source", "types", "typings", "module", "main"):
            value = manifest.get(field)
            if isinstance(value, str):
                found = self._file(posixpath.normpath(posixpath.join(directory, value)))
                if found is not None:
                    return found
        return self._file(posixpath.join(directory, "src", "index")) or self._file(
            posixpath.join(directory, "index")
        )

    def member(self, module: str, name: str) -> Target:
        """Where an exported name of a module is defined, following re-exports (memoised,
        cycle-safe)."""
        key = (module, name)
        if key in self._members:
            return self._members[key]
        if key in self._visiting:
            return (module, None)  # a re-export cycle: stop at this module
        self._visiting.add(key)
        try:
            found = self._member(module, name)
        finally:
            self._visiting.discard(key)
        self._members[key] = found
        return found

    def _member(self, module: str, name: str) -> Target:
        syntax = self.modules[module]
        if name in syntax.definitions and name != "default":
            return (module, syntax.definitions[name])
        for item in syntax.imports:
            found = self._exported(module, item, name)
            if found is not None:
                return found
        if name in syntax.definitions:
            return (module, syntax.definitions[name])
        stars = [
            found
            for item in syntax.imports
            if item.kind == "reexport-star"
            and (target := self.resolve(module, item.source)) is not None
            and (found := self.member(target, name))[1] is not None
        ]
        if len({found[0] for found in stars}) == 1:
            return stars[0]
        return (module, None)

    def _exported(self, module: str, item: Import, name: str) -> Target | None:
        if item.kind == "reexport" and item.exported == name:
            target = self.resolve(module, item.source)
            if target is None:
                return None
            return (target, None) if item.member is None else self.member(target, item.member)
        if item.kind == "export" and item.exported == name:
            local = item.local
            syntax = self.modules[module]
            if local in syntax.definitions:
                return (module, syntax.definitions[local])
            for binding in syntax.imports:
                if binding.kind == "import" and binding.local == local:
                    return self._binding(module, binding)
        return None

    def _binding(self, importer: str, item: Import) -> Target | None:
        target = self.resolve(importer, item.source)
        if target is None:
            return None
        if item.member is None:
            return (target, None)
        return self.member(target, item.member)

    def references(self, path: str) -> Iterator[Reference]:
        syntax = self.modules[path]
        bindings: dict[str, list[Import]] = defaultdict(list)
        for item in syntax.imports:
            if item.kind == "import" and item.local:
                bindings[item.local].append(item)
        for use in syntax.uses:
            targets = {self._use_target(path, item, use) for item in bindings.get(use.name, [])}
            if len(targets) == 1 and (target := targets.pop()) is not None:
                yield Reference(use.line, *target)

    def _use_target(self, path: str, item: Import, use: Use) -> Target | None:
        if item.member is None:
            module = self.resolve(path, item.source)
            if module is None:
                return None
            return self.member(module, use.members[0]) if use.members else (module, None)
        return self._binding(path, item)

    def _is_alias(self, importer: str, specifier: str) -> bool:
        """A specifier that a `paths` alias covers, even when it resolves to nothing."""
        patterns = _alias_patterns(self._compiler_options(posixpath.dirname(importer) or "."))
        return any(_match(pattern, specifier) is not None for pattern in patterns)

    def externals(self, path: str) -> set[str]:
        """Packages imported from outside the repository, by package name."""
        packages = set()
        for item in self.modules[path].imports:
            specifier = item.source
            if (
                not specifier
                or specifier.startswith((".", "/"))
                or specifier.startswith("node:")
                or self.resolve(path, specifier) is not None
                or self._is_alias(path, specifier)
            ):
                continue
            parts = specifier.split("/")
            name = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
            if name not in self.claimed:
                packages.add(name)
        return packages


def _pattern_rank(pattern: str) -> tuple[bool, int]:
    return ("*" in pattern, -len(pattern.split("*", 1)[0]))


def _alias_patterns(options: _Options | None) -> list[str]:
    return list(options[2]) if options is not None else []


def _match(pattern: str, specifier: str) -> str | None:
    if "*" not in pattern:
        return "" if pattern == specifier else None
    prefix, _, suffix = pattern.partition("*")
    if (
        specifier.startswith(prefix)
        and specifier.endswith(suffix)
        and len(specifier) >= len(prefix) + len(suffix)
    ):
        return specifier[len(prefix) : len(specifier) - len(suffix)]
    return None


def _is_config(path: str) -> bool:
    name = PurePosixPath(path).name
    return name in ("package.json", "tsconfig.json", "jsconfig.json") or (
        name.startswith("tsconfig.") and name.endswith(".json")
    )


_COMMENTS = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMAS = re.compile(r",(\s*[}\]])")


def _json(data: bytes) -> dict[str, Any]:
    """Parse JSON with comments and trailing commas, as `tsconfig.json` allows."""
    raw = data.decode("utf-8-sig", "replace")
    stripped = _COMMENTS.sub(lambda match: match.group(0) if match.group(0)[0] == '"' else "", raw)
    try:
        value = json.loads(_TRAILING_COMMAS.sub(r"\1", stripped))
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}
