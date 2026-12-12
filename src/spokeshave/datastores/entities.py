"""Data entities declared in source text, per framework (SPEC §9.2.3).

Each detector reads declarations only: a JPA `@Entity` class, a Django model, an SQLAlchemy or
SQLModel table class or `Table(...)`, an Entity Framework context's `DbSet<T>`, a TypeORM
`@Entity()` class, a Prisma `model`, or a `CREATE TABLE` or `CREATE VIEW` in a `.sql` file.
Nothing is run or connected to. Declarations are found in code without comments and string
literals (`Source.bare`), and their arguments are read from the same place with the literals
kept (`Source.code`), so text in a string or a comment never declares anything. An entity's line
is where code refers to it: the class definition line as the dependency resolver records it, so
references to the class can be told apart from other references to its module.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass

from spokeshave.datastores.source import Source

DEFAULT_STORE = "default"


@dataclass(frozen=True)
class Entity:
    """A data entity: what it is called, the table it maps to and the store it belongs to."""

    name: str
    table: str
    store: str
    framework: str
    path: str
    line: int
    origin: str = ""  # where it is declared, when not in its own file (an EF DbContext)

    @property
    def key(self) -> str:
        return f"{self.store}/{self.name}"


Definitions = Mapping[str, Mapping[str, int]]  # path -> class name -> definition line
Lines = tuple[tuple[str, str], ...]  # (bare, code) pairs of source lines


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _option(pattern: str, text: str) -> str | None:
    found = re.search(pattern, text)
    return found.group(1) if found else None


def snake(name: str) -> str:
    """`OrderItem` as `order_item`."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _closing(text: str, opening: int) -> int:
    """The index of the bracket that closes the one at `opening` (in text without literals)."""
    close = {"(": ")", "{": "}", "[": "]"}[text[opening]]
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == text[opening]:
            depth += 1
        elif text[index] == close:
            depth -= 1
            if depth == 0:
                return index
    return len(text)


def _top_level(args: str) -> str:
    """Arguments without what nested brackets hold, so `@Index(name = ...)` inside `@Table`
    does not name the table."""
    previous = None
    while previous != args:
        previous, args = args, re.sub(r"\([^()]*\)|\{[^{}]*\}", "", args)
    return args


def _class_line(definitions: Definitions, path: str, name: str, fallback: int) -> int:
    return definitions.get(path, {}).get(name, fallback)


# -- JPA (Java and Kotlin) ---------------------------------------------------------------------

_JPA_ENTITY = re.compile(r"@(?:(?:jakarta|javax)\.persistence\.)?Entity\b\s*(\()?")
_JPA_TABLE = re.compile(r"@(?:(?:jakarta|javax)\.persistence\.)?Table\s*\(")
_TYPE = re.compile(r"\b(?:class|interface)\s+(\w+)")


def jpa(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """`@Entity` classes. The table is `@Table(name)`, else `@Entity(name)`, else the class
    name; the store is `@Table(schema)`."""
    bare, start = source.bare, 0
    for declared in _TYPE.finditer(bare):
        lower = max(start, bare.rfind(";", 0, declared.start()) + 1)
        start = declared.end()
        entity = _JPA_ENTITY.search(bare, lower, declared.start())
        if entity is None:
            continue
        table = _JPA_TABLE.search(bare, lower, declared.start())
        options = _args(source, table.end() - 1) if table else ""
        named = _args(source, entity.end() - 1) if entity.group(1) else ""
        name = declared.group(1)
        yield Entity(
            name,
            _option(r'\bname\s*=\s*"([^"]+)"', options)
            or _option(r'\bname\s*=\s*"([^"]+)"', named)
            or name,
            _option(r'\bschema\s*=\s*"([^"]+)"', options) or DEFAULT_STORE,
            "jpa",
            source.path,
            _class_line(definitions, source.path, name, _line_at(bare, declared.start())),
        )


def _args(source: Source, opening: int) -> str:
    """The top-level arguments of a call or annotation, with their string literals."""
    return _top_level(source.code[opening + 1 : _closing(source.bare, opening)])


# -- Python: Django, SQLAlchemy, SQLModel ------------------------------------------------------

_PY_CLASS = re.compile(r"class\s+(\w+)\s*(?:\(([^)]*)\))?\s*:")
_PY_SCHEMA = r"""["']?schema["']?\s*[:=]\s*["']([^"']+)["']"""


@dataclass(frozen=True)
class _PyClass:
    """A top-level class: its name and bases, its own body lines (not those of classes or
    functions nested in it) and all its body lines."""

    name: str
    bases: str
    own: Lines
    body: Lines
    line: int


def python_classes(source: Source) -> Iterator[_PyClass]:
    bare, code = source.bare.split("\n"), source.code.split("\n")
    pairs = tuple(zip(bare, code, strict=True))
    for number, text in enumerate(bare):
        found = _PY_CLASS.match(text)
        if found is None:
            continue
        body = _block(pairs[number + 1 :], 0)
        indent = next((_indent(line) for line, _ in body if line.strip()), 0)
        own = tuple(pair for pair in body if pair[0].strip() and _indent(pair[0]) == indent)
        bases = _PY_CLASS.match(code[number])
        yield _PyClass(
            found.group(1), (bases.group(2) if bases else "") or "", own, body, number + 1
        )


def _block(lines: Lines, indent: int) -> Lines:
    """The lines up to the first non-blank line indented no deeper than `indent`."""
    taken = []
    for pair in lines:
        if pair[0].strip() and _indent(pair[0]) <= indent:
            break
        taken.append(pair)
    return tuple(taken)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _assigned(lines: Lines, name: str) -> str | None:
    """The string value of `name = "..."` on one of the lines."""
    for bare, code in lines:
        if re.match(rf"\s*{name}\s*(?::[^=]*)?=", bare):
            return _option(r"""=\s*["']([^"']+)["']""", code)
    return None


def _imports(source: Source, package: str) -> bool:
    return re.search(rf"^\s*(?:from|import)\s+{package}\b", source.bare, re.M) is not None


def python(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """SQLAlchemy and SQLModel table classes and `Table(...)` objects (Django models are found
    across files, by `django_models`)."""
    lines = definitions.get(source.path, {})
    sqlmodel_file = _imports(source, "sqlmodel")
    for declared in python_classes(source):
        tablename = _assigned(declared.own, "__tablename__")
        sqlmodel = sqlmodel_file and re.search(r"\btable\s*=\s*True\b", declared.bases)
        flask = re.search(r"\bdb\.Model\b", declared.bases)
        if not (tablename or sqlmodel or flask):
            continue
        default = declared.name.lower() if sqlmodel else snake(declared.name)
        yield Entity(
            declared.name,
            tablename or default,
            _option(_PY_SCHEMA, _table_args(declared)) or DEFAULT_STORE,
            "sqlmodel" if sqlmodel else "sqlalchemy",
            source.path,
            lines.get(declared.name, declared.line),
        )
    if _imports(source, "sqlalchemy"):
        yield from _core_tables(source, lines)


_CORE_TABLE = re.compile(r"^(\w+)\s*(?::[^=\n]*)?=\s*(?:\w+\.)*Table\(", re.M)
_METADATA = re.compile(r"""^\s*["']([^"']+)["']\s*,\s*(?:[\w.]*metadata\b|MetaData\(\))""", re.I)


def _core_tables(source: Source, lines: Mapping[str, int]) -> Iterator[Entity]:
    """`name = Table("table", metadata, ...)`: a table with a name and a metadata argument."""
    for found in _CORE_TABLE.finditer(source.bare):
        call = source.code[found.end() : _closing(source.bare, found.end() - 1)]
        named = _METADATA.match(call)
        if named is None:
            continue
        yield Entity(
            found.group(1),
            named.group(1),
            _option(_PY_SCHEMA, _top_level(call)) or DEFAULT_STORE,
            "sqlalchemy",
            source.path,
            lines.get(found.group(1), _line_at(source.bare, found.start())),
        )


def _table_args(declared: _PyClass) -> str:
    """The text of the class's own `__table_args__ = ...` and its continuation lines."""
    for index, pair in enumerate(declared.body):
        if pair in declared.own and re.match(r"\s*__table_args__\s*=", pair[0]):
            rest = _block(declared.body[index + 1 :], _indent(pair[0]))
            return "\n".join(code for _, code in (pair, *rest))
    return ""


_DJANGO_BASE = re.compile(r"\bmodels\.Model\b")


def django_models(sources: list[Source], definitions: Definitions) -> Iterator[Entity]:
    """Django models: top-level classes deriving `models.Model`, or another model class of the
    repository, in files that import Django, and not abstract or proxy. The table is
    `Meta.db_table`, else `<app label>_<model name>`."""
    classes = [
        (source, declared)
        for source in sources
        if _imports(source, "django")
        for declared in python_classes(source)
    ]
    models: set[str] = set()
    changed = True
    while changed:
        before = len(models)
        models |= {
            declared.name
            for _, declared in classes
            if _DJANGO_BASE.search(declared.bases)
            or set(re.findall(r"(?<![.\w])(\w+)(?![.\w])", declared.bases)) & models
        }
        changed = len(models) != before
    for source, declared in classes:
        meta = _meta(declared)
        options = "\n".join(bare for bare, _ in meta)
        if declared.name in models and not re.search(
            r"^\s*(?:abstract|proxy)\s*=\s*True\b", options, re.M
        ):
            yield _django(source, (declared, meta), definitions)


def _meta(declared: _PyClass) -> Lines:
    """The body of a model's own `class Meta`."""
    for index, pair in enumerate(declared.body):
        if pair in declared.own and re.match(r"\s*class\s+Meta\b", pair[0]):
            return _block(declared.body[index + 1 :], _indent(pair[0]))
    return ()


def _django(source: Source, model: tuple[_PyClass, Lines], definitions: Definitions) -> Entity:
    declared, meta = model
    app = _assigned(meta, "app_label") or _app(source.path)
    return Entity(
        declared.name,
        _assigned(meta, "db_table") or f"{app}_{declared.name.lower()}",
        DEFAULT_STORE,
        "django",
        source.path,
        _class_line(definitions, source.path, declared.name, declared.line),
    )


def _app(path: str) -> str:
    directory = posixpath.dirname(path)
    if posixpath.basename(directory) == "models":
        directory = posixpath.dirname(directory)
    return posixpath.basename(directory) or "app"


# -- Entity Framework (C#) ---------------------------------------------------------------------

_CONTEXT = re.compile(r"\bclass\s+(\w+)[^{;]*?:[^{;]*?\b\w*DbContext\b[^{;]*\{")
_DBSET = re.compile(r"\bDbSet\s*<\s*(?:[\w.]+\.)?(\w+)\s*>\s+(\w+)")
_CS_TABLE = re.compile(
    r"\[\s*(?:[\w.]+\.)?Table\s*\(\s*\"([^\"]+)\"[^\]]*\]\s*(?:\[[^\]]*\]\s*)*"
    r"(?:(?:public|internal|sealed|partial|abstract)\s+)*class\s+(\w+)"
)


def entity_framework(sources: list[Source], definitions: Definitions) -> Iterator[Entity]:
    """Each `DbSet<T>` property in the body of a `DbContext` class declares entity `T` in the
    context's store. The table is `[Table("...")]` on `T`, else the property name."""
    tables = {
        found.group(2): found.group(1)
        for source in sources
        for found in _CS_TABLE.finditer(source.code)
        if source.in_code(found.start())
    }
    for source in sources:
        for context in _CONTEXT.finditer(source.bare):
            end = _closing(source.bare, context.end() - 1)
            for found in _DBSET.finditer(source.bare, context.end(), end):
                yield _class_entity(
                    (found.group(1), tables.get(found.group(1), found.group(2)), context.group(1)),
                    definitions,
                    (source.path, _line_at(source.bare, found.start())),
                )


def _class_entity(
    names: tuple[str, str, str], definitions: Definitions, fallback: tuple[str, int]
) -> Entity:
    """An entity whose class is declared in the one module that defines that name, or, when
    no single module does, at the declaration that named it."""
    name, table, store = names
    declaring = [path for path, defined in definitions.items() if name in defined]
    path, line = (
        (declaring[0], definitions[declaring[0]][name]) if len(declaring) == 1 else fallback
    )
    return Entity(name, table, store, "entity-framework", path, line, origin=fallback[0])


# -- TypeORM and MikroORM (TypeScript and JavaScript) ------------------------------------------

_TS_ENTITY = re.compile(r"@Entity\s*\(")
_TS_CLASS = re.compile(
    r"\)\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)"
)


def typeorm(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """`@Entity()` classes; the table comes from the decorator's name, else the class name."""
    for found in _TS_ENTITY.finditer(source.bare):
        close = _closing(source.bare, found.end() - 1)
        declared = _TS_CLASS.match(source.bare, close)
        if declared is None:
            continue
        options, name = source.code[found.end() : close], declared.group(1)
        inner = options.strip()
        top = _top_level(inner[1 : inner.rfind("}")] if inner.startswith("{") else inner)
        yield Entity(
            name,
            _option(r"""^\s*["'`]([^"'`]+)["'`]""", options)
            or _option(r"""\bname\s*:\s*["'`]([^"'`]+)""", top)
            or snake(name),
            _option(r"""\bschema\s*:\s*["'`]([^"'`]+)""", top) or DEFAULT_STORE,
            "typeorm",
            source.path,
            _class_line(definitions, source.path, name, _line_at(source.bare, declared.start(1))),
        )


# -- schema files: Prisma and SQL --------------------------------------------------------------

_PRISMA_MODEL = re.compile(r"^[ \t]*model\s+(\w+)\s*\{(.*?)^[ \t]*\}", re.M | re.S)
_SQL_PART = r"(?:\[[^\]]+\]|\"[^\"]+\"|`[^`]+`|[\w$]+)"
_SQL_CREATE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?"
    rf"(?:MATERIALIZED\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?({_SQL_PART}(?:\.{_SQL_PART})?)",
    re.I,
)


def prisma(path: str, text: str) -> Iterator[Entity]:
    """Prisma models; the table comes from `@@map`, the store from `@@schema`."""
    for found in _PRISMA_MODEL.finditer(_without_comments(text, r"//[^\n]*")):
        body = found.group(2)
        yield Entity(
            found.group(1),
            _option(r'@@map\(\s*"([^"]+)"', body) or found.group(1),
            _option(r'@@schema\(\s*"([^"]+)"', body) or DEFAULT_STORE,
            "prisma",
            path,
            _line_at(text, found.start(1)),
        )


def sql_file(path: str, text: str) -> Iterator[Entity]:
    """Tables and views a `.sql` file creates; a schema qualifier names the store."""
    for found in _SQL_CREATE.finditer(_without_comments(text, r"--[^\n]*|/\*.*?\*/")):
        schema, table = split_name(found.group(1))
        if table:
            yield Entity(
                table, table, schema or DEFAULT_STORE, "sql", path, _line_at(text, found.start())
            )


_NAME_PART = re.compile(r"\[([^\]]*)\]|\"([^\"]*)\"|`([^`]*)`|([^.\[\]\"`]+)")


def split_name(raw: str) -> tuple[str | None, str | None]:
    """A possibly schema-qualified SQL name, unquoted; `None` for a name that is not a plain
    identifier (a placeholder, an interpolation, a quoted name with spaces)."""
    parts = ["".join(groups) for groups in _NAME_PART.findall(raw)]
    if not 1 <= len(parts) <= 2 or len(parts) != raw.count(".") + 1:  # noqa: PLR2004
        return None, None
    if not all(re.fullmatch(r"[A-Za-z_][\w$]*", part) for part in parts):
        return None, None
    return (parts[0], parts[1]) if len(parts) == 2 else (None, parts[0])  # noqa: PLR2004


def _without_comments(text: str, pattern: str) -> str:
    """Comments replaced by spaces, newlines kept, so offsets and lines stay put."""
    return re.sub(pattern, lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)


# -- all detectors -----------------------------------------------------------------------------

Detector = Callable[[Source, Definitions], Iterator[Entity]]
PER_FILE: dict[str, Detector] = {
    "java": jpa,
    "kotlin": jpa,
    "python": python,
    "typescript": typeorm,
    "javascript": typeorm,
}
