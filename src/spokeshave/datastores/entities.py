"""Data entities declared in source text, per framework (SPEC §9.2.3).

Each detector reads declarations only: a JPA `@Entity` class, a Django model, an SQLAlchemy or
SQLModel table class or `Table(...)`, an Entity Framework `DbSet<T>`, a TypeORM `@Entity()` class,
a Prisma `model`, or a `CREATE TABLE` or `CREATE VIEW` in a `.sql` file. Nothing is run or
connected to. An entity's line is where code refers to it: the class definition line as the
dependency resolver records it, so references to the class can be told apart from other
references to its module.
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


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _option(pattern: str, text: str) -> str | None:
    found = re.search(pattern, text)
    return found.group(1) if found else None


def snake(name: str) -> str:
    """`OrderItem` as `order_item`."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


# -- JPA (Java and Kotlin) ---------------------------------------------------------------------

_JPA_ENTITY = re.compile(r"@(?:(?:jakarta|javax)\.persistence\.)?Entity\b")
_TYPE = re.compile(r"\b(?:class|interface)\s+(\w+)")
_JPA_TABLE = re.compile(r"@(?:(?:jakarta|javax)\.persistence\.)?Table\s*\(([^;]*?)\)\s*(?=@|\b)")


def jpa(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """`@Entity` classes; the table and schema come from `@Table`, else the class name."""
    code, start = source.code, 0
    for declared in _TYPE.finditer(code):
        block = code[max(start, code.rfind(";", 0, declared.start()) + 1) : declared.start()]
        start = declared.end()
        if not _JPA_ENTITY.search(block):
            continue
        name = declared.group(1)
        table = _JPA_TABLE.search(block)
        options = table.group(1) if table else ""
        yield Entity(
            name,
            _option(r'\bname\s*=\s*"([^"]+)"', options) or name,
            _option(r'\bschema\s*=\s*"([^"]+)"', options) or DEFAULT_STORE,
            "jpa",
            source.path,
            definitions.get(source.path, {}).get(name, _line_at(code, declared.start())),
        )


# -- Python: Django, SQLAlchemy, SQLModel ------------------------------------------------------

_PY_CLASS = re.compile(r"^([ \t]*)class\s+(\w+)\s*(?:\(([^)]*)\))?\s*:", re.M)
_TABLENAME = re.compile(r"""^[ \t]+__tablename__\s*=\s*["']([^"']+)["']""", re.M)
_CORE_TABLE = re.compile(
    r"""^(\w+)\s*(?::[^=\n]*)?=\s*(?:\w+\.)*Table\(\s*["']([^"']+)["']""", re.M
)
_PY_SCHEMA = r"""["']?schema["']?\s*[:=]\s*["']([^"']+)["']"""


@dataclass(frozen=True)
class _PyClass:
    name: str
    bases: str
    body: str
    index: int


def _python_classes(code: str) -> Iterator[_PyClass]:
    for found in _PY_CLASS.finditer(code):
        indent = len(found.group(1))
        lines = code[found.end() :].split("\n")[1:]
        body: list[str] = []
        for text in lines:
            if text.strip() and len(text) - len(text.lstrip()) <= indent:
                break
            body.append(text)
        yield _PyClass(found.group(2), found.group(3) or "", "\n".join(body), found.start())


def python(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """SQLAlchemy and SQLModel table classes and `Table(...)` objects (Django models are found
    across files, by `django_models`)."""
    lines = definitions.get(source.path, {})
    for declared in _python_classes(source.code):
        tablename = _TABLENAME.search(declared.body)
        sqlmodel = re.search(r"\bSQLModel\b", declared.bases) and re.search(
            r"\btable\s*=\s*True\b", declared.bases
        )
        flask = re.search(r"\bdb\.Model\b", declared.bases)
        if not (tablename or sqlmodel or flask):
            continue
        default = declared.name.lower() if sqlmodel else snake(declared.name)
        yield Entity(
            declared.name,
            tablename.group(1) if tablename else default,
            _option(_PY_SCHEMA, _table_args(declared.body)) or DEFAULT_STORE,
            "sqlmodel" if sqlmodel else "sqlalchemy",
            source.path,
            lines.get(declared.name, _line_at(source.code, declared.index)),
        )
    for found in _CORE_TABLE.finditer(source.code):
        rest = source.code[found.end() :]
        call = rest[: next((m.start() for m in re.finditer(r"\n\S", rest)), len(rest))]
        yield Entity(
            found.group(1),
            found.group(2),
            _option(_PY_SCHEMA, call) or DEFAULT_STORE,
            "sqlalchemy",
            source.path,
            lines.get(found.group(1), _line_at(source.code, found.start())),
        )


def _table_args(body: str) -> str:
    found = re.search(r"__table_args__\s*=([^\n]*(?:\n[ \t]+[^\n]*)*)", body)
    return found.group(1) if found else ""


_DJANGO_BASE = re.compile(r"\bmodels\.Model\b")


def django_models(sources: list[Source], definitions: Definitions) -> Iterator[Entity]:
    """Django models: classes deriving `models.Model`, or another model class of the repository,
    and not abstract or proxy. The table is `Meta.db_table`, else `<app label>_<model name>`."""
    classes = [
        (source, declared)
        for source in sources
        if "django" in source.code
        for declared in _python_classes(source.code)
    ]
    models: set[str] = set()
    changed = True
    while changed:
        before = len(models)
        models |= {
            declared.name
            for _, declared in classes
            if _DJANGO_BASE.search(declared.bases)
            or set(re.findall(r"\w+", declared.bases)) & models
        }
        changed = len(models) != before
    for source, declared in classes:
        if declared.name in models and not re.search(
            r"\b(?:abstract|proxy)\s*=\s*True\b", declared.body
        ):
            yield _django(source, declared, definitions)


def _django(source: Source, declared: _PyClass, definitions: Definitions) -> Entity:
    app = _option(r"""\bapp_label\s*=\s*["']([^"']+)["']""", declared.body) or _app(source.path)
    table = _option(r"""\bdb_table\s*=\s*["']([^"']+)["']""", declared.body)
    return Entity(
        declared.name,
        table or f"{app}_{declared.name.lower()}",
        DEFAULT_STORE,
        "django",
        source.path,
        definitions.get(source.path, {}).get(declared.name, _line_at(source.code, declared.index)),
    )


def _app(path: str) -> str:
    directory = posixpath.dirname(path)
    if posixpath.basename(directory) == "models":
        directory = posixpath.dirname(directory)
    return posixpath.basename(directory) or "app"


# -- Entity Framework (C#) ---------------------------------------------------------------------

_CONTEXT = re.compile(r"\bclass\s+(\w+)[^{;]*?:\s*[^{;]*\bDbContext\b")
_DBSET = re.compile(r"\bDbSet\s*<\s*(?:[\w.]+\.)?(\w+)\s*>\s+(\w+)")
_CS_TABLE = re.compile(
    r'\[\s*(?:[\w.]+\.)?Table\s*\(\s*"([^"]+)"[^\]]*\]\s*(?:\[[^\]]*\]\s*)*'
    r"(?:(?:public|internal|sealed|partial|abstract)\s+)*class\s+(\w+)"
)


def entity_framework(sources: list[Source], definitions: Definitions) -> Iterator[Entity]:
    """Each `DbSet<T>` property of a `DbContext` declares entity `T` in the context's store.
    The table is `[Table("...")]` on `T`, else the property name."""
    tables = {
        found.group(2): found.group(1)
        for source in sources
        for found in _CS_TABLE.finditer(source.code)
    }
    for source in sources:
        contexts = [(found.start(), found.group(1)) for found in _CONTEXT.finditer(source.code)]
        for found in _DBSET.finditer(source.code):
            store = next(
                (name for start, name in reversed(contexts) if start < found.start()),
                DEFAULT_STORE,
            )
            yield _class_entity(
                (found.group(1), tables.get(found.group(1), found.group(2)), store),
                definitions,
                (source.path, _line_at(source.code, found.start())),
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

_TS_ENTITY = re.compile(
    r"@Entity\s*\(([^)]*)\)\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*"
    r"(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)"
)


def typeorm(source: Source, definitions: Definitions) -> Iterator[Entity]:
    """`@Entity()` classes; the table comes from the decorator's name, else the class name."""
    for found in _TS_ENTITY.finditer(source.code):
        options, name = found.group(1), found.group(2)
        yield Entity(
            name,
            _option(r"""^\s*["'`]([^"'`]+)["'`]""", options)
            or _option(r"""\bname\s*:\s*["'`]([^"'`]+)""", options)
            or snake(name),
            _option(r"""\bschema\s*:\s*["'`]([^"'`]+)""", options) or DEFAULT_STORE,
            "typeorm",
            source.path,
            definitions.get(source.path, {}).get(name, _line_at(source.code, found.start(2))),
        )


# -- schema files: Prisma and SQL --------------------------------------------------------------

_PRISMA_MODEL = re.compile(r"^[ \t]*model\s+(\w+)\s*\{(.*?)^[ \t]*\}", re.M | re.S)
_SQL_CREATE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?"
    r"(?:MATERIALIZED\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w$.\"`\[\]]+)",
    re.I,
)


def prisma(path: str, text: str) -> Iterator[Entity]:
    """Prisma models; the table comes from `@@map`, the store from `@@schema`."""
    for found in _PRISMA_MODEL.finditer(_without_line_comments(text, "//")):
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
    for found in _SQL_CREATE.finditer(_without_line_comments(text, "--")):
        schema, table = split_name(found.group(1))
        if table:
            yield Entity(
                table, table, schema or DEFAULT_STORE, "sql", path, _line_at(text, found.start())
            )


def split_name(raw: str) -> tuple[str | None, str | None]:
    """A possibly schema-qualified SQL name, unquoted; `None` for a name that is not a plain
    identifier (a placeholder, an interpolation)."""
    parts = [part.strip('"`[]') for part in raw.split(".")]
    if len(parts) > 2 or not all(re.fullmatch(r"[A-Za-z_][\w$]*", part) for part in parts):  # noqa: PLR2004
        return None, None
    return (parts[0], parts[1]) if len(parts) == 2 else (None, parts[0])  # noqa: PLR2004


def _without_line_comments(text: str, marker: str) -> str:
    return re.sub(rf"{re.escape(marker)}[^\n]*", lambda m: " " * len(m.group()), text)


# -- all detectors -----------------------------------------------------------------------------

Detector = Callable[[Source, Definitions], Iterator[Entity]]
PER_FILE: dict[str, Detector] = {
    "java": jpa,
    "kotlin": jpa,
    "python": python,
    "typescript": typeorm,
    "javascript": typeorm,
}
