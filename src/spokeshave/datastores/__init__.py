"""Data stores, data entities and the modules that access them (SPEC §9.2.3).

Entities are declared by ORM frameworks or schema files (`entities`). A module accesses an entity
when it refers to the entity's class (the dependency graph resolved the reference to the class's
definition line), when it calls a Prisma client model (`prisma.order.findMany(...)`), or when a
string literal in it is an SQL statement on the entity's table. A module that declares entities
of a store does not access that store's entities by referring to them: relations between entity
classes are schema, not access. SQL on a table no declaration matches makes that table an entity;
a table name that matches several entities is ambiguous and gives no access.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field

from spokeshave.datastores import entities as found
from spokeshave.datastores.entities import DEFAULT_STORE, Entity, split_name
from spokeshave.datastores.source import Source, read
from spokeshave.dependencies import SourceModule, read_syntax
from spokeshave.dependencies.graph import DATA_ACCESS, DependencyGraph, Edge

__all__ = ["DataCoupling", "DataModel", "Entity", "data_coupling", "detect", "export"]

_SQL_HINT = re.compile(
    r"(?i)\bselect\b[^;]{0,400}?\bfrom\b|\binsert\s+into\b|\bupdate\s+\S+\s+set\b|\bdelete\s+from\b"
)
_PRISMA_HINT = re.compile(r"(?i)prisma")


@dataclass
class DataModel:
    """Entities by key, their stores after merging, and DATA_ACCESS edges per module and entity."""

    entities: dict[str, Entity] = field(default_factory=dict)
    stores: dict[str, str] = field(default_factory=dict)  # entity key -> data store
    access: dict[tuple[str, str], Edge] = field(default_factory=dict)

    def add_access(self, module: str, entity: str, line: int) -> None:
        edge = self.access.get((module, entity))
        if edge is None:
            edge = self.access[(module, entity)] = Edge(module, entity, DATA_ACCESS)
        edge.lines.add((line, self.entities[entity].line))

    def accessed_by(self) -> dict[str, set[str]]:
        """The entities each module accesses."""
        result: dict[str, set[str]] = defaultdict(set)
        for module, entity in self.access:
            result[module].add(entity)
        return dict(result)


class _Definitions(Mapping[str, Mapping[str, int]]):
    """The definitions the dependency resolver records per module, read on first use."""

    def __init__(self, modules: Iterable[SourceModule]) -> None:
        self.modules = {module.path: module for module in modules}
        self.read: dict[str, Mapping[str, int]] = {}

    def __getitem__(self, path: str) -> Mapping[str, int]:
        if path not in self.read:
            self.read[path] = read_syntax(self.modules[path]).definitions
        return self.read[path]

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self.modules))

    def __len__(self) -> int:
        return len(self.modules)


def detect(
    modules: Iterable[SourceModule],
    schema_files: Mapping[str, str],
    graph: DependencyGraph,
    merges: Iterable[Mapping[str, object]] = (),
) -> DataModel:
    """Detect entities and their accesses in production modules and schema files."""
    chosen = [module for module in modules if module.path in graph.modules]
    sources = {module.path: read(module) for module in chosen if _worth_reading(module)}
    model = DataModel()
    for entity in _declared(list(sources.values()), schema_files, chosen):
        _keep(model, entity)
    _class_access(model, graph)
    _prisma_access(model, [read(module) for module in chosen if _prisma_client(module)])
    _sql_access(model, list(sources.values()))
    model.stores = _merged(model.entities, merges)
    return model


_MARKERS = ("Entity", "__tablename__", "Table(", "SQLModel", "db.Model", "models.Model", "DbSet")
_SQL_WORDS = (("select", " from "), ("insert into",), ("update", " set "), ("delete from",))


def _worth_reading(module: SourceModule) -> bool:
    """Whether a module may declare an entity or hold SQL: cheap substring tests first."""
    if any(marker in module.text for marker in _MARKERS) or "django" in module.text:
        return True
    lower = module.text.lower()
    return any(all(word in lower for word in words) for words in _SQL_WORDS) and bool(
        _SQL_HINT.search(module.text)
    )


def _prisma_client(module: SourceModule) -> bool:
    return module.language in ("typescript", "javascript") and bool(
        _PRISMA_HINT.search(module.text)
    )


def _declared(
    sources: list[Source], schema_files: Mapping[str, str], modules: list[SourceModule]
) -> list[Entity]:
    """Every declaration: code first, then Prisma schemas, then SQL files, so that a table an
    ORM declares is not declared again by its migration."""
    definitions = _Definitions(modules)
    declared = [
        entity
        for source in sources
        if source.language in found.PER_FILE
        for entity in found.PER_FILE[source.language](source, definitions)
    ]
    python = [source for source in sources if source.language == "python"]
    csharp = [source for source in sources if source.language == "csharp"]
    declared += found.django_models(python, definitions)
    declared += found.entity_framework(
        csharp, _Definitions(module for module in modules if module.language == "csharp")
    )
    for path, text in sorted(schema_files.items()):
        reader = found.prisma if path.lower().endswith(".prisma") else found.sql_file
        declared += reader(path, text)
    return sorted(declared, key=lambda e: (e.framework == "sql", e.path, e.line, e.name))


def _keep(model: DataModel, entity: Entity) -> None:
    """Keep an entity under a unique key. A table a `.sql` file creates that another declaration
    already maps in the same store is that entity, not a new one."""
    if entity.framework == "sql" and any(
        existing.store == entity.store and normalised(existing.table) == normalised(entity.table)
        for existing in model.entities.values()
    ):
        return
    key = entity.key
    if key in model.entities:
        if _same(model.entities[key], entity):
            return
        key = f"{key} ({entity.path}:{entity.line})"
    model.entities[key] = entity


def _same(first: Entity, second: Entity) -> bool:
    """The same entity declared twice in one file (a `DbSet` in two contexts of one file)."""
    return (first.path, first.table, first.framework) == (
        second.path,
        second.table,
        second.framework,
    )


# -- accesses ----------------------------------------------------------------------------------


def _class_access(model: DataModel, graph: DependencyGraph) -> None:
    by_location = {
        (entity.path, entity.line): key
        for key, entity in model.entities.items()
        if entity.framework not in ("sql", "prisma")
    }
    declaring = _declaring_stores(model)
    for edge in graph.graph_edges():
        for source_line, target_line in sorted(edge.lines):
            key = by_location.get((edge.target, target_line))
            if key is not None and model.entities[key].store not in declaring.get(edge.source, ()):
                model.add_access(edge.source, key, source_line)


def _declaring_stores(model: DataModel) -> dict[str, set[str]]:
    stores: dict[str, set[str]] = defaultdict(set)
    for entity in model.entities.values():
        stores[entity.path].add(entity.store)
        if entity.origin:
            stores[entity.origin].add(entity.store)
    return stores


_PRISMA_METHODS = (
    "findMany|findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|create|createMany|"
    "createManyAndReturn|update|updateMany|updateManyAndReturn|upsert|delete|deleteMany|count|"
    "aggregate|groupBy"
)
_PRISMA_CALL = re.compile(
    rf"\b(?:this\.)?(?P<client>\w+)\s*\.\s*(?P<model>\w+)\s*\.\s*(?:{_PRISMA_METHODS})\s*\("
)
_PRISMA_CLIENTS = re.compile(
    r"\b(\w+)\s*(?::\s*PrismaClient\b[^=;]*)?=\s*new\s+PrismaClient\b|\b(\w+)\s*:\s*PrismaClient\b"
)
_CLIENT_NAMES = frozenset({"prisma", "db", "tx", "client"})


def _prisma_access(model: DataModel, sources: list[Source]) -> None:
    """Calls of a Prisma model method on a Prisma client: a variable called `prisma`, `db`,
    `tx` or `client`, or one created or typed as a `PrismaClient`."""
    models = {
        entity.name[:1].lower() + entity.name[1:]: key
        for key, entity in model.entities.items()
        if entity.framework == "prisma"
    }
    for source in sources if models else []:
        clients = _CLIENT_NAMES | {
            name
            for match in _PRISMA_CLIENTS.finditer(source.bare)
            for name in match.groups()
            if name
        }
        for call in _PRISMA_CALL.finditer(source.bare):
            if call.group("client") in clients and call.group("model") in models:
                line = source.bare.count("\n", 0, call.start()) + 1
                model.add_access(source.path, models[call.group("model")], line)


_PART = r"(?:\[[^\]]*\]|\"[^\"]*\"|`[^`]*`|[\w$]+)"
_NAME = rf"(?P<table>{_PART}(?:\.{_PART})?)"
_COLUMN = r"[\w$.\"`\[\]*]+(?:\([^()]*\))?(?:\s+as\s+\w+)?"
_COLUMNS = rf"(?P<columns>\*|{_COLUMN}(?:\s*,\s*{_COLUMN})*)"
_STATEMENTS = (
    re.compile(
        rf"^\s*(?P<verb>select)\s+(?:distinct\s+)?{_COLUMNS}\s+(?P<word>from)\s+{_NAME}(?![\w$.])(?!\s*\()",
        re.I | re.S,
    ),
    re.compile(rf"^\s*(?P<verb>insert)\s+(?:or\s+\w+\s+)?(?P<word>into)\s+{_NAME}", re.I),
    re.compile(rf"^\s*(?P<verb>update)\s+{_NAME}\s+(?P<word>set)\b", re.I),
    re.compile(rf"^\s*(?P<verb>delete)\s+(?P<word>from)\s+{_NAME}", re.I),
)
_JOIN = re.compile(rf"\b(?P<word>join)\s+{_NAME}(?![\w$.])(?!\s*\()", re.I)
# What makes a lower-case statement SQL rather than a sentence: a clause after its table.
_CLAUSES = {
    "select": re.compile(r"\b(?:where|join|order\s+by|group\s+by|limit)\b"),
    "insert": re.compile(r"^\s*\w*\s*(?:\(|values\b|select\b)"),
    "update": re.compile(r"="),
    "delete": re.compile(r"\bwhere\b"),
}
_SYSTEM_SCHEMAS = frozenset({"information_schema", "pg_catalog", "sys", "sqlite_master"})
_NOT_TABLES = frozenset({"dual", "select", "lateral", "unnest", "values"})


def statement_tables(literal: str) -> list[tuple[str | None, str]]:
    """The tables an SQL statement in a string literal names: the statement's own table and
    the tables it joins. Empty when the literal is no SQL statement Spokeshave recognises: its
    keywords are in upper case, or in lower case with a clause that a sentence would not have."""
    text = re.sub(r"'(?:[^']|'')*'", "''", literal)  # quoted values are not SQL
    statement = next((match for pattern in _STATEMENTS if (match := pattern.search(text))), None)
    if statement is None or not _is_sql(statement, text):
        return []
    case = str.isupper if statement.group("verb").isupper() else str.islower
    joins = [join.group("table") for join in _JOIN.finditer(text) if case(join.group("word"))]
    tables = []
    for schema, table in (split_name(name) for name in [statement.group("table"), *joins]):
        if table is None or table.lower() in _NOT_TABLES:
            continue
        if (schema or "").lower() in _SYSTEM_SCHEMAS or table.lower() in _SYSTEM_SCHEMAS:
            continue
        tables.append((schema, table))
    return tables


def _is_sql(statement: re.Match[str], text: str) -> bool:
    words = statement.group("verb") + statement.group("word")
    if words.isupper():
        return True
    if not words.islower():
        return False
    verb = statement.group("verb")
    if verb == "select" and re.search(r"[*,(]", statement.group("columns")):
        return True
    return bool(_CLAUSES[verb].search(text[statement.end() :]))


def _sql_access(model: DataModel, sources: list[Source]) -> None:
    matcher = _TableMatcher(model)
    for source in sources:
        for literal in source.literals:
            for schema, table in statement_tables(literal.value):
                key = matcher.entity(schema, table, (source.path, literal.line))
                if key is not None:
                    model.add_access(source.path, key, literal.line)


def normalised(table: str) -> str:
    """Table names compared the way default naming conventions differ: case and underscores."""
    return table.lower().replace("_", "")


class _TableMatcher:
    """The entity an SQL table name refers to: the one declared entity with that table (in the
    named schema, when there is one), or a new SQL entity when none is declared."""

    def __init__(self, model: DataModel) -> None:
        self.model = model
        self.tables: dict[str, list[str]] = defaultdict(list)
        for key, entity in model.entities.items():
            self.tables[normalised(entity.table)].append(key)

    def entity(self, schema: str | None, table: str, where: tuple[str, int]) -> str | None:
        candidates = self.tables.get(normalised(table), [])
        if schema is not None:
            candidates = [k for k in candidates if self.model.entities[k].store == schema] or [
                k for k in candidates if self.model.entities[k].store == DEFAULT_STORE
            ]
        if len(candidates) == 1:
            return candidates[0]
        if candidates:
            return None  # ambiguous: never over-report
        entity = Entity(table, table, schema or DEFAULT_STORE, "sql", *where)
        key = entity.key if entity.key not in self.model.entities else f"{entity.key} (sql)"
        self.model.entities[key] = entity
        self.tables[normalised(table)].append(key)
        return key


# -- stores ------------------------------------------------------------------------------------


def _merged(
    entities: Mapping[str, Entity], merges: Iterable[Mapping[str, object]]
) -> dict[str, str]:
    """Each entity's data store, after `architecture.merge_data_stores`."""
    renamed: dict[str, str] = {}
    for merge in merges:
        stores = merge.get("stores")
        for store in stores if isinstance(stores, list) else []:
            renamed.setdefault(str(store), str(merge.get("name")))
    return {key: renamed.get(entity.store, entity.store) for key, entity in entities.items()}


@dataclass(frozen=True)
class DataCoupling:
    """Who accesses what: the top-level components accessing each entity, the entities each
    module accesses, and each store's data coupling (SPEC §9.2.4)."""

    users: dict[str, set[str]]
    accessed_by: dict[str, set[str]]
    stores: dict[str, float]  # accessed stores only
    declared: dict[str, int]  # entities per store, accessed or not
    store_of: dict[str, str]  # entity key -> data store

    def of(self, entities: Iterable[str]) -> float | None:
        """The average number of components accessing some entities; `None` for none."""
        counts = [len(self.users[entity]) for entity in entities if entity in self.users]
        return sum(counts) / len(counts) if counts else None


def data_coupling(model: DataModel, component_of: Callable[[str], str]) -> DataCoupling:
    """The average number of top-level components accessing each accessed entity, per store."""
    users: dict[str, set[str]] = defaultdict(set)
    for module, entity in model.access:
        users[entity].add(component_of(module))
    per_store: dict[str, list[str]] = defaultdict(list)
    for entity in users:
        per_store[model.stores[entity]].append(entity)
    declared: dict[str, int] = defaultdict(int)
    for store in model.stores.values():
        declared[store] += 1
    coupling = DataCoupling(
        dict(users), model.accessed_by(), {}, dict(sorted(declared.items())), model.stores
    )
    for store, entities in sorted(per_store.items()):
        coupling.stores[store] = coupling.of(entities) or 0.0
    return coupling


def export(model: DataModel) -> dict[str, list[dict[str, object]]]:
    """Entities and DATA_ACCESS edges for the graph export (SPEC §9.2.1)."""
    return {
        "entities": [
            {
                "id": key,
                "name": entity.name,
                "table": entity.table,
                "store": model.stores[key],
                "framework": entity.framework,
                "path": entity.path,
                "line": entity.line,
            }
            for key, entity in sorted(model.entities.items())
        ],
        "data_access": [edge.to_dict() for _, edge in sorted(model.access.items())],
    }
