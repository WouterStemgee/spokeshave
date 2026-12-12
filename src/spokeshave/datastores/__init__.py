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
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from spokeshave.datastores import entities as found
from spokeshave.datastores.entities import DEFAULT_STORE, Definitions, Entity, split_name
from spokeshave.datastores.source import Source, read
from spokeshave.dependencies import SourceModule, read_syntax
from spokeshave.dependencies.graph import DATA_ACCESS, DependencyGraph, Edge

__all__ = ["DataCoupling", "DataModel", "Entity", "data_coupling", "detect", "export"]

_ORM_MARKERS = re.compile(
    r"Entity\b|__tablename__|\bTable\(|SQLModel|db\.Model|models\.Model|DbSet\s*<|django"
)
_SQL_HINT = re.compile(r"(?i)\b(?:select|insert|update|delete)\b")
_PRISMA_CALL = re.compile(
    r"\.(\w+)\s*\.\s*(?:findMany|findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|create|"
    r"createMany|createManyAndReturn|update|updateMany|updateManyAndReturn|upsert|delete|"
    r"deleteMany|count|aggregate|groupBy)\s*\("
)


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


def detect(
    modules: Iterable[SourceModule],
    schema_files: Mapping[str, str],
    graph: DependencyGraph,
    merges: Iterable[Mapping[str, object]] = (),
) -> DataModel:
    """Detect entities and their accesses in production modules and schema files."""
    chosen = [module for module in modules if module.path in graph.modules]
    sources = {module.path: read(module) for module in chosen if _worth_reading(module)}
    definitions = {module.path: read_syntax(module).definitions for module in chosen}
    model = DataModel()
    for entity in _declared(list(sources.values()), schema_files, definitions):
        _keep(model, entity)
    _class_access(model, graph)
    _prisma_access(model, chosen)
    _sql_access(model, list(sources.values()))
    model.stores = _merged(model.entities, merges)
    return model


def _worth_reading(module: SourceModule) -> bool:
    return bool(_ORM_MARKERS.search(module.text) or _SQL_HINT.search(module.text))


def _declared(
    sources: list[Source], schema_files: Mapping[str, str], definitions: Definitions
) -> list[Entity]:
    declared = [
        entity
        for source in sources
        if source.language in found.PER_FILE
        for entity in found.PER_FILE[source.language](source, definitions)
    ]
    python = [source for source in sources if source.language == "python"]
    csharp = [source for source in sources if source.language == "csharp"]
    declared += found.django_models(python, definitions)
    declared += found.entity_framework(csharp, definitions)
    for path, text in sorted(schema_files.items()):
        reader = found.prisma if path.endswith(".prisma") else found.sql_file
        declared += reader(path, text)
    return sorted(declared, key=lambda entity: (entity.path, entity.line, entity.name))


def _keep(model: DataModel, entity: Entity) -> None:
    """Keep an entity under a unique key: the first of a store and name keeps the plain key."""
    key = entity.key
    if key in model.entities:
        if _same(model.entities[key], entity):
            return
        key = f"{key} ({entity.path})"
    model.entities[key] = entity


def _same(first: Entity, second: Entity) -> bool:
    """The same entity declared twice, as the same table in the same file (a `DbSet` in two
    contexts of one file, a table created again)."""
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


def _prisma_access(model: DataModel, modules: list[SourceModule]) -> None:
    clients = {
        entity.name[:1].lower() + entity.name[1:]: key
        for key, entity in model.entities.items()
        if entity.framework == "prisma"
    }
    if not clients:
        return
    for module in modules:
        if module.language not in ("typescript", "javascript"):
            continue
        for call in _PRISMA_CALL.finditer(module.text):
            if call.group(1) in clients:
                line = module.text.count("\n", 0, call.start()) + 1
                model.add_access(module.path, clients[call.group(1)], line)


_NAME = r"([\w$.\"`\[\]]+)"
_COLUMNS = r"(?:\*|[\w$.\"`\[\]()*]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w$.\"`\[\]()*]+(?:\s+as\s+\w+)?)*)"
_STATEMENTS = (
    re.compile(rf"^\s*select\s+(?:distinct\s+)?{_COLUMNS}\s+from\s+{_NAME}", re.I | re.S),
    re.compile(rf"^\s*insert\s+(?:or\s+\w+\s+)?into\s+{_NAME}", re.I),
    re.compile(rf"^\s*update\s+{_NAME}\s+set\b", re.I),
    re.compile(rf"^\s*delete\s+from\s+{_NAME}", re.I),
)
_JOIN = re.compile(rf"\bjoin\s+{_NAME}", re.I)
_SYSTEM_SCHEMAS = frozenset({"information_schema", "pg_catalog", "sys", "sqlite_master"})
_NOT_TABLES = frozenset({"dual", "select", "lateral", "unnest", "values"})


def statement_tables(literal: str) -> list[tuple[str | None, str]]:
    """The tables an SQL statement in a string literal names: the statement's own table and
    the tables it joins. Empty when the literal is no SQL statement Spokeshave recognises."""
    statement = next((match for pattern in _STATEMENTS if (match := pattern.search(literal))), None)
    if statement is None:
        return []
    names = [statement.group(1), *(join.group(1) for join in _JOIN.finditer(literal))]
    tables = []
    for schema, table in (split_name(name) for name in names):
        if table is None or table.lower() in _NOT_TABLES:
            continue
        if (schema or "").lower() in _SYSTEM_SCHEMAS or table.lower() in _SYSTEM_SCHEMAS:
            continue
        tables.append((schema, table))
    return tables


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
