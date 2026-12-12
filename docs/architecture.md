# Shaping the component tree

Spokeshave's architecture model treats every directory below a source root as a component, and the
maintainability model takes its top-level components from the same tree
([SPEC §4](SPEC.md#4-concepts-and-definitions), [§9.2.2](SPEC.md#922-components-and-roles)). That works
well when the directory layout mirrors the design. When it doesn't, three settings in
`[architecture]` reshape the tree. Each is a list of tables or patterns in `spokeshave.toml` (or
`[tool.spokeshave.architecture]` in `pyproject.toml`); the patterns are gitignore-style globs
matched against repository-relative paths.

## Flatten directories that add no structure

Build conventions often put code several directories deep, with nothing in between:

```text
src/main/java/orders/...
src/main/java/billing/...
src/main/java/shared/...
```

Every directory on the way down is a component, and each one rates well on its own (it has no
files and no external edges), which pulls the ratings above it up. Flatten them:

```toml
[architecture]
flatten = ["src", "src/main", "src/main/java"]
```

A flattened directory is not a component. Its files move to the nearest ancestor that is one, and
its subdirectories become that ancestor's children, so `src/main/java/orders`,
`src/main/java/billing` and `src/main/java/shared` are now the repository's top-level components. A pattern names a directory itself, not what is below it:
`src/main` does not flatten `src/main/java`. A pattern without a slash names directories at any
depth (`flatten = ["main"]` flattens every directory called `main`). Source roots are never
flattened.

`maintainability.component_depth` counts only the directories that remain. When the layout is the
same throughout, `project.source_roots = ["src/main/java"]` does the same job with one setting.

## Define components

When components don't follow directories (a module per technology, or a feature spread over a few
directories), define them:

```toml
[architecture]
components = [
  { name = "web", include = ["frontend/", "src/api/"] },
  { name = "orders", include = ["src/orders/", "src/checkout/"], exclude = ["**/legacy/"] },
  { name = "shared", include = ["src/common/"] },
]
```

Each file belongs to the first component, in this order, whose `include` patterns match it and
whose `exclude` patterns don't. Files that no component includes form the component `(other)`.

Defined components replace the directories in both models:

- The architecture tree has one root, the repository (`.`), whose children are the defined
  components. A defined component has no subcomponents, so its code breakdown is 0.
- They are the maintainability model's top-level components: component independence and
  entanglement, `spokeshave ratings --component <name>`, cyclic dependencies and drift all use
  them.
- The utility role is matched against the component's name: with the default
  `architecture.utility`, a component called `shared` is a utility.

Names are unique, and `.`, `(root)` and `(other)` are reserved.

## Group components

Groups add a level between a source root and its top-level components, for example to see the
front end and the back end as two blocks:

```toml
[architecture]
groups = [
  { name = "frontend", include = ["web/", "mobile/"] },
  { name = "backend", include = ["orders/", "billing/"] },
]
```

A group includes top-level components by their path (by their name, for defined components). A
component belongs to the first group that includes it; components that no group includes stay
directly below the root. A group is a component like the others: it is measured, rated and
listed by `spokeshave architecture internal` and `worst`, and edges between two groups count
between the groups. Groups don't change the maintainability model.

A group's name may not be the path of a component, and all its components must be below the same
source root. Spokeshave stops with a configuration error otherwise.

## Data stores

Spokeshave finds data entities in ORM declarations (JPA, Django, SQLAlchemy, SQLModel, Entity
Framework, TypeORM, Prisma) and `.sql` files, and SQL statements in string literals
([SPEC §9.2.3](SPEC.md#923-data-stores)). Each entity belongs to a data store: its schema or ORM
context, else `default`. Data coupling is the average number of top-level components that access
each entity: 1 means every entity is used by one component.

When two detected stores are really one database, merge them:

```toml
[architecture]
merge_data_stores = [{ name = "main", stores = ["default", "ShopContext"] }]
```

`spokeshave ratings` lists each store with its entities and data coupling, and
`spokeshave architecture graph` exports the entities and the `DATA_ACCESS` edges from modules to
them.

## Seeing the result

`spokeshave architecture internal` lists the top-level components, and
`spokeshave architecture internal <name>` the children of a group. Each row has a `kind`:
`directory`, `defined` or `group`. `spokeshave architecture deps <name>` and
`spokeshave architecture worst --path <name>` accept a defined component or a group as well as a
directory. The MCP tools `architecture_get_internal`, `architecture_get_external_deps` and
`architecture_get_worst_dirs` take the same paths.
