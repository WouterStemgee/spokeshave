# Dependency resolution

The dependency graph ([SPEC §9.2.1](SPEC.md#921-dependency-graph)) connects production modules
(source files) through the references between them. Spokeshave reads each file with a
[tree-sitter](https://tree-sitter.github.io/) grammar that ships as a wheel, so nothing is
downloaded at run time, and resolves references with a resolver per language.

The graph **under-reports and never over-reports**. A reference that cannot be resolved to exactly
one module creates no edge, so a missing edge means "not measured", not "independent". This page
lists, per language, what is resolved and what is left out.

An edge's **weight** is the number of referencing statements: the distinct lines of the source
module that refer to the target. A module's **fan-in** is the sum of the weights of its incoming
edges. Test, generated and vendored code is not in the graph.

## Python

**Resolved:**

- `import a.b`, `import a.b as m`, `from a.b import name`, `from . import name` and
  `from ..pkg.mod import name`. Uses of the bound name count, including attribute chains such as
  `a.b.c.function()` and `m.function()`.
- Module names are taken relative to the package root (the first directory above the file without
  an `__init__.py`), to each configured source root, and, for scripts outside a package, to the
  script's own directory.
- Re-exports through `__init__.py` and `from m import *` are followed to the defining module.
- Names imported with `from m import *` count when exactly one star-imported module defines them.

**Not resolved:**

- dynamic imports (`importlib`, `__import__`);
- names in string annotations;
- module names that two files claim, for example `tools.py` in two source roots.

**External dependencies:** top-level package names outside the repository and the standard library.

## TypeScript and JavaScript

**Resolved:**

- ES imports (default, named, namespace and `import type`), `export ... from` re-exports (followed to
  the defining module, also through `export *`), `export { a as b }` of imported names, CommonJS
  `const x = require("y")` and `const { a } = require("y")`, and TypeScript
  `import x = require("y")`.
- Uses include JSX elements and `namespace.member` in values and types.
- Specifiers resolve as TypeScript and bundlers do:
  - relative paths with the usual extensions and `index` files;
  - `.js` written for a `.ts` source;
  - `compilerOptions.paths` and `baseUrl` from the nearest `tsconfig.json` or `jsconfig.json`
    (comments and trailing commas allowed, relative `extends` followed);
  - workspace packages by their `package.json` name, through `source`, `types`, `module` or `main`,
    else `src/index` or `index`.
- CommonJS exports (`module.exports`, `exports.name`) are definitions.

**Not resolved:**

- dynamic `import()`;
- `require` whose result is not assigned to a declaration;
- path aliases from bundler configuration other than `tsconfig.json`.

**External dependencies:** package names (`name` or `@scope/name`). Built-in `node:` modules are
left out.

## Java

**Resolved:**

- References by simple name to types imported by single-type imports, to types of the same package,
  and to types of packages imported on demand (`import a.b.*`), in that order of precedence.
- Static imports of a type's methods and fields.
- Nested types resolve to the file of their top-level type.
- Type parameters and nested type declarations shadow imported names.

**Not resolved:**

- fully qualified names in code;
- static on-demand imports (`import static a.B.*`);
- a simple name that two on-demand imports provide;
- member types inherited from a supertype: a nested type a class inherits can be taken for a type
  of the same name in the class's package.

**External dependencies:** the first two parts of imported package names outside the repository and
the JDK (`java`, `javax`, `jdk`, `sun`).

## Kotlin

Kotlin and Java files of one repository share one index, so each can refer to the other's types.

**Resolved:**

- Explicit imports, also with an alias (`import a.b.C as D`), of classes, interfaces, objects, type
  aliases, top-level functions and top-level properties; then declarations of the same package;
  then those of packages imported with `import a.b.*`, as in Java.
- Uses: types in declarations, calls (`helper()`, constructors such as `Model(1)`), callable
  references (`::helper`), and capitalised receivers (`Cache.instance`, `Service.create()`).
- Type parameters, nested types, parameters and local values shadow imported names.

**Not resolved:**

- fully qualified names in code;
- extension functions and members called on a receiver (`value.extension()`);
- members reached through inheritance or a companion object's type;
- top-level functions from Java (`UtilKt.helper()`).

**External dependencies:** the first two parts of imported package names outside the repository,
the JDK and the Kotlin standard library (`kotlin.*`; `kotlinx.*` libraries are external).

## C#

**Resolved:**

- A simple name refers, by precedence, to a type of the file's namespace or an enclosing one (the
  innermost first); else to a `using` alias (`using Repo = Acme.Data.Repository;`); else to a type
  of a namespace imported with `using`, including `global using` from any file; else to a member
  of a type imported with `using static`. A name that is ambiguous at the level that decides it
  creates no edge.
- File-scoped and block namespaces; records, structs, interfaces, enums and delegates.

**Not resolved:**

- a type declared in several files (`partial`): it is ambiguous;
- fully qualified names in code, and extension methods;
- members inherited from a base type in another file. C# writes types, methods and properties
  alike in PascalCase, so a file's own members, parameters, locals and type parameters shadow
  imported types of the same name.

**External dependencies:** the first two parts of namespaces outside the repository, except
`System` and the platform's `Microsoft.Win32`, `Microsoft.CSharp` and `Microsoft.VisualBasic`
(`Microsoft.Extensions` and `Microsoft.AspNetCore` are packages, so they count).

## Go

**Resolved:**

- Imports of packages in the repository's modules, through every `go.mod` (the longest module path
  wins).
- `package.Name` selectors and qualified types resolve to the file that declares the name.
- Within a package, calls to functions and uses of types declared in another file of the same
  directory count as references between those files.

**Not resolved:**

- dot imports;
- package-level variables and constants used within a package (a local variable could shadow them);
- a name declared in several files of a package (for example per build tag).

**External dependencies:** module paths outside the repository and the standard library; for
`github.com`, `gitlab.com` and `bitbucket.org` the first three path parts.

## Rust

**Resolved:**

- Each file is a module of the crate of the nearest `Cargo.toml` (its `[package]` or `[lib]`
  name). `src/lib.rs` and `src/main.rs` are the crate root, `src/a.rs` and `src/a/mod.rs` are
  `a`, `src/a/b.rs` is `a::b`. Files under `src/bin/` are crates of their own.
- `use` declarations, with `{...}` lists, `as` aliases and `*` globs; paths in code
  (`crate::db::connect()`, `Settings::load()`, `super::super::boot()`); types; and capitalised
  names used as values (unit structs, enum variants, constants).
- `crate::`, `self::`, `super::`, child modules, and the other crates of the workspace by name.
  Re-exports (`pub use`) are followed to the defining module. Inline modules belong to their file.
- Parameters and `let` bindings shadow imported functions of the same name.

**Not resolved:**

- macros and what they expand to;
- method calls on values (`value.method()`) and trait methods called through a type;
- modules declared with a `#[path]` attribute.

**External dependencies:** crate names in `use` declarations that are not in the repository and
not part of the standard library (`std`, `core`, `alloc`, `proc_macro`, `test`).

## PHP

**Resolved:**

- Classes, interfaces, traits and enums, and namespaced functions, indexed by their fully
  qualified names, so no autoloader configuration is needed.
- `use` imports (`use A\B;`, `use A\B as C;`, `use A\{B, C as D};`, `use function A\f;`).
  A name resolves as PHP resolves it: `\A\B` is fully qualified; `A\B` starts at an imported
  alias `A` or else at the current namespace; `B` is an imported alias or a class of the current
  namespace. An unqualified function falls back to the global namespace. Class names ignore case.
- Uses: type declarations, `new`, `extends` and `implements`, static calls and constants
  (`User::first()`, `Status::OK`), `instanceof`, `catch`, traits used in a class, attributes, and
  function calls.

**Not resolved:**

- a name declared in several files;
- dynamic names (`new $class`, `$function()`), and methods reached through a variable;
- files included with `include` or `require`.

**External dependencies:** the first two parts of imported namespaces that are not in the
repository (`Illuminate\Support`).

## Ruby

**Resolved:**

- Classes, modules and constant assignments, indexed by their full name (`Shop::Orders`), so
  autoloading conventions (Rails, Zeitwerk) need no configuration.
- A constant resolves as Ruby looks it up lexically: in each scope of the nesting, innermost first
  (`module Shop; class Orders` looks in `Shop::Orders`, then `Shop`, then the top level;
  `class Shop::Orders` in `Shop::Orders`, then the top level); `::User` only at the top level.
  `A::B` paths, superclasses and `include` arguments count.
- `require_relative` of a file, and `require` of a file at the repository root or under a `lib/`
  folder.

**Not resolved:**

- a constant defined in several files (a class reopened elsewhere): it is ambiguous;
- constants reached through inheritance or an included module, `const_get` and other dynamic
  lookups, and methods called on values.

**External dependencies:** the first part of a `require` that is not a file of the repository nor
a standard library (`require "faraday"`).

## Other languages

C, C++, Swift and Scala have unit extractors but no resolver yet.
Their production modules are listed as `partial`: they count for unit properties and duplication but
not for module coupling, component independence or component entanglement, and `spokeshave ratings`
names them.

## Manual corrections

When the graph misses a dependency that matters, for example one created by dependency injection,
add it in `spokeshave.toml`; remove a wrong one the same way:

```toml
[architecture]
add_dependencies = [{ source = "src/api/routes.py", target = "src/core/service.py", count = 3 }]
remove_dependencies = [{ source = "src/a.py", target = "src/b.py" }]
```

Corrections are applied last and marked `manual` in `spokeshave architecture graph`.
