"""Dependency extraction: from source files to the dependency graph (SPEC §8, §9.2.1).

Languages with a resolver are Python, TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust, PHP
and Ruby.
Production modules in other languages are listed as `partial`: they are measured for units and
duplication but not for the properties that need the graph.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from spokeshave.config import ConfigError
from spokeshave.dependencies import (
    csharp,
    golang,
    java,
    javascript,
    kotlin,
    php,
    python,
    ruby,
    rust,
)
from spokeshave.dependencies.graph import (
    CODE_CALL,
    DependencyGraph,
    Edge,
    Reference,
)
from spokeshave.dependencies.syntax import ModuleSyntax, cached_syntax

RESOLVED_LANGUAGES = frozenset(
    {
        *python.LANGUAGES,
        *javascript.LANGUAGES,
        *java.LANGUAGES,
        *kotlin.LANGUAGES,
        *csharp.LANGUAGES,
        *golang.LANGUAGES,
        *rust.LANGUAGES,
        *php.LANGUAGES,
        *ruby.LANGUAGES,
    }
)


class DependencyConfigError(ConfigError):
    """A manual dependency correction in the configuration is malformed."""


@dataclass(frozen=True)
class SourceModule:
    """A production module: its path, language and text."""

    path: str
    language: str
    text: str


class _Resolver(Protocol):
    def references(self, path: str) -> Iterator[Reference]: ...

    def externals(self, path: str) -> set[str]: ...


def read_syntax(module: SourceModule) -> ModuleSyntax:
    """The dependency facts of one module, cached by content."""
    language = module.language
    if language in javascript.LANGUAGES:
        grammar = javascript.grammar_for(module.path)
        return cached_syntax(grammar, module.text, lambda text: javascript.parse(grammar, text))
    for dialect, reader in _READERS:
        if language in reader.LANGUAGES:
            return cached_syntax(dialect, module.text, reader.parse)
    raise ValueError(f"no dependency resolver for {language}")


# The cache dialect and the reader of each language with a single grammar.
_READERS = (
    ("python", python),
    ("java", java),
    ("kotlin", kotlin),
    ("csharp", csharp),
    ("rust", rust),
    ("go", golang),
    ("php", php),
    ("ruby", ruby),
)


def build_graph(
    modules: Iterable[SourceModule],
    config_files: Mapping[str, bytes],
    *,
    source_roots: tuple[str, ...] = (".",),
    add: Iterable[Mapping[str, Any]] = (),
    remove: Iterable[Mapping[str, Any]] = (),
) -> DependencyGraph:
    """Build the dependency graph of the production modules (SPEC §9.2.1)."""
    graph = DependencyGraph()
    groups: dict[str, dict[str, ModuleSyntax]] = {
        "python": {},
        "javascript": {},
        "jvm": {},
        "csharp": {},
        "go": {},
        "rust": {},
        "php": {},
        "ruby": {},
    }
    for module in modules:
        if module.language not in RESOLVED_LANGUAGES:
            graph.partial[module.path] = module.language
            continue
        graph.modules[module.path] = module.language
        groups[_group(module.language)][module.path] = read_syntax(module)
    resolvers: list[tuple[dict[str, ModuleSyntax], Callable[[], _Resolver]]] = [
        (groups["python"], lambda: python.PythonResolver(groups["python"], source_roots)),
        (
            groups["javascript"],
            lambda: javascript.JavaScriptResolver(groups["javascript"], config_files),
        ),
        # Java and Kotlin share one index: each can refer to the other's types.
        (groups["jvm"], lambda: java.JavaResolver(groups["jvm"])),
        (groups["csharp"], lambda: csharp.CSharpResolver(groups["csharp"])),
        (groups["go"], lambda: golang.GoResolver(groups["go"], config_files)),
        (groups["rust"], lambda: rust.RustResolver(groups["rust"], config_files)),
        (groups["php"], lambda: php.PhpResolver(groups["php"])),
        (groups["ruby"], lambda: ruby.RubyResolver(groups["ruby"])),
    ]
    for syntaxes, make in resolvers:
        if not syntaxes:
            continue
        resolver = make()
        for path in sorted(syntaxes):
            for reference in resolver.references(path):
                graph.add(path, reference)
            graph.external[path] = resolver.externals(path)
    _apply_corrections(graph, add, remove)
    return graph


def _group(language: str) -> str:
    if language in javascript.LANGUAGES:
        return "javascript"
    if language in (*java.LANGUAGES, *kotlin.LANGUAGES):
        return "jvm"
    return "python" if language in python.LANGUAGES else language


def _apply_corrections(
    graph: DependencyGraph, add: Iterable[Mapping[str, Any]], remove: Iterable[Mapping[str, Any]]
) -> None:
    """Manual corrections from `architecture.add_dependencies` and `remove_dependencies`."""
    for entry in remove:
        source, target = _endpoints(entry, "remove_dependencies")
        for key in [key for key in graph.edges if key[:2] == (source, target)]:
            del graph.edges[key]
    for entry in add:
        source, target = _endpoints(entry, "add_dependencies")
        count = entry.get("count", 1)
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise DependencyConfigError(
                "architecture.add_dependencies: count must be a positive integer"
            )
        kind = entry.get("type", CODE_CALL)
        if kind != CODE_CALL:
            raise DependencyConfigError(
                f"architecture.add_dependencies: unsupported type {kind!r}; use {CODE_CALL}"
            )
        for path in (source, target):
            if path not in graph.modules:
                raise DependencyConfigError(
                    f"architecture.add_dependencies: {path} is not a production module with "
                    "dependency support"
                )
        graph.edges[(source, target, kind)] = Edge(source, target, kind, manual_weight=count)


def _endpoints(entry: Mapping[str, Any], key: str) -> tuple[str, str]:
    source, target = entry.get("source"), entry.get("target")
    if not isinstance(source, str) or not isinstance(target, str):
        raise DependencyConfigError(
            f"architecture.{key}: every entry needs a source and a target path"
        )
    return source, target


__all__ = [
    "RESOLVED_LANGUAGES",
    "DependencyConfigError",
    "DependencyGraph",
    "Edge",
    "SourceModule",
    "build_graph",
]
