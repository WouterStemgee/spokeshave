"""The languages Spokeshave measures: file extensions, test conventions and import syntax."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True)
class Language:
    """A supported programming language."""

    name: str
    extensions: tuple[str, ...]
    test_globs: tuple[str, ...]
    import_prefixes: tuple[str, ...]


_C_FAMILY_IMPORTS = ("#include", "#import")
_JS_TEST_GLOBS = (
    "*.test.*",
    "*.spec.*",
    "**/__tests__/**",
    "**/__mocks__/**",
)

LANGUAGES: tuple[Language, ...] = (
    Language("python", (".py",), ("test_*.py", "*_test.py", "conftest.py"), ("import ", "from ")),
    Language(
        "typescript",
        (".ts", ".tsx", ".mts", ".cts"),
        _JS_TEST_GLOBS,
        ("import ", "export * from ", "export {"),
    ),
    Language(
        "javascript",
        (".js", ".jsx", ".mjs", ".cjs"),
        _JS_TEST_GLOBS,
        ("import ", "export * from ", "export {", "require("),
    ),
    Language(
        "java",
        (".java",),
        ("*Test.java", "*Tests.java", "*IT.java", "**/src/test/**"),
        ("import ", "package "),
    ),
    Language(
        "kotlin",
        (".kt", ".kts"),
        ("*Test.kt", "*Tests.kt", "**/src/test/**"),
        ("import ", "package "),
    ),
    Language(
        "csharp", (".cs",), ("*Test.cs", "*Tests.cs", "**/*.Tests/**"), ("using ", "namespace ")
    ),
    Language("go", (".go",), ("*_test.go",), ("import ", "package ")),
    Language("rust", (".rs",), ("**/tests/**",), ("use ", "mod ", "extern crate ")),
    Language("php", (".php",), ("*Test.php",), ("use ", "namespace ", "require", "include")),
    Language(
        "ruby",
        (".rb",),
        ("*_spec.rb", "*_test.rb", "**/spec/**"),
        ("require ", "require_relative "),
    ),
    Language("c", (".c", ".h"), ("test_*.c", "*_test.c"), _C_FAMILY_IMPORTS),
    Language(
        "cpp",
        (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"),
        ("test_*.cpp", "*_test.cpp", "*_test.cc"),
        _C_FAMILY_IMPORTS,
    ),
    Language("swift", (".swift",), ("*Tests.swift", "*Test.swift"), ("import ",)),
    Language(
        "scala",
        (".scala",),
        ("*Test.scala", "*Spec.scala", "**/src/test/**"),
        ("import ", "package "),
    ),
    Language("dart", (".dart",), ("*_test.dart",), ("import ", "export ", "part ")),
)

COMMON_TEST_GLOBS: tuple[str, ...] = (
    "**/test/**",
    "**/tests/**",
    "**/testing/**",
    "**/spec/**",
)

_BY_EXTENSION: dict[str, Language] = {
    extension: language for language in LANGUAGES for extension in language.extensions
}
_BY_NAME: dict[str, Language] = {language.name: language for language in LANGUAGES}


def language_for(path: str) -> Language | None:
    """Return the language of a repository-relative path, or ``None`` if it is not code."""
    return _BY_EXTENSION.get(PurePosixPath(path).suffix.lower())


def language_named(name: str) -> Language | None:
    """Return the language with this configuration name."""
    return _BY_NAME.get(name)
