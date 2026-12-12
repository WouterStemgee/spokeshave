"""The dependency inventory: third-party dependencies from manifests and lockfiles (SPEC §9.5.1).

No package manager is ever run: files are parsed as data, so the inventory works offline and cannot
execute install scripts. Only production dependencies count; development, test and `provided`
dependencies are left out.

A manifest declares what a project needs; the nearest lockfile in its folder or above (a workspace
root) resolves it. When both are readable, the lockfile's packages count, the manifest's
production dependencies are the direct ones, and the transitive ones are those reachable from
them through the lockfile's own dependency lists, so packages that only development tools need are
left out. A manifest without a readable lockfile counts with its declared ranges.
"""

from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import replace
from pathlib import PurePosixPath

from spokeshave.inventory import javascript, jvm, other, python
from spokeshave.inventory.core import Dependency, Parser

__all__ = ["LOCKFILES", "Dependency", "inventory", "is_inventory_file", "merged"]

PARSERS: dict[str, Parser] = {
    "package.json": javascript.package_json,
    "package-lock.json": javascript.package_lock,
    "npm-shrinkwrap.json": javascript.package_lock,
    "yarn.lock": javascript.yarn_lock,
    "pnpm-lock.yaml": javascript.pnpm_lock,
    "bower.json": javascript.bower_json,
    "libman.json": javascript.libman_json,
    "pyproject.toml": python.pyproject,
    "Pipfile": python.pipfile,
    "Pipfile.lock": python.pipfile_lock,
    "poetry.lock": python.poetry_lock,
    "uv.lock": python.uv_lock,
    "pdm.lock": python.pdm_lock,
    "pylock.toml": python.pylock,
    "pom.xml": jvm.pom,
    "gradle.lockfile": jvm.gradle_lockfile,
    "ivy.xml": jvm.ivy,
    "build.sbt": jvm.sbt,
    "go.mod": other.go_mod,
    "Cargo.toml": other.cargo_toml,
    "Cargo.lock": other.cargo_lock,
    "composer.json": other.composer_json,
    "composer.lock": other.composer_lock,
    "Gemfile": other.gemfile,
    "Gemfile.lock": other.gemfile_lock,
    "packages.lock.json": other.nuget_lock,
    "Package.swift": other.package_swift,
    "Package.resolved": other.package_resolved,
    "pubspec.yaml": other.pubspec_yaml,
    "pubspec.lock": other.pubspec_lock,
    "mix.exs": other.mix_exs,
    "mix.lock": other.mix_lock,
}
_GRADLE = ("build.gradle", "build.gradle.kts")
_CATALOG = "libs.versions.toml"
_PROJECT_FILES = (".csproj", ".fsproj", ".vbproj")
_REQUIREMENTS = re.compile(r"(^|/)requirements[\w.-]*\.(txt|in)$")

# The lockfiles that resolve each kind of manifest, nearest folder first.
LOCKFILES: dict[str, tuple[str, ...]] = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"),
    "Pipfile": ("Pipfile.lock",),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "Package.swift": ("Package.resolved",),
    "pubspec.yaml": ("pubspec.lock",),
    "mix.exs": ("mix.lock",),
    "build.gradle": ("gradle.lockfile",),
    "build.gradle.kts": ("gradle.lockfile",),
    "project": ("packages.lock.json",),  # .NET project files
}
_LOCK_NAMES = frozenset(name for names in LOCKFILES.values() for name in names)
_ERRORS = (
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,  # nesting too deep for the JSON or TOML reader: a note, never a crash
    ET.ParseError,
    tomllib.TOMLDecodeError,
)


def is_inventory_file(path: str) -> bool:
    """Whether the inventory reads this file."""
    name = PurePosixPath(path).name
    return (
        name in PARSERS
        or name in _GRADLE
        or name == _CATALOG
        or name.endswith(_PROJECT_FILES)
        or _requirements_file(path)
    )


def _requirements_file(path: str) -> bool:
    name = PurePosixPath(path).name
    return bool(_REQUIREMENTS.search(path)) and not re.search(r"(dev|test|doc|lint)", name)


def inventory(files: Mapping[str, bytes]) -> tuple[list[Dependency], list[str]]:
    """Dependencies from every manifest and lockfile among `files`, with notes on files that could
    not be read."""
    texts = {
        path: content.decode("utf-8-sig", "replace")
        for path, content in sorted(files.items())
        if is_inventory_file(path)
    }
    parsed: dict[str, list[Dependency]] = {}
    notes: list[str] = []
    catalogs = _catalogs(texts, notes)
    for path, text in texts.items():
        if PurePosixPath(path).name == _CATALOG:
            continue
        try:
            parsed[path] = list(_parse(path, text, catalogs))
        except _ERRORS as error:
            notes.append(f"skipped {path}: {type(error).__name__}")
    return _resolved(parsed), notes


def _catalogs(texts: Mapping[str, str], notes: list[str]) -> dict[str, jvm.Catalog]:
    """Version catalogs by the folder of the build they belong to (the parent of `gradle/`)."""
    catalogs: dict[str, jvm.Catalog] = {}
    for path, text in texts.items():
        if PurePosixPath(path).name != _CATALOG:
            continue
        try:
            catalogs[str(PurePosixPath(path).parent.parent)] = jvm.version_catalog(text)
        except _ERRORS as error:
            notes.append(f"skipped {path}: {type(error).__name__}")
    return catalogs


def _parse(path: str, text: str, catalogs: Mapping[str, jvm.Catalog]) -> Iterable[Dependency]:
    name = PurePosixPath(path).name
    if name in PARSERS:
        return PARSERS[name](path, text)
    if name in _GRADLE:
        return jvm.gradle(path, text, _nearest(catalogs, path) or {})
    if name.endswith(_PROJECT_FILES):
        return other.csproj(path, text)
    return python.requirements(path, text)


def _nearest(by_folder: Mapping[str, jvm.Catalog], path: str) -> jvm.Catalog | None:
    for folder in _folders(path):
        if folder in by_folder:
            return by_folder[folder]
    return None


def _folders(path: str) -> list[str]:
    """The folder of a file and every folder above it, nearest first, as `.`-rooted strings."""
    parent = PurePosixPath(path).parent
    return [str(folder) for folder in (parent, *parent.parents)]


def _kind(path: str) -> str:
    name = PurePosixPath(path).name
    return "project" if name.endswith(_PROJECT_FILES) else name


def _lockfile_of(manifest: str, parsed: Mapping[str, list[Dependency]]) -> str | None:
    """The readable lockfile that resolves a manifest: in its folder or the nearest one above."""
    names = LOCKFILES.get(_kind(manifest), ())
    for folder in _folders(manifest):
        for name in names:
            candidate = str(PurePosixPath(folder) / name).removeprefix("./")
            if candidate in parsed:
                return candidate
    return None


def _resolved(parsed: Mapping[str, list[Dependency]]) -> list[Dependency]:
    manifests_of: dict[str, list[str]] = defaultdict(list)
    found: list[Dependency] = []
    for path, entries in parsed.items():
        if PurePosixPath(path).name in _LOCK_NAMES:
            continue
        lock = _lockfile_of(path, parsed)
        if lock is None:
            found += entries
        else:
            manifests_of[lock].append(path)
    for path, entries in parsed.items():
        if PurePosixPath(path).name not in _LOCK_NAMES:
            continue
        declared = [entry for manifest in manifests_of.get(path, []) for entry in parsed[manifest]]
        found += _production(entries, declared)
    return merged(found)


def _production(locked: list[Dependency], declared: list[Dependency]) -> list[Dependency]:
    """A lockfile's packages that production needs: reachable from the direct dependencies
    (the manifests' production dependencies, or the lockfile's own when no manifest is readable)
    through the lockfile's dependency lists, when it has them."""
    roots = {entry.name for entry in declared} or {entry.name for entry in locked if entry.direct}
    marked = [replace(entry, direct=entry.name in roots) for entry in locked]
    if not roots or not any(entry.requires for entry in locked):
        return marked
    by_name: dict[str, list[Dependency]] = defaultdict(list)
    for entry in locked:
        by_name[entry.name].append(entry)
    reachable: set[str] = set()
    pending = [name for name in roots if name in by_name]
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        reachable.add(name)
        pending += [needed for entry in by_name[name] for needed in entry.requires]
    return [entry for entry in marked if entry.name in reachable]


def merged(found: list[Dependency]) -> list[Dependency]:
    """One entry per package and version: the direct declaration wins, then the locked one."""
    best: dict[tuple[str, str, str | None], Dependency] = {}
    for dependency in found:
        key = (dependency.ecosystem, dependency.name, dependency.version)
        current = best.get(key)
        if current is None or (dependency.direct, dependency.locked) > (
            current.direct,
            current.locked,
        ):
            best[key] = dependency
    return sorted(best.values(), key=lambda item: (item.ecosystem, item.name, item.version or ""))
