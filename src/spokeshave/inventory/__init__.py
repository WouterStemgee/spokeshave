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

import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from spokeshave.inventory import javascript, jvm, other, python
from spokeshave.inventory.core import Dependency, Parser
from spokeshave.scope import TOO_LARGE

__all__ = [
    "LOCKFILES",
    "Dependency",
    "inventory",
    "is_inventory_file",
    "merged",
    "requirement_includes",
]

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
# MSBuild imports `Directory.Build.props` into every project below its folder.
_PROPS = "Directory.Build.props"
_REQUIREMENTS = re.compile(r"(^|/)requirements([\w.-]*|/[\w.-]+)\.(txt|in)$")
# Requirement files for development rather than production, by a word of their name.
_NOT_PRODUCTION = frozenset(
    {"dev", "develop", "development", "test", "tests", "testing", "doc", "docs", "lint", "ci"}
)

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
        or name in (_CATALOG, _PROPS)
        or name.endswith(_PROJECT_FILES)
        or _requirements_file(path)
    )


def _requirements_file(path: str) -> bool:
    return bool(_REQUIREMENTS.search(path)) and _production_name(path)


def _production_name(path: str) -> bool:
    words = re.split(r"[-_.]", PurePosixPath(path).stem.lower())
    return not _NOT_PRODUCTION.intersection(words)


def requirement_includes(files: Mapping[str, bytes]) -> set[str]:
    """The files that requirement files among `files` include with `-r`, transitively, however
    they are named; development ones are left out."""
    found: set[str] = set()
    pending = [path for path in files if _requirements_file(path)]
    while pending:
        path = pending.pop()
        text = files[path].decode("utf-8-sig", "replace")
        for target in python.includes(text):
            included = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            if included in files and included not in found and _production_name(included):
                found.add(included)
                pending.append(included)
    return found


def inventory(files: Mapping[str, bytes]) -> tuple[list[Dependency], list[str]]:
    """Dependencies from every manifest and lockfile among `files`, with notes on files that could
    not be read."""
    wanted = {path for path in files if is_inventory_file(path)} | requirement_includes(files)
    notes = [f"skipped {path}: too large" for path in sorted(wanted) if files[path] == TOO_LARGE]
    texts = {
        path: files[path].decode("utf-8-sig", "replace")
        for path in sorted(wanted)
        if files[path] != TOO_LARGE and not _compiled(path, wanted)
    }
    parsed: dict[str, list[Dependency]] = {}
    catalogs = _catalogs(texts, notes)
    for path, text in texts.items():
        if PurePosixPath(path).name == _CATALOG:
            continue
        try:
            parsed[path] = list(_parse(path, text, catalogs))
        except _ERRORS as error:
            notes.append(f"skipped {path}: {type(error).__name__}")
    known = _Known(_with_props(parsed), unread=wanted - parsed.keys(), own=_own_names(texts))
    return _resolved(known), notes


def _compiled(path: str, paths: set[str]) -> bool:
    """A pip-tools source (`requirements.in`) whose compiled, pinned `.txt` is present."""
    return path.endswith(".in") and f"{path[:-3]}.txt" in paths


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
    if name.endswith(_PROJECT_FILES) or name == _PROPS:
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


def _lockfile_of(manifest: str, available: set[str]) -> str | None:
    """The lockfile that resolves a manifest: in its folder or the nearest one above."""
    names = LOCKFILES.get(_kind(manifest), ())
    for folder in _folders(manifest):
        for name in names:
            candidate = str(PurePosixPath(folder) / name).removeprefix("./")
            if candidate in available:
                return candidate
    return None


def _with_props(parsed: dict[str, list[Dependency]]) -> dict[str, list[Dependency]]:
    """Each .NET project with the package references of the `Directory.Build.props` files in its
    folder and above, as MSBuild imports them. Props files count on their own only when no project
    is below them."""
    props = {
        path: entries for path, entries in parsed.items() if PurePosixPath(path).name == _PROPS
    }
    result = {path: entries for path, entries in parsed.items() if path not in props}
    used: set[str] = set()
    for path in [path for path in result if path.endswith(_PROJECT_FILES)]:
        folders = set(_folders(path))
        imported = [prop for prop in props if str(PurePosixPath(prop).parent) in folders]
        used.update(imported)
        result[path] = [*result[path], *(entry for prop in imported for entry in props[prop])]
    result.update({path: entries for path, entries in props.items() if path not in used})
    return result


@dataclass(frozen=True)
class _Known:
    """What the inventory read: dependencies per file, the inventory files it could not read, and
    the repository's own packages (workspace members) with the folders of their manifests."""

    parsed: Mapping[str, list[Dependency]]
    unread: set[str]
    own: Mapping[str, frozenset[str]]


def _resolved(known: _Known) -> list[Dependency]:
    """Every manifest's dependencies through its lockfile. A manifest whose lockfile exists but
    could not be read counts with its declared ranges, but is not reported as unlocked."""
    manifests_of: dict[str, list[str]] = defaultdict(list)
    found: list[Dependency] = []
    for path, entries in known.parsed.items():
        if PurePosixPath(path).name in _LOCK_NAMES:
            continue
        lock = _lockfile_of(path, set(known.parsed) | known.unread)
        if lock is None or lock in known.unread:
            found += [replace(entry, lockable=lock is None and entry.lockable) for entry in entries]
        else:
            manifests_of[lock].append(path)
    for path, entries in known.parsed.items():
        if PurePosixPath(path).name in _LOCK_NAMES:
            manifests = manifests_of.get(path)
            declared = [entry for manifest in manifests or [] for entry in known.parsed[manifest]]
            packages = [entry for entry in entries if not entry.provided]
            flat = PurePosixPath(path).name in _FLAT
            found += _production(packages, declared if manifests else None, flat=flat)
            found += _unresolved(path, entries, (declared, known))
    return merged(found)


def _unresolved(
    lock: str, locked: list[Dependency], context: tuple[list[Dependency], _Known]
) -> list[Dependency]:
    """Declared dependencies that the lockfile does not have, under any name (a manifest changed
    since it was locked, or a nested project it does not cover): they count with their declared
    ranges. Names the lockfile provides, and the repository's own packages, are not missing."""
    declared, known = context
    names = {name.lower() for entry in locked for name in _names(entry)}
    folder = PurePosixPath(lock).parent
    return [
        entry
        for entry in declared
        if not names.intersection(name.lower() for name in _names(entry))
        and not _own(entry, known.own, folder)
    ]


def _own(entry: Dependency, own: Mapping[str, frozenset[str]], folder: PurePosixPath) -> bool:
    """Whether a declared dependency is a package of the repository under the lockfile's folder."""
    return any(
        PurePosixPath(place) == folder or folder in PurePosixPath(place).parents
        for place in own.get(entry.name.lower(), ())
    )


def _names(entry: Dependency) -> set[str]:
    """The names a lockfile's dependency lists may use for a package: its own, and the one it is
    installed under (an alias)."""
    return {entry.name, entry.key}


# Lockfiles that do not record which package needs which.
_FLAT = frozenset(
    {"gradle.lockfile", "Package.resolved", "pubspec.lock", "pylock.toml", "Pipfile.lock"}
)


def _production(
    locked: list[Dependency], declared: list[Dependency] | None, *, flat: bool
) -> list[Dependency]:
    """A lockfile's packages that production needs: reachable from the direct dependencies
    through the lockfile's dependency lists. The direct ones are those installed under a name the
    paired manifests declare, and the roots the lockfile records itself, or the lockfile's own
    direct ones when no manifest is readable. A lockfile format without dependency lists
    (`gradle.lockfile`, `Package.resolved`) counts whole: it cannot tell what needs what."""
    if declared is None:
        roots = {entry.key.lower() for entry in locked if entry.direct}
    else:
        roots = {entry.key.lower() for entry in declared} | {
            entry.key.lower() for entry in locked if entry.root
        }
    marked = [replace(entry, direct=entry.key.lower() in roots) for entry in locked]
    if flat:
        return marked
    reached = _reachable(locked, roots)
    return [item for item, entry in zip(marked, locked, strict=True) if id(entry) in reached]


def _reachable(locked: list[Dependency], roots: set[str]) -> set[int]:
    """The entries reachable from the roots: following each entry's dependency lists by any name
    a package goes by, and the other records of the same package and version."""
    by_name: dict[str, list[Dependency]] = defaultdict(list)
    same: dict[tuple[str, str | None], list[Dependency]] = defaultdict(list)
    for entry in locked:
        for name in _names(entry):
            by_name[name.lower()].append(entry)
        same[(entry.name.lower(), entry.version)].append(entry)
    reached: set[int] = set()
    pending = [entry for entry in locked if entry.key.lower() in roots]
    while pending:
        entry = pending.pop()
        if id(entry) in reached:
            continue
        reached.add(id(entry))
        pending += same[(entry.name.lower(), entry.version)]
        pending += [item for needed in entry.requires for item in by_name.get(needed.lower(), [])]
    return reached


def _own_names(texts: Mapping[str, str]) -> dict[str, frozenset[str]]:
    """The repository's own packages, from their manifests (npm `name`, Cargo `[package] name`,
    Python `[project] name`, Composer `name`, pub `name:`), with the folders that declare them."""
    places: dict[str, set[str]] = defaultdict(set)
    for path, text in texts.items():
        found = _own_name(PurePosixPath(path).name, text)
        if found:
            places[found.lower()].add(str(PurePosixPath(path).parent))
    return {name: frozenset(folders) for name, folders in places.items()}


def _own_name(file: str, text: str) -> str | None:
    try:
        if file in ("package.json", "composer.json"):
            name = json.loads(text).get("name")
        elif file == "Cargo.toml":
            name = tomllib.loads(text).get("package", {}).get("name")
        elif file == "pyproject.toml":
            data = tomllib.loads(text)
            name = data.get("project", {}).get("name") or data.get("tool", {}).get(
                "poetry", {}
            ).get("name")
            name = python.pep503(name) if isinstance(name, str) else None
        else:
            match = re.search(r"^name:\s*(\S+)", text, re.M) if file == "pubspec.yaml" else None
            name = match.group(1) if match else None
    except (*_ERRORS, AttributeError):
        return None
    return name if isinstance(name, str) else None


def merged(found: list[Dependency]) -> list[Dependency]:
    """One entry per package and version: the direct declaration wins, then the locked one; the
    other declaring files are kept in `also_in`."""
    groups: dict[tuple[str, str, str | None], list[Dependency]] = defaultdict(list)
    for dependency in found:
        groups[(dependency.ecosystem, dependency.name, dependency.version)].append(dependency)
    best = []
    for entries in groups.values():
        winner = min(entries, key=lambda item: (not item.direct, not item.locked, item.manifest))
        others = sorted({path for entry in entries for path in entry.paths} - {winner.manifest})
        best.append(
            replace(
                winner,
                also_in=tuple(others),
                # what every declaration says the package needs, and a license any of them knows
                requires=tuple(dict.fromkeys(name for entry in entries for name in entry.requires)),
                license=winner.license or next((e.license for e in entries if e.license), None),
            )
        )
    return sorted(best, key=lambda item: (item.ecosystem, item.name, item.version or ""))
