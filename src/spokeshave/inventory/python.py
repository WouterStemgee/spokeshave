"""Python: requirement files, `pyproject.toml`, `Pipfile` and the Poetry, uv, PDM, Pipenv and
PEP 751 lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Any

from spokeshave.inventory.core import Dependency

_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*)"
)


def pep503(name: str) -> str:
    """The normalised name of a Python package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement(path: str, line: str, *, locked: bool = False) -> Dependency | None:
    """One requirement line; with `locked`, an exact pin (`==`) counts as locked."""
    match = _REQUIREMENT.match(line)
    if match is None or re.match(r"^\s*(?:[-#]|[a-z][a-z0-9+.-]*://|git\+)", line):
        return None
    spec = match.group("spec").strip()
    pinned = re.fullmatch(r"===?\s*([^\s,*]+)", spec)  # `==4.*` is a range
    version = pinned.group(1) if pinned else (spec or None)
    return Dependency(
        "pypi", pep503(match.group("name")), version, path, locked=locked and bool(pinned)
    )


def requirements(path: str, text: str) -> Iterator[Dependency]:
    """A requirements file. pip has no lockfile: a fully pinned file is the lock. Continuation
    lines are joined and options such as `--hash` dropped (`pip-compile --generate-hashes`)."""
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        code = re.sub(r"\s--?[a-z][\w-]*(?:[= ]\S+)?", " ", line.split(" #", 1)[0])
        dependency = requirement(path, code, locked=True)
        if dependency is not None:
            yield dependency


_INCLUDE = re.compile(r"^\s*(?:-r|--requirement)[\s=]\s*(\S+)", re.MULTILINE)


def includes(text: str) -> list[str]:
    """The files a requirements file includes with `-r` (constraints, `-c`, are not
    requirements), relative to its folder."""
    return _INCLUDE.findall(text)


def pyproject(path: str, text: str) -> Iterator[Dependency]:
    """`[project.dependencies]` and Poetry's `[tool.poetry.dependencies]`; extras, dependency
    groups and development dependencies are left out."""
    data = tomllib.loads(text)
    for line in data.get("project", {}).get("dependencies", []) or []:
        dependency = requirement(path, str(line))
        if dependency is not None:
            yield dependency
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for name, spec in poetry.items():
        optional = isinstance(spec, dict) and spec.get("optional") is True  # only for an extra
        if name.lower() != "python" and not _local(spec) and not optional:
            yield Dependency("pypi", pep503(name), _version(spec), path)


def pipfile(path: str, text: str) -> Iterator[Dependency]:
    """`[packages]` of a Pipfile (`[dev-packages]` is left out)."""
    for name, spec in (tomllib.loads(text).get("packages") or {}).items():
        if not _local(spec):
            yield Dependency("pypi", pep503(name), _version(spec), path)


def _version(spec: Any) -> str | None:
    value = spec.get("version") if isinstance(spec, dict) else spec
    return None if not isinstance(value, str) or value == "*" else value


def _local(spec: Any) -> bool:
    return isinstance(spec, dict) and any(key in spec for key in ("path", "file", "git", "url"))


def poetry_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        groups = package.get("groups") or [package.get("category", "main")]
        if _is_local_source(package):  # a path package of the repository: never sent anywhere
            local = _locked(path, package, package.get("dependencies") or {})
            yield replace(local, version=None, provided=True)
        elif "main" in groups and not package.get("optional"):
            yield _locked(path, package, package.get("dependencies") or {})


def pdm_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        if "default" in (package.get("groups") or ["default"]):
            needed = [_requirement_name(line) for line in package.get("dependencies") or []]
            yield _locked(path, package, needed)


def pylock(path: str, text: str) -> Iterator[Dependency]:
    """A PEP 751 lockfile (`pylock.toml`)."""
    for package in tomllib.loads(text).get("packages", []):
        if "version" in package:
            needed = [item.get("name", "") for item in package.get("dependencies") or []]
            yield _locked(path, package, needed)


def uv_lock(path: str, text: str) -> Iterator[Dependency]:
    """`uv.lock`: the project packages (editable or virtual) are the roots; their dependencies
    are direct, their development groups left out. Requested extras count."""
    packages = tomllib.loads(text).get("package", [])
    by_name = {pep503(package["name"]): package for package in packages}
    requested = _requested_extras(packages)
    roots = {name for root in packages if _is_project(root) for name in _uv_needs(root, by_name)}
    for package in packages:
        if _is_project(package) or _is_local_source(package):  # never sent anywhere
            needed = tuple(_uv_needs(package, by_name))
            yield Dependency(
                "pypi", pep503(package["name"]), None, path, requires=needed, provided=True
            )
            continue
        yield Dependency(
            "pypi",
            pep503(package["name"]),
            package.get("version"),
            path,
            direct=pep503(package["name"]) in roots,
            locked=True,
            requires=tuple(_uv_needs(package, by_name) + _extra_needs(package, requested)),
        )


def _requested_extras(packages: list[Mapping[str, Any]]) -> dict[str, set[str]]:
    """The extras of each package that some package of the lock asks for."""
    requested: dict[str, set[str]] = {}
    for package in packages:
        for item in package.get("dependencies") or []:
            requested.setdefault(pep503(item.get("name", "")), set()).update(
                item.get("extra") or []
            )
    return requested


def _extra_needs(package: Mapping[str, Any], requested: Mapping[str, set[str]]) -> list[str]:
    """What a package needs for its requested extras: installed with it, so reached through it."""
    extras = package.get("optional-dependencies") or {}
    return [
        pep503(entry.get("name", ""))
        for extra in sorted(requested.get(pep503(package["name"]), ()))
        for entry in extras.get(extra) or []
    ]


def _uv_needs(package: Mapping[str, Any], by_name: Mapping[str, Any]) -> list[str]:
    needed = []
    for item in package.get("dependencies") or []:
        name = pep503(item.get("name", ""))
        needed.append(name)
        extras = (by_name.get(name) or {}).get("optional-dependencies") or {}
        for extra in item.get("extra") or []:
            needed += [pep503(entry.get("name", "")) for entry in extras.get(extra) or []]
    return needed


def _is_project(package: Mapping[str, Any]) -> bool:
    source = package.get("source") or {}
    return bool(source.get("editable") or source.get("virtual"))


def _is_local_source(package: Mapping[str, Any]) -> bool:
    """A package from a folder or file: Poetry's `type`, uv's `directory` or `path` source."""
    source = package.get("source") or {}
    return source.get("type") in ("directory", "file") or bool(
        source.get("directory") or source.get("path")
    )


def pipfile_lock(path: str, text: str) -> Iterator[Dependency]:
    """`Pipfile.lock`: the `default` section (`develop` is left out)."""
    for name, entry in (json.loads(text).get("default") or {}).items():
        version = str(entry.get("version", "")).removeprefix("==") or None
        yield Dependency("pypi", pep503(name), version, path, direct=False, locked=True)


def _locked(path: str, package: Mapping[str, Any], needed: Iterable[str]) -> Dependency:
    return Dependency(
        "pypi",
        pep503(package["name"]),
        package.get("version"),
        path,
        direct=False,
        locked=True,
        requires=tuple(pep503(name) for name in needed if name),
    )


def _requirement_name(line: str) -> str:
    match = _REQUIREMENT.match(str(line))
    return match.group("name") if match else ""
