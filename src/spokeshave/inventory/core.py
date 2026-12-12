"""What every inventory parser shares: the dependency record and small helpers."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

# Package URL types whose names carry a namespace before the last `/`.
_NAMESPACED = frozenset({"npm", "golang", "composer", "swift"})


@dataclass(frozen=True)
class Dependency:
    """A third-party dependency as one manifest or lockfile declares it."""

    ecosystem: str  # the package URL type: npm, pypi, golang, cargo, maven, nuget, gem, ...
    name: str
    version: str | None  # exact when locked; a range or None when only declared
    manifest: str  # the repository path of the declaring file
    direct: bool = True
    locked: bool = False
    managed: bool = True  # False for files copied into the repository
    license: str | None = None  # an SPDX expression, when the lockfile records one
    lockable: bool = True  # whether this declaration's package manager writes a lockfile
    # Names of the packages this one depends on, when its lockfile records them.
    requires: tuple[str, ...] = field(default=(), compare=False, repr=False)
    # A production root by the lockfile's own record (a root package's runtime dependency).
    root: bool = field(default=False, compare=False, repr=False)
    # Other manifests that declare the same package and version.
    also_in: tuple[str, ...] = field(default=(), compare=False, repr=False)
    # The name it is installed under, when an alias differs from the package (`npm:lodash@4`).
    installed_as: str | None = field(default=None, compare=False, repr=False)
    # A name the lockfile satisfies without a registry package (Composer `provide`/`replace`, a
    # git gem): never a dependency itself, but a declaration of it is not missing from the lock.
    provided: bool = field(default=False, compare=False, repr=False)

    @property
    def key(self) -> str:
        """The name a lockfile's dependency lists use for it."""
        return self.installed_as or self.name

    @property
    def paths(self) -> tuple[str, ...]:
        """Every manifest or lockfile that declares it."""
        return (self.manifest, *self.also_in)

    @property
    def exact_version(self) -> str | None:
        """The one release in use: from a lockfile, or a declaration that pins a single version
        in its ecosystem's syntax (a bare Cargo `1`, npm `4.17` or NuGet `1.2.3` is a range)."""
        if not self.version:
            return None
        version = self.version.strip()
        if self.locked:  # only a version: never a URL, a branch or a wildcard
            return version if exact(version) and "*" not in version else None
        return pinned(self.ecosystem, version)

    @property
    def purl(self) -> str:
        """The package URL (https://github.com/package-url/purl-spec)."""
        namespace, name = "", self.name
        if self.ecosystem == "maven":
            namespace, _, name = self.name.partition(":")
        elif self.ecosystem in _NAMESPACED:
            namespace, _, name = self.name.rpartition("/")
        parts = [quote(part, safe="") for part in namespace.split("/") if part]
        path = "/".join([*parts, quote(name, safe="")])
        exact_version = self.exact_version
        version = f"@{quote(exact_version, safe='')}" if exact_version else ""
        return f"pkg:{self.ecosystem}/{path}{version}"


def exact(version: str) -> bool:
    """Whether a version looks like one release rather than a range expression."""
    return bool(re.fullmatch(r"v?\d[\w.+-]*", version))


_RELEASE = re.compile(r"v?\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.+-]+)?")
_SEMVER_FULL = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def pinned(ecosystem: str, version: str) -> str | None:
    """The single release a declared version pins, or ``None`` for a range."""
    if ecosystem == "npm":  # `1.2.3` or `=1.2.3`; `1.2`, `1.x` and `^1.2.3` are ranges
        bare = version.removeprefix("=").strip()
        return bare if _SEMVER_FULL.fullmatch(bare) else None
    if ecosystem == "cargo":  # `1.2.3` is a caret range; only `=1.2.3` pins
        match = re.fullmatch(r"=\s*(\d+\.\d+\.\d+\S*)", version)
        return match.group(1) if match else None
    if ecosystem == "nuget":  # `[1.2.3]` pins; `1.2.3` is a minimum NuGet resolves to itself
        match = re.fullmatch(r"\[\s*([^,\]\s]+)\s*\]", version)
        if match:
            return match.group(1)
        return version if re.fullmatch(r"\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?", version) else None
    if ecosystem == "maven":  # soft requirements are exact; `[1,2)` and `1.x` are ranges
        return version if re.fullmatch(r"\d[\w.\-]*", version) and "x" not in version else None
    return version if _RELEASE.fullmatch(version) and "x" not in version.lower() else None


Parser = Callable[[str, str], Iterator[Dependency]]


def license_of(value: Any) -> str | None:
    """An SPDX expression from a lockfile's license field (a string, or `{"type": ...}`)."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, dict) and isinstance(value.get("type"), str):
        return str(value["type"])
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return " OR ".join(value)
    return None


def indented(text: str) -> Iterator[tuple[int, str]]:
    """Non-blank, non-comment lines with their indentation, for YAML-like files read line by line
    (Spokeshave has no YAML parser, and needs none for these files)."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            yield len(line) - len(line.lstrip(" ")), stripped


def unquoted(text: str) -> str:
    return text.strip().strip("'\"")
