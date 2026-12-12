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
        version = f"@{quote(self.version, safe='')}" if self.version and exact(self.version) else ""
        return f"pkg:{self.ecosystem}/{path}{version}"


def exact(version: str) -> bool:
    """Whether a version is one release, not a range."""
    return bool(re.fullmatch(r"v?\d[\w.+-]*", version))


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
