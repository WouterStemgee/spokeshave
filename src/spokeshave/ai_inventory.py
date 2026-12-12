"""The AI technology inventory (SPEC §9.5.5): which AI technologies a system uses, matched from
the dependency inventory against a curated list. It is reported, and never affects a rating."""

from __future__ import annotations

import fnmatch
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any

from spokeshave.inventory import Dependency


@dataclass(frozen=True)
class Technology:
    """An AI technology in use: what it is, and the packages and manifests that show it."""

    name: str
    category: str
    packages: tuple[str, ...] = field(default=())  # package URLs
    manifests: tuple[str, ...] = field(default=())

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "packages": list(self.packages),
            "manifests": list(self.manifests),
        }


@cache
def catalog() -> dict[str, Any]:
    resource = resources.files("spokeshave").joinpath("data", "ai-technologies.toml")
    text = resource.read_text(encoding="utf-8")
    return tomllib.loads(text)


def categories() -> dict[str, str]:
    """Category keys and their titles, in report order."""
    return dict(catalog()["categories"])


def technologies(dependencies: Iterable[Dependency]) -> list[Technology]:
    """The AI technologies the dependencies show, in catalog order."""
    found = list(dependencies)
    result = []
    for entry in catalog()["technology"]:
        patterns = [str(pattern).casefold() for pattern in entry["packages"]]
        matched = [
            dependency
            for dependency in found
            if any(
                fnmatch.fnmatchcase(f"{dependency.ecosystem}:{dependency.name}".casefold(), pattern)
                for pattern in patterns
            )
        ]
        if matched:
            result.append(
                Technology(
                    entry["name"],
                    entry["category"],
                    tuple(sorted({dependency.purl for dependency in matched})),
                    tuple(sorted({dependency.manifest for dependency in matched})),
                )
            )
    return result
