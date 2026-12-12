"""Package metadata for freshness, activity and licenses (SPEC §9.5.2): deps.dev for npm, PyPI,
Maven, Go, Cargo, NuGet and RubyGems; the ecosystem's registry for Composer (Packagist), pub and
Hex. Swift packages have no registry: not measured."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote

from spokeshave.inventory import Dependency
from spokeshave.network import Client

DEPS_DEV = "https://api.deps.dev/v3"
SYSTEMS = {
    "npm": "NPM",
    "pypi": "PYPI",
    "maven": "MAVEN",
    "golang": "GO",
    "cargo": "CARGO",
    "nuget": "NUGET",
    "gem": "RUBYGEMS",
}


@dataclass(frozen=True)
class Package:
    """What the registry knows about a package: release dates per version, whether it is
    deprecated or abandoned, and licenses per version where known."""

    released: Mapping[str, datetime]
    deprecated: bool = False
    licenses: Mapping[str, str] = field(default_factory=dict)
    reports_licenses: bool = True  # False when the registry says nothing about licenses
    # Versions the registry withdrew: yanked, retracted, retired or deprecated.
    withdrawn: frozenset[str] = frozenset()

    @property
    def latest_release(self) -> datetime | None:
        return max(self.released.values(), default=None)


def package(client: Client, dependency: Dependency, versions: Iterable[str] = ()) -> Package | None:
    """The registry data of a dependency, or ``None`` when no registry covers it; `versions`
    are the versions in use, whose licenses are looked up where that takes a request each."""
    if dependency.ecosystem in SYSTEMS:
        return _deps_dev(client, dependency, versions)
    if dependency.ecosystem == "composer":
        return _packagist(client, dependency.name)
    if dependency.ecosystem == "pub":
        return _pub(client, dependency.name)
    if dependency.ecosystem == "hex":
        return _hex(client, dependency.name)
    return None


def _date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _deps_dev(client: Client, dependency: Dependency, versions: Iterable[str]) -> Package | None:
    system = SYSTEMS[dependency.ecosystem]
    base = f"{DEPS_DEV}/systems/{system}/packages/{quote(dependency.name, safe='')}"
    data = client.get(base)
    if not isinstance(data, dict):
        return None
    released, default, withdrawn = _deps_dev_versions(data)
    licenses: dict[str, str] = {}
    deprecated = False
    for version in sorted({*versions, default} - {None}, key=str):
        details = client.get(f"{base}/versions/{quote(str(version), safe='')}")
        if not isinstance(details, dict):
            continue
        found = [str(item) for item in details.get("licenses") or [] if item]
        if found:
            licenses[str(version)] = all_of(found)
        deprecated = deprecated or (version == default and bool(details.get("isDeprecated")))
        if details.get("isDeprecated"):
            withdrawn.add(str(version))
    return Package(released, deprecated, licenses, withdrawn=frozenset(withdrawn))


def all_of(expressions: list[str]) -> str:
    """Several license expressions that all apply, each kept whole: `(A OR B) AND C`."""
    if len(expressions) == 1:
        return expressions[0]
    return " AND ".join(f"({expression})" for expression in expressions)


def any_of(expressions: list[str]) -> str:
    """Several license expressions of which one may be chosen."""
    if len(expressions) == 1:
        return expressions[0]
    return " OR ".join(f"({expression})" for expression in expressions)


def _deps_dev_versions(
    data: Mapping[str, Any],
) -> tuple[dict[str, datetime], str | None, set[str]]:
    """Release dates per version, the default (latest stable) version and the deprecated ones."""
    released: dict[str, datetime] = {}
    default = None
    withdrawn: set[str] = set()
    for item in data.get("versions") or []:
        version = str((item.get("versionKey") or {}).get("version", ""))
        when = _date(item.get("publishedAt"))
        if version and when is not None:
            released[version] = when
        if item.get("isDefault"):
            default = version
        if version and item.get("isDeprecated"):
            withdrawn.add(version)
    return released, default, withdrawn


def _packagist(client: Client, name: str) -> Package | None:
    data = client.get(f"https://repo.packagist.org/p2/{quote(name, safe='/')}.json")
    if not isinstance(data, dict):
        return None
    entries = _expand((data.get("packages") or {}).get(name) or [])
    released = {
        str(entry["version"]).removeprefix("v"): when
        for entry in entries
        if (when := _date(entry.get("time"))) is not None and "version" in entry
    }
    licenses = {
        str(entry["version"]).removeprefix("v"): any_of([str(item) for item in entry["license"]])
        for entry in entries
        if isinstance(entry.get("license"), list) and entry["license"] and "version" in entry
    }
    abandoned = bool(entries and entries[0].get("abandoned"))
    return Package(released, abandoned, licenses)


def _expand(entries: list[Any]) -> list[dict[str, Any]]:
    """Packagist's minified format: each entry repeats only what changed from the one before."""
    expanded: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        current = {**current, **entry}
        current = {key: value for key, value in current.items() if value != "__unset"}
        expanded.append(dict(current))
    return expanded


def _pub(client: Client, name: str) -> Package | None:
    data = client.get(f"https://pub.dev/api/packages/{quote(name, safe='')}")
    if not isinstance(data, dict):
        return None
    released = {
        str(item["version"]): when
        for item in data.get("versions") or []
        if "version" in item and (when := _date(item.get("published"))) is not None
    }
    retracted = frozenset(
        str(item["version"]) for item in data.get("versions") or [] if item.get("retracted")
    )
    return Package(
        released, bool(data.get("isDiscontinued")), reports_licenses=False, withdrawn=retracted
    )


def _hex(client: Client, name: str) -> Package | None:
    data = client.get(f"https://hex.pm/api/packages/{quote(name, safe='')}")
    if not isinstance(data, dict):
        return None
    released = {
        str(item["version"]): when
        for item in data.get("releases") or []
        if "version" in item and (when := _date(item.get("inserted_at"))) is not None
    }
    found = [str(item) for item in (data.get("meta") or {}).get("licenses") or []]
    licenses = {version: any_of(found) for version in released} if found else {}
    retired = frozenset(str(version) for version in data.get("retirements") or {})
    return Package(released, False, licenses, withdrawn=retired)
