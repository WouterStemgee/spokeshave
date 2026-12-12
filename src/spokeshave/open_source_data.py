"""The data open-source health needs from outside the repository (SPEC §9.5.2): advisories from
OSV and release history from deps.dev or the ecosystem's registry. Only managed dependencies with
an exact version are looked up, never those matching `open_source.blocklist`."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from spokeshave import osv, registries
from spokeshave.inventory import Dependency
from spokeshave.network import Client, NetworkError
from spokeshave.osv import Advisory
from spokeshave.registries import Package
from spokeshave.versions import Version, scheme_of


@dataclass(frozen=True)
class Enrichment:
    """Advisories per package URL and registry data per (ecosystem, name); a key that is missing
    means not measured."""

    advisories: Mapping[str, list[Advisory]] = field(default_factory=dict)
    packages: Mapping[tuple[str, str], Package] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
    advisories_measured: bool = False  # OSV answered, online or offline


def eligible(dependency: Dependency, blocklist: Sequence[re.Pattern[str]]) -> bool:
    """Whether a dependency may be looked up: managed, exact and not an internal package."""
    return (
        dependency.managed
        and dependency.exact_version is not None
        and not any(pattern.search(dependency.name) for pattern in blocklist)
    )


def enrich(
    dependencies: Iterable[Dependency],
    client: Client,
    blocklist: Sequence[re.Pattern[str]],
    osv_database: Path | None = None,
) -> Enrichment:
    every = list(dependencies)
    wanted = [dependency for dependency in every if eligible(dependency, blocklist)]
    notes: list[str] = []
    advisories = _advisories(wanted, client, osv_database, notes)
    # Measured only when OSV answered for every managed package of its ecosystems, ranges and
    # blocklisted names included: otherwise a triaged vulnerability of a package that was not
    # looked up could count as fixed.
    could = [item for item in every if item.managed and item.ecosystem in osv.ECOSYSTEMS]
    measured = advisories is not None and all(item.purl in advisories for item in could)
    packages = _packages(wanted, client, notes) if client.enabled else {}
    if not client.enabled:
        notes.append("not run: freshness and activity need network (" + _ALLOW + ")")
        if osv_database is None:
            notes.append(
                "not run: vulnerabilities need network or an OSV database (" + _ALLOW + ")"
            )
    return Enrichment(advisories or {}, packages, tuple(notes), measured)


_ALLOW = "allow it with --network or network.enabled = true"


def _advisories(
    wanted: list[Dependency], client: Client, osv_database: Path | None, notes: list[str]
) -> dict[str, list[Advisory]] | None:
    """Advisories per package URL; ``None`` when OSV was not asked or did not answer, so that
    nothing counts as measured (a vulnerability is never taken as fixed for want of an answer)."""
    if osv_database is not None:
        if osv_database.is_dir():
            database = osv.OfflineDatabase(osv_database)
            found = database.query(wanted)
            notes += [f"not run: no readable OSV archive for {name}" for name in database.missing()]
            return found
        notes.append(f"not run: no OSV database at {osv_database}")
        return None
    if not client.enabled:
        return None
    try:
        return osv.query(client, wanted)
    except NetworkError as error:
        notes.append(f"not run: OSV failed: {error}")
        return None


def _packages(
    wanted: list[Dependency], client: Client, notes: list[str]
) -> dict[tuple[str, str], Package]:
    packages: dict[tuple[str, str], Package] = {}
    failures = 0
    versions: dict[tuple[str, str], set[str]] = defaultdict(set)
    for item in wanted:
        versions[(item.ecosystem, item.name)].add(item.exact_version or "")
    for dependency in {(item.ecosystem, item.name): item for item in wanted}.values():
        key = (dependency.ecosystem, dependency.name)
        try:
            found = registries.package(client, dependency, sorted(versions[key] - {""}))
        except NetworkError as error:  # one registry or package failing stops only itself
            notes.append(f"not run: release data for {dependency.name} failed: {error}")
            failures += 1
            if failures >= _FAILURES:
                notes.append("not run: release data for the remaining packages (repeated failures)")
                return packages
            continue
        failures = 0
        if found is not None:
            packages[(dependency.ecosystem, dependency.name)] = found
    return packages


_FAILURES = 5  # consecutive failed registry lookups before the rest are given up


# -- freshness and activity (SPEC §9.5.2), as of the committer date of HEAD ----------------------

YEAR_DAYS = 365.25
FRESHNESS_LEVELS = ((3.5, "critical"), (2.0, "high"), (1.0, "medium"), (0.0, "low"))
ACTIVITY_LEVELS = ((5.5, "critical"), (4.0, "high"), (2.0, "medium"), (1.0, "low"))


@dataclass(frozen=True)
class Releases:
    """A dependency's position in its release history."""

    freshness: str | None  # risk; None when not measured
    freshness_years: float | None  # how long a newer release has been available
    activity: str | None
    activity_years: float | None  # time since the latest release
    next: tuple[str, str] | None  # the first newer release and its date
    latest: tuple[str, str] | None  # the latest release and its date
    released: str | None = None  # the release date of the version in use


def releases(dependency: Dependency, package: Package | None, reference: datetime) -> Releases:
    """Freshness and activity of one dependency, counting only releases up to `reference`."""
    if package is None:
        return Releases(None, None, None, None, None, None)
    released = {version: when for version, when in package.released.items() if when <= reference}
    scheme = scheme_of(dependency.ecosystem)
    stable = sorted(
        version for version in (Version(text, scheme) for text in released) if version.stable
    )
    latest = (stable[-1].text, released[stable[-1].text].date().isoformat()) if stable else None
    activity, activity_years = _activity(package, released, reference)
    exact = dependency.exact_version
    in_use = released.get(exact or "")
    date = in_use.date().isoformat() if in_use else None
    if not exact or not stable:
        return Releases(None, None, activity, activity_years, None, latest, date)
    current = Version(exact, scheme)
    later = [version for version in stable if version > current]
    if not later:
        return Releases("none", 0.0, activity, activity_years, None, latest, date)
    first = min(released[version.text] for version in later)
    years = (reference - first).days / YEAR_DAYS
    level = next(name for floor, name in FRESHNESS_LEVELS if years > floor or floor == 0.0)
    following = (later[0].text, released[later[0].text].date().isoformat())
    return Releases(level, years, activity, activity_years, following, latest, date)


def _activity(
    package: Package, released: Mapping[str, datetime], reference: datetime
) -> tuple[str | None, float | None]:
    if package.deprecated:  # also without release dates
        years = (reference - max(released.values())).days / YEAR_DAYS if released else None
        return "critical", years
    if not released:
        return None, None
    years = (reference - max(released.values())).days / YEAR_DAYS
    return next((name for floor, name in ACTIVITY_LEVELS if years > floor), "none"), years
