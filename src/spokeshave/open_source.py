"""Open-source health: risk per dependency and dimension, findings and ratings (SPEC §9.5).

This module measures what needs no network: license (when a lockfile records it), stability and
management, plus unmanaged copies of third-party code. Dimensions without data are `not measured`,
never `none`.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import math
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from spokeshave import git, sbom, spdx
from spokeshave.ai_inventory import Technology, technologies
from spokeshave.analysis import LIBRARY_CATEGORIES, Snapshot
from spokeshave.config import OPEN_SOURCE_DIMENSIONS, Config, ConfigError
from spokeshave.findings import Finding, Location, Measure, fingerprint, quoted, register
from spokeshave.findings import Rule as RuleDocumentation
from spokeshave.globs import matches_any
from spokeshave.inventory import Dependency, inventory, merged
from spokeshave.network import Client
from spokeshave.open_source_data import Enrichment, Releases, enrich, releases
from spokeshave.osv import Advisory
from spokeshave.rating import PERCENT, Scale, geometric_mean, rate
from spokeshave.registries import Package
from spokeshave.versions import Version, scheme_of

RISKS = ("none", "low", "medium", "high", "critical")

_RULES = {
    "vulnerability": (
        "A dependency with a known vulnerability in the version used.",
        "Upgrade to the smallest version that fixes the advisory, or exclude it with a reason "
        "if the vulnerable code is not reachable.",
    ),
    "license": (
        "A dependency whose license is restrictive, unknown or against your policy.",
        "Replace the dependency, get the license approved and record that in your policy, or "
        "exclude it with a reason.",
    ),
    "freshness": (
        "A dependency for which a newer version has been available for a long time.",
        "Upgrade it; long-outdated dependencies make later security fixes harder to take.",
    ),
    "activity": (
        "A dependency whose project has not released for a long time, or is deprecated.",
        "Look for a maintained alternative, or plan to take ownership of the code you depend on.",
    ),
    "stability": (
        "A pre-release or 0.x version of a dependency in production code.",
        "Move to a stable release when one exists, or accept the risk with a reason.",
    ),
    "management": (
        "A dependency that no package manager manages: copied into the repository, or declared "
        "without a lockfile.",
        "Declare it in a manifest and commit the lockfile, so versions are pinned and visible.",
    ),
}
for _dimension, (_definition, _guidance) in _RULES.items():
    register(
        RuleDocumentation(
            f"open-source/{_dimension}",
            "open-source",
            f"Open-source {_dimension} risk",
            _definition,
            _guidance,
        )
    )
DIMENSIONS = OPEN_SOURCE_DIMENSIONS
REPORTED = frozenset({"medium", "high", "critical"})  # risks that become findings (SPEC §10.2)

# Default license classes, following the published guidance (SPEC §9.5.2). Matched on SPDX
# identifiers by prefix, most specific first.
LICENSE_CLASSES: tuple[tuple[str, str], ...] = (
    ("AGPL-", "critical"),
    ("CC-BY-NC-ND", "high"),
    ("CC-BY-NC", "high"),
    ("CC-BY-SA", "high"),
    ("CC-BY-ND", "medium"),
    ("LGPL-", "low"),
    ("GPL-", "medium"),
    ("MPL-", "medium"),
    ("CDDL-", "low"),
    ("EPL-", "low"),
)
PERMISSIVE = frozenset(
    {
        "MIT",
        "MIT-0",
        "ISC",
        "0BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "Apache-2.0",
        "Apache-1.1",
        "Unlicense",
        "Zlib",
        "BSL-1.0",
        "CC0-1.0",
        "CC-BY-3.0",
        "CC-BY-4.0",
        "Python-2.0",
        "PSF-2.0",
        "X11",
        "PostgreSQL",
        "BlueOak-1.0.0",
        "WTFPL",
        "Artistic-2.0",
        "UPL-1.0",
        "NCSA",
    }
)


@dataclass(frozen=True)
class LicensePolicy:
    """Risk per license identifier: the default classes, or a team's own policy file, where an
    exact identifier wins and otherwise the first matching `*` pattern in file order."""

    licenses: Mapping[str, str] = field(default_factory=dict)
    unknown: str = "high"  # unknown licenses are high (SPEC §9.5.2)

    def risk_of(self, identifier: str) -> str:
        identifier = re.split(r"\s+WITH\s+", identifier, maxsplit=1, flags=re.IGNORECASE)[0]
        identifier = identifier.strip().removesuffix("+")
        if not self.licenses:
            return _default_risk(identifier, self.unknown)
        folded = {key.casefold(): risk for key, risk in self.licenses.items()}
        if identifier.casefold() in folded:
            return folded[identifier.casefold()]
        for pattern, risk in self.licenses.items():
            if fnmatch.fnmatchcase(identifier.casefold(), pattern.casefold()):
                return risk
        return self.unknown


DEFAULT_POLICY = LicensePolicy()


def _default_risk(identifier: str, unknown: str) -> str:
    bare = identifier.removesuffix("-only").removesuffix("-or-later")
    if identifier in PERMISSIVE or bare in PERMISSIVE:
        return "none"
    for prefix, risk in LICENSE_CLASSES:
        if identifier.upper().startswith(prefix.upper()):
            return risk
    return unknown


def load_policy(path: Path) -> LicensePolicy:
    """A license policy file: `unknown = "<risk>"` and a `[licenses]` table of SPDX identifiers or
    `*` patterns to risk levels."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"open_source.license_policy: cannot read {path}: {error}") from error
    licenses = data.get("licenses", {})
    unknown = data.get("unknown", "high")
    if not isinstance(licenses, dict) or not all(
        isinstance(key, str) and value in RISKS for key, value in licenses.items()
    ):
        raise ConfigError(
            "open_source.license_policy: [licenses] maps identifiers to "
            "none, low, medium, high or critical"
        )
    if unknown not in RISKS:
        raise ConfigError("open_source.license_policy: unknown must be a risk level")
    return LicensePolicy(dict(licenses), unknown)


def license_risk(expression: str | None, policy: LicensePolicy = DEFAULT_POLICY) -> str | None:
    """The risk of an SPDX license expression; `OR` takes the least restrictive choice and `AND`
    the most restrictive. ``None`` when no license is known (not measured)."""
    if not expression or not expression.strip():
        return None
    try:
        parsed = spdx.parse(expression)
    except spdx.SpdxError:
        return policy.risk_of(expression.strip())  # not an expression: an unknown identifier
    return RISKS[spdx.evaluate(parsed, lambda identifier: RISKS.index(policy.risk_of(identifier)))]


def shown_license(expression: str | None) -> str | None:
    """A license for agents and reports: a valid SPDX expression as it is, anything else quoted
    as third-party text (SPEC §16.5)."""
    if expression is None or _license_like(expression):
        return expression
    return quoted(expression)


def _license_like(expression: str) -> bool:
    """A short, valid SPDX expression of identifiers that look like licenses: with a version
    number, a `LicenseRef-`, or a known name. Prose arranged as an expression is not."""
    if len(expression) > _LICENSE_LIMIT or not spdx.is_valid(expression):
        return False
    return all(_identifier_like(name) for name in spdx.identifiers(expression))


def _identifier_like(name: str) -> bool:
    """A known license: a permissive one by name, a versioned member of a license family, or a
    `LicenseRef-`. Anything else, even well-formed, is shown quoted."""
    return (
        name in PERMISSIVE
        or name in _KNOWN_NAMES
        or bool(_FAMILY.fullmatch(name))
        or bool(re.fullmatch(r"(?:DocumentRef-[\w.-]{1,40}:)?LicenseRef-[\w.-]{1,40}", name))
    )


_KNOWN_NAMES = frozenset(
    {"Unlicense", "WTFPL", "PostgreSQL", "Ruby", "Vim", "JSON", "Beerware", "NCSA", "curl"}
)
# Versioned members of the license families the policy classifies, and other common ones.
_FAMILY = re.compile(
    r"(?:A|L)?GPL-[1-3]\.\d(?:-only|-or-later|\+)?"
    r"|(?:MPL|EPL|CDDL|EUPL|OSL|AFL|APSL|CPL|LPPL|OFL|Artistic|Python|PSF|ZPL|UPL|MS-PL|MS-RL)"
    r"-\d(?:\.\d+)*(?:-no-copyleft-exception|-RFN)?"
    r"|CC(?:0|-BY(?:-NC)?(?:-ND|-SA)?)-\d\.\d"
    r"|(?:Apache|BSD|BSL)-\d(?:\.\d)?(?:-Clause(?:-[A-Za-z]+)?)?"
)


_LICENSE_LIMIT = 300


def stability_risk(version: str | None, scheme: str = "generic") -> str | None:
    """`medium` for a pre-release or a `0.x` version; `none` for a stable release; ``None`` when
    the version is not exact. `scheme` orders the ecosystem's versions (versions.scheme_of)."""
    if not version or not re.fullmatch(r"v?\d[\w.+-]*", version):
        return None
    parsed = Version(version, scheme)
    if parsed.numbers[:1] == (0,) or not parsed.stable:
        return "medium"
    return "none"


def management_risk(dependency: Dependency) -> str:
    if not dependency.managed:
        return "high"
    if dependency.lockable and not dependency.locked:
        return "low"
    return "none"


@dataclass(frozen=True)
class Exclusion:
    """An `open_source.exclude` entry: risks it covers do not count (SPEC §9.5.2)."""

    reason: str
    purl: str | None = None
    path: str | None = None
    advisory: str | None = None
    license: str | None = None
    dimension: str | None = None

    def covers(self, dependency: Dependency, dimension: str, expression: str | None) -> bool:
        """Whether this entry excludes a dependency's risk in a dimension. Entries naming an
        advisory apply to that advisory only; an entry naming a license, and no dimension,
        applies to the license dimension only. `license` is the dependency's license expression,
        from its lockfile or its registry."""
        if self.advisory is not None:
            return False
        dimensions = self.dimension or ("license" if self.license else None)
        return (dimensions is None or dimensions == dimension) and self._selects(
            dependency, expression
        )

    def covers_advisory(
        self, dependency: Dependency, advisory: Advisory, expression: str | None
    ) -> bool:
        """Whether this entry excludes one advisory (by its ID or an alias) for a dependency."""
        if self.advisory is None or self.advisory not in (advisory.id, *advisory.aliases):
            return False
        return self._selects(dependency, expression)

    def _selects(self, dependency: Dependency, expression: str | None) -> bool:
        """The package, path (every manifest that declares it) and license selectors."""
        if self.purl and not _same_package(self.purl, dependency.purl):
            return False
        if self.path and not all(matches_any(path, (self.path,)) for path in dependency.paths):
            return False
        return not self.license or (expression or "").casefold() == self.license.casefold()


def _same_package(pattern: str, purl: str) -> bool:
    """A purl with a version matches that version only; without one, every version."""
    pattern = pattern.replace("/@", "/%40")
    return purl == pattern if "@" in pattern else _without_version(purl) == pattern


@dataclass(frozen=True)
class Settings:
    """The `[open_source]` configuration that needs no network, with imported SBOMs."""

    transitive: bool = False
    policy: LicensePolicy = DEFAULT_POLICY
    exclusions: tuple[Exclusion, ...] = ()
    sbom: tuple[Dependency, ...] = ()  # dependencies from imported SBOMs
    sbom_only: bool = False  # `open_source.source = "sbom"`: the SBOMs replace the scan
    notes: tuple[str, ...] = ()
    client: Client = field(default_factory=lambda: Client(enabled=False))
    osv_database: Path | None = None
    blocklist: tuple[re.Pattern[str], ...] = ()
    # HEAD's committer date; ``None`` in a repository without commits, where release ages are
    # not measured, so the same sources always give the same result.
    reference: datetime | None = field(default_factory=lambda: datetime.now(UTC))


def settings_of(config: Config, repo: Path) -> Settings:
    policy_path = str(config.get("open_source", "license_policy"))
    policy = DEFAULT_POLICY if policy_path == "default" else load_policy(repo / policy_path)
    exclusions = tuple(Exclusion(**entry) for entry in config.get("open_source", "exclude"))
    imported, notes = sbom.imported(repo, [str(item) for item in config.get("open_source", "sbom")])
    database = Path(str(config.get("open_source", "osv_database") or "")).expanduser()
    committed = git.committed_at(repo)
    return Settings(
        bool(config.get("open_source", "transitive")),
        policy,
        exclusions,
        tuple(imported),
        config.get("open_source", "source") == "sbom",
        tuple(notes),
        Client(enabled=bool(config.get("network", "enabled"))),
        repo / database if str(database) not in ("", ".") else None,
        tuple(re.compile(pattern) for pattern in config.get("open_source", "blocklist")),
        datetime.fromisoformat(committed) if committed else None,
    )


@dataclass(frozen=True)
class Assessment:
    """A dependency, its risk per dimension (``None``: not measured) and the dimensions whose risk
    an `open_source.exclude` entry covers."""

    dependency: Dependency
    risks: Mapping[str, str | None]
    excluded: frozenset[str] = frozenset()
    advisories: tuple[Advisory, ...] = ()  # those that count: not excluded
    releases: Releases | None = None
    license: str | None = None  # the license expression, from the lockfile or the registry

    def counted(self, dimension: str) -> str | None:
        """The risk that counts in ratings and findings: ``None`` when unmeasured or excluded."""
        return None if dimension in self.excluded else self.risks[dimension]


def assess(
    dependencies: Iterable[Dependency],
    settings: Settings = Settings(),
    enrichment: Enrichment | None = None,
) -> list[Assessment]:
    """Risks per dimension. Transitive dependencies count only for vulnerability and license."""
    enrichment = enrichment or Enrichment()
    assessed = []
    for dependency in dependencies:
        assessed.append(_assessed(dependency, settings, enrichment))
    return assessed


def _assessed(dependency: Dependency, settings: Settings, enrichment: Enrichment) -> Assessment:
    package = enrichment.packages.get((dependency.ecosystem, dependency.name))
    expression = _license_of(dependency, package)
    history = (
        releases(dependency, package, settings.reference)
        if dependency.direct and settings.reference is not None
        else None
    )
    advisories = tuple(
        advisory
        for advisory in enrichment.advisories.get(dependency.purl, ())
        if not any(
            entry.covers_advisory(dependency, advisory, expression) for entry in settings.exclusions
        )
    )
    measured = dependency.purl in enrichment.advisories
    risks: dict[str, str | None] = {
        "vulnerability": _worst(advisory.severity for advisory in advisories) if measured else None,
        "license": _license(dependency, package, expression, settings.policy),
        "freshness": history.freshness if history else None,
        "activity": history.activity if history else None,
        "stability": _stability(dependency, package) if dependency.direct else None,
        "management": management_risk(dependency) if dependency.direct else None,
    }
    excluded = frozenset(
        dimension
        for dimension in DIMENSIONS
        if any(entry.covers(dependency, dimension, expression) for entry in settings.exclusions)
    )
    return Assessment(dependency, risks, excluded, advisories, history, expression)


def _stability(dependency: Dependency, package: Package | None) -> str | None:
    """`high` for a version its registry withdrew (yanked, retracted, retired or deprecated);
    otherwise from the version itself."""
    exact = dependency.exact_version
    if exact is not None and package is not None and exact in package.withdrawn:
        return "high"
    return stability_risk(exact, scheme_of(dependency.ecosystem))


def _worst(levels: Iterable[str]) -> str:
    return max(levels, key=RISKS.index, default="none")


def _license_of(dependency: Dependency, package: Package | None) -> str | None:
    """The license expression from the lockfile, else from the registry for the version used."""
    if dependency.license is not None:
        return dependency.license
    exact = dependency.exact_version
    return package.licenses.get(exact) if package is not None and exact else None


def _license(
    dependency: Dependency, package: Package | None, expression: str | None, policy: LicensePolicy
) -> str | None:
    """The license risk; a registry that reports licenses but has none for this version means a
    missing license: the policy's unknown risk (SPEC §9.5.2)."""
    reported = package is not None and package.reports_licenses and bool(package.released)
    if expression is None and dependency.exact_version and reported:
        return policy.unknown
    return license_risk(expression, policy)


# -- unmanaged dependencies --------------------------------------------------------------------

# Build-tool launchers checked in on purpose: not third-party code the system uses.
_TOOLING = frozenset({"gradle-wrapper.jar", "maven-wrapper.jar"})
_JAR = re.compile(r"^(?P<name>[A-Za-z][\w.-]*?)-(?P<version>\d[\w.]*)\.jar$")
_JS_HEADER = re.compile(
    r"^/\*[!*]?\s*(?:@license\s+)?(?P<name>[A-Za-z][\w.\-]{1,40})\s+(?:JavaScript Library\s+)?"
    r"v?(?P<version>\d+\.\d+(?:\.\d+)?)"
)


def unmanaged(files: Mapping[str, Sequence[str] | None]) -> list[Dependency]:
    """Third-party files copied into the repository: `.jar` and `.dll` files, and JavaScript
    libraries recognised by their header comment (SPEC §9.5.1)."""
    found = []
    for path, lines in sorted(files.items()):
        name = PurePosixPath(path).name
        if name in _TOOLING:
            continue
        if name.endswith(".jar"):
            match = _JAR.match(name)
            found.append(
                Dependency(
                    "generic",
                    match["name"] if match else name.removesuffix(".jar"),
                    match["version"] if match else None,
                    path,
                    managed=False,
                )
            )
        elif name.endswith(".dll"):
            found.append(
                Dependency("generic", name.removesuffix(".dll"), None, path, managed=False)
            )
        elif name.endswith(".js") and lines:
            header = next((line for line in lines[:5] if line.strip()), "")
            match = _JS_HEADER.match(header.strip())
            if match:
                found.append(
                    Dependency(
                        "generic", match["name"].lower(), match["version"], path, managed=False
                    )
                )
    return found


# -- findings and ratings ----------------------------------------------------------------------


def findings(assessments: Iterable[Assessment]) -> list[Finding]:
    """One finding per dependency and dimension at `medium` risk or worse (SPEC §10.2)."""
    found = []
    for item in assessments:
        dependency = item.dependency
        if item.counted("vulnerability") is not None:
            found += [
                _vulnerability_finding(dependency, advisory)
                for advisory in item.advisories
                if advisory.severity in REPORTED
            ]
        for dimension in DIMENSIONS:
            risk = item.counted(dimension)
            if dimension != "vulnerability" and risk in REPORTED:
                found.append(
                    Finding(
                        fingerprint=fingerprint(
                            f"open-source/{dimension}", _without_version(dependency.purl)
                        ),
                        rule=f"open-source/{dimension}",
                        model="open-source",
                        prop=dimension,
                        severity=risk,
                        location=Location(dependency.manifest, 1, 1),
                        message=f"{dependency.purl}: {dimension} risk {risk}.",
                        risk=risk,
                    )
                )
    return found


def _vulnerability_finding(dependency: Dependency, advisory: Advisory) -> Finding:
    fix = advisory.fix_after(dependency.exact_version or "")
    remedy = f"fixed in {fix}" if fix else "no fixed version yet"
    return Finding(
        fingerprint=fingerprint(
            "open-source/vulnerability", _without_version(dependency.purl), advisory.id
        ),
        rule="open-source/vulnerability",
        model="open-source",
        prop="vulnerability",
        severity=advisory.severity if advisory.severity != "none" else "information",
        location=Location(dependency.manifest, 1, 1),
        message=f"{dependency.purl}: {advisory.id} ({advisory.severity}), {remedy}.",
        risk=advisory.severity,
    )


def vulnerability_findings(assessments: Iterable[Assessment]) -> list[Finding]:
    """Known vulnerabilities as security findings, from tool `spokeshave-open-source` (SPEC
    §9.3.1): one per dependency and advisory, with the advisory's CVSS severity. Their CWE is
    the weakness in this repository, depending on a vulnerable component (CWE-1395); the
    advisory's own CWEs describe the library and are listed with the vulnerability."""
    found = []
    for item in assessments:
        if item.counted("vulnerability") is None:
            continue
        dependency = item.dependency
        for advisory in item.advisories:
            fix = advisory.fix_after(dependency.exact_version or "")
            found.append(
                Finding(
                    fingerprint=fingerprint(
                        VULNERABILITY_RULE, _without_version(dependency.purl), advisory.id
                    ),
                    rule=f"{VULNERABILITY_RULE}/{advisory.id.lower()}",
                    model="security",
                    prop=None,
                    severity=advisory.severity if advisory.severity != "none" else "information",
                    location=Location(dependency.manifest, 1, 1),
                    message=f"{dependency.purl} has known vulnerability {advisory.id}"
                    + (f"; fixed in {fix}." if fix else "; no fixed version yet."),
                    measure=Measure("cvss", advisory.score, 0)
                    if advisory.score is not None
                    else None,
                    cwe=(VULNERABLE_COMPONENT_CWE,),
                    tool="spokeshave-open-source",
                )
            )
    return found


VULNERABILITY_RULE = "security/spokeshave-open-source"
VULNERABLE_COMPONENT_CWE = 1395  # Dependency on Vulnerable Third-Party Component


def _without_version(purl: str) -> str:
    """A package URL without its version (names are percent-encoded, so `@` only precedes it)."""
    head, separator, _ = purl.rpartition("@")
    return head if separator else purl


MANAGEMENT_SCALE = Scale(3.0, 6.0, 9.0, 13.5)
# Percentages of dependencies beyond each age, rated separately (SPEC §9.5.3).
AGE_SCALES: dict[str, tuple[tuple[float, Scale], ...]] = {
    "freshness": (
        (1.0, Scale(17.1, 34.2, 51.3, 77.0)),
        (2.0, Scale(9.6, 19.1, 28.7, 43.0)),
        (3.5, Scale(5.6, 11.1, 16.7, 25.0)),
        (5.0, Scale(0.0, 0.0, 2.0, 5.0)),
    ),
    "activity": (
        (1.0, Scale(10.7, 21.4, 32.1, 48.2)),
        (2.0, Scale(6.5, 13.0, 19.5, 29.3)),
        (4.0, Scale(4.8, 9.6, 14.4, 21.6)),
        (5.5, Scale(0.0, 0.0, 2.0, 5.0)),
    ),
}


def _years(history: Releases, dimension: str) -> float | None:
    if dimension == "freshness":
        return history.freshness_years
    if history.activity == "critical" and history.activity_years is None:
        return math.inf  # deprecated without release dates: beyond every age bracket
    return history.activity_years


_STEPS = (5.5, 4.5, 3.5, 2.5, 1.5)


def license_rating(risks: Sequence[str]) -> float:
    """The step table of SPEC §9.5.3 for license."""
    counts = {level: risks.count(level) for level in RISKS}
    conditions = (
        all(level == "none" for level in risks),
        counts["low"] <= 1 and not _above(risks, "low"),
        counts["low"] <= 3 and not _above(risks, "low"),  # noqa: PLR2004
        not _above(risks, "medium") and counts["medium"] <= 3,  # noqa: PLR2004
        counts["critical"] == 0,
    )
    return next((point for point, holds in zip(_STEPS, conditions, strict=True) if holds), 0.5)


def vulnerability_rating(risks: Sequence[str]) -> float:
    """The step table of SPEC §9.5.3 for vulnerability."""
    conditions = (
        all(level == "none" for level in risks),
        not _above(risks, "low"),
        not _above(risks, "medium"),
        not _above(risks, "high"),
        risks.count("critical") <= 1,
    )
    return next((point for point, holds in zip(_STEPS, conditions, strict=True) if holds), 0.5)


def _above(risks: Sequence[str], level: str) -> bool:
    return any(RISKS.index(risk) > RISKS.index(level) for risk in risks)


@dataclass(frozen=True)
class Ratings:
    """Open-source health ratings per dimension (``None``: not measured) and overall."""

    dimensions: dict[str, float | None] = field(default_factory=dict)
    overall: float | None = None


def ratings(assessments: Sequence[Assessment]) -> Ratings:
    """Rated dimensions (SPEC §9.5.3); the overall rating is the minimum of the vulnerability
    rating and the geometric mean of the others."""
    measured = {
        dimension: [
            str(item.counted(dimension))
            for item in assessments
            if item.counted(dimension) is not None
        ]
        for dimension in DIMENSIONS
    }
    dimensions: dict[str, float | None] = dict.fromkeys(DIMENSIONS)
    if measured["license"]:
        dimensions["license"] = license_rating(measured["license"])
    if measured["vulnerability"]:
        dimensions["vulnerability"] = vulnerability_rating(measured["vulnerability"])
    for dimension, columns in AGE_SCALES.items():
        ages = [
            years
            for item in assessments
            if item.counted(dimension) is not None
            and item.releases is not None
            and (years := _years(item.releases, dimension)) is not None
        ]
        if ages:
            dimensions[dimension] = min(
                rate(PERCENT * sum(1 for age in ages if age > floor) / len(ages), scale)
                for floor, scale in columns
            )
    if measured["management"]:
        unmanaged_share = (
            PERCENT * measured["management"].count("high") / len(measured["management"])
        )
        dimensions["management"] = rate(unmanaged_share, MANAGEMENT_SCALE)
    others = [
        value
        for dimension, value in dimensions.items()
        if value is not None and dimension not in ("vulnerability", "stability")
    ]
    mean = geometric_mean(others)
    vulnerability = dimensions["vulnerability"]
    parts = [value for value in (vulnerability, mean) if value is not None]
    return Ratings(dimensions, min(parts) if parts else None)


# Build output and dependency folders: binaries there are not copies someone checked in.
_BUILD_FOLDERS = frozenset(
    {"node_modules", ".venv", "venv", "target", "build", "dist", ".gradle", "bin", "obj", ".git"}
)


def unmanaged_candidates(snapshot: Snapshot) -> list[str]:
    """Paths that may hold copied third-party code: production or vendored files outside
    dependency and build folders."""
    return [
        path
        for path, item in snapshot.files.items()
        if path.endswith((".jar", ".dll", ".js"))
        and item.file.category in LIBRARY_CATEGORIES
        and not _BUILD_FOLDERS.intersection(PurePosixPath(path).parts[:-1])
    ]


@dataclass(frozen=True)
class OpenSourceResult:
    """The inventory of a snapshot with its risks, findings and ratings."""

    assessments: list[Assessment]
    findings: list[Finding]
    ratings: Ratings
    notes: list[str]
    ai: list[Technology] = field(default_factory=list)
    vulnerabilities_measured: bool = False  # OSV was asked, online or offline

    def to_dict(self) -> dict[str, object]:
        return {
            "rating": self.ratings.overall,
            "dimensions": self.ratings.dimensions,
            "dependencies": [
                {
                    "purl": item.dependency.purl,
                    "manifest": item.dependency.manifest,
                    "direct": item.dependency.direct,
                    "managed": item.dependency.managed,
                    "manifests": list(item.dependency.paths),
                    "license": shown_license(item.license),
                    "risks": dict(item.risks),
                    "excluded": sorted(item.excluded),
                    "vulnerabilities": [
                        advisory.to_dict(item.dependency.exact_version)
                        for advisory in item.advisories
                    ],
                    **_release_dict(item.releases),
                }
                for item in self.assessments
            ],
            "ai_technologies": [technology.to_dict() for technology in self.ai],
            "notes": self.notes,
        }


def analyse(snapshot: Snapshot, settings: Settings = Settings()) -> OpenSourceResult:
    """Open-source health of a snapshot, without network access: the scanned inventory merged
    with imported SBOMs (or the SBOMs alone), plus unmanaged copies, which are always scanned."""
    scanned, notes = ([], []) if settings.sbom_only else inventory(snapshot.config_files)
    declared = merged([*scanned, *settings.sbom])
    notes = [*settings.notes, *notes]
    if not settings.transitive:
        declared = [dependency for dependency in declared if dependency.direct]
    copies = unmanaged(
        {path: _head_lines(snapshot, path) for path in unmanaged_candidates(snapshot)}
    )
    data = enrich(declared, settings.client, settings.blocklist, settings.osv_database)
    assessments = assess([*declared, *copies], settings, data)
    ai = technologies(declared)
    notes += data.notes
    if settings.reference is None and settings.client.enabled:
        notes.append("not run: freshness and activity need a commit to date them")
    result = OpenSourceResult(assessments, findings(assessments), ratings(assessments), notes, ai)
    return dataclasses.replace(result, vulnerabilities_measured=data.advisories_measured)


def _release_dict(history: Releases | None) -> dict[str, object]:
    if history is None:
        return {}
    return {
        "next": _version_dict(history.next),
        "latest": _version_dict(history.latest),
        "freshness_years": _rounded(history.freshness_years),
        "activity_years": _rounded(history.activity_years),
    }


def _version_dict(entry: tuple[str, str] | None) -> dict[str, str] | None:
    return {"version": entry[0], "released": entry[1]} if entry else None


def _rounded(value: float | None) -> float | None:
    return None if value is None else round(value, 2)


def _head_lines(snapshot: Snapshot, path: str) -> list[str] | None:
    """The first lines of a file, from the analysed text or the stored head of a script."""
    item = snapshot.files.get(path)
    if item is not None and item.lines:
        return list(item.lines[:5])
    head = snapshot.script_heads.get(path)
    return head.decode("utf-8", "replace").splitlines()[:5] if head else None
