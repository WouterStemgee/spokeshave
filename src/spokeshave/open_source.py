"""Open-source health: risk per dependency and dimension, findings and ratings (SPEC §9.5).

This module measures what needs no network: license (when a lockfile records it), stability and
management, plus unmanaged copies of third-party code. Dimensions without data are `not measured`,
never `none`.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from spokeshave import sbom
from spokeshave.ai_inventory import Technology, technologies
from spokeshave.analysis import LIBRARY_CATEGORIES, Snapshot
from spokeshave.config import OPEN_SOURCE_DIMENSIONS, Config, ConfigError
from spokeshave.findings import Finding, Location, fingerprint, register
from spokeshave.findings import Rule as RuleDocumentation
from spokeshave.globs import matches_any
from spokeshave.inventory import Dependency, inventory, merged
from spokeshave.rating import PERCENT, Scale, geometric_mean, rate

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
    cleaned = expression.replace("(", " ").replace(")", " ")
    choices = [
        choice for choice in re.split(r"\s+OR\s+", cleaned, flags=re.IGNORECASE) if choice.strip()
    ]
    risks = []
    for choice in choices:
        parts = [part.strip() for part in re.split(r"\s+AND\s+", choice, flags=re.IGNORECASE)]
        risks.append(max((policy.risk_of(part) for part in parts if part), key=RISKS.index))
    return min(risks, key=RISKS.index)


# Pre-release markers of SemVer, PEP 440 and Maven (`-rc.1`, `2.0b3`, `1.0.dev0`, `5.0-M1`).
_PRERELEASE = re.compile(
    r"(?i)(alpha|beta|preview|snapshot|nightly|canary|insiders"
    r"|\brc\b|rc\.?\d|\bpre\b|\bdev\b|\.dev|\d[ab]\d|[-.]m\d+$)"
)


def stability_risk(version: str | None) -> str | None:
    """`medium` for a pre-release or a `0.x` version; `none` for a stable release; ``None`` when
    the version is not exact."""
    if not version or not re.fullmatch(r"v?\d[\w.+-]*", version):
        return None
    bare = version.removeprefix("v")
    if bare.startswith("0.") or _PRERELEASE.search(bare.split("+", 1)[0]):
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

    def covers(self, dependency: Dependency, dimension: str) -> bool:
        """Whether this entry excludes a dependency's risk in a dimension. Entries naming an
        advisory apply to that advisory only, not to the whole vulnerability dimension."""
        if self.advisory is not None or (self.dimension and self.dimension != dimension):
            return False
        if self.purl and not _same_package(self.purl, dependency.purl):
            return False
        if self.path and not matches_any(dependency.manifest, (self.path,)):
            return False
        return not self.license or (dependency.license or "").casefold() == self.license.casefold()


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


def settings_of(config: Config, repo: Path) -> Settings:
    policy_path = str(config.get("open_source", "license_policy"))
    policy = DEFAULT_POLICY if policy_path == "default" else load_policy(repo / policy_path)
    exclusions = tuple(Exclusion(**entry) for entry in config.get("open_source", "exclude"))
    imported, notes = sbom.imported(repo, [str(item) for item in config.get("open_source", "sbom")])
    return Settings(
        bool(config.get("open_source", "transitive")),
        policy,
        exclusions,
        tuple(imported),
        config.get("open_source", "source") == "sbom",
        tuple(notes),
    )


@dataclass(frozen=True)
class Assessment:
    """A dependency, its risk per dimension (``None``: not measured) and the dimensions whose risk
    an `open_source.exclude` entry covers."""

    dependency: Dependency
    risks: Mapping[str, str | None]
    excluded: frozenset[str] = frozenset()

    def counted(self, dimension: str) -> str | None:
        """The risk that counts in ratings and findings: ``None`` when unmeasured or excluded."""
        return None if dimension in self.excluded else self.risks[dimension]


def assess(dependencies: Iterable[Dependency], settings: Settings = Settings()) -> list[Assessment]:
    """Risks per dimension. Transitive dependencies count only for vulnerability and license."""
    assessed = []
    for dependency in dependencies:
        risks: dict[str, str | None] = {
            "vulnerability": None,
            "license": license_risk(dependency.license, settings.policy),
            "freshness": None,
            "activity": None,
            "stability": stability_risk(dependency.version) if dependency.direct else None,
            "management": management_risk(dependency) if dependency.direct else None,
        }
        excluded = frozenset(
            dimension
            for dimension in DIMENSIONS
            if any(entry.covers(dependency, dimension) for entry in settings.exclusions)
        )
        assessed.append(Assessment(dependency, risks, excluded))
    return assessed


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
        for dimension in DIMENSIONS:
            risk = item.counted(dimension)
            if risk in REPORTED:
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


def _without_version(purl: str) -> str:
    """A package URL without its version (names are percent-encoded, so `@` only precedes it)."""
    head, separator, _ = purl.rpartition("@")
    return head if separator else purl


MANAGEMENT_SCALE = Scale(3.0, 6.0, 9.0, 13.5)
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
                    "license": item.dependency.license,
                    "risks": dict(item.risks),
                    "excluded": sorted(item.excluded),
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
    assessments = assess([*declared, *copies], settings)
    ai = technologies(declared)
    notes.append(
        "vulnerability, freshness and activity need data from OSV and deps.dev: not measured"
    )
    return OpenSourceResult(assessments, findings(assessments), ratings(assessments), notes, ai)


def _head_lines(snapshot: Snapshot, path: str) -> list[str] | None:
    """The first lines of a file, from the analysed text or the stored head of a script."""
    item = snapshot.files.get(path)
    if item is not None and item.lines:
        return list(item.lines[:5])
    head = snapshot.script_heads.get(path)
    return head.decode("utf-8", "replace").splitlines()[:5] if head else None
