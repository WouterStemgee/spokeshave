"""SBOM import and export (SPEC §9.5.4).

Import reads CycloneDX and SPDX JSON documents into inventory entries. Export writes the inventory
with its risks as CycloneDX 1.6 JSON (or SPDX 2.3 JSON). Exports are deterministic: the serial
number and timestamp derive from the revision and the content, not the clock.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from spokeshave import __version__
from spokeshave import spdx as expressions
from spokeshave.inventory import Dependency

if TYPE_CHECKING:
    from spokeshave.open_source import OpenSourceResult

SBOM_DIRECTORY = Path(".spokeshave") / "sbom"
FORMATS = ("cyclonedx-json", "spdx-json")
# The version follows the last `@` of the last path segment, so an unencoded npm scope
# (`pkg:npm/@angular/core@16.0.0`) stays part of the name.
_PURL = re.compile(
    r"^pkg:(?P<type>[a-zA-Z][\w.+-]*)/(?P<path>(?:[^?#]*/)?[^@?#/]+|@[^?#/]+/[^@?#/]+)"
    r"(?:@(?P<version>[^?#]+))?"
)


class SbomError(ValueError):
    """The document is not a CycloneDX or SPDX JSON SBOM that Spokeshave can read."""


# -- import ------------------------------------------------------------------------------------


def parse_purl(purl: str) -> tuple[str, str, str | None] | None:
    """A package URL as (type, inventory name, version); Maven names are `group:artifact`."""
    match = _PURL.match(purl.strip())
    if match is None:
        return None
    kind = match.group("type").lower()
    parts = [unquote(part) for part in match.group("path").split("/") if part]
    if not parts:
        return None
    name = (
        f"{'/'.join(parts[:-1])}:{parts[-1]}"
        if kind == "maven" and len(parts) > 1
        else "/".join(parts)
    )
    version = unquote(match.group("version")) if match.group("version") else None
    return kind, name, version


def read(path: str, text: str) -> list[Dependency]:
    """Dependencies of a CycloneDX or SPDX JSON document; `path` names it as their manifest."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise SbomError(f"not JSON: {error}") from error
    if not isinstance(data, dict):
        raise SbomError("not an SBOM")
    if data.get("bomFormat") == "CycloneDX":
        return list(_cyclonedx(path, data))
    if str(data.get("spdxVersion", "")).startswith("SPDX-"):
        return list(_spdx(path, data))
    raise SbomError("neither CycloneDX nor SPDX JSON")


def _cyclonedx(path: str, data: Mapping[str, Any]) -> Iterator[Dependency]:
    root = ((data.get("metadata") or {}).get("component") or {}).get("bom-ref")
    direct = next(
        (
            set(entry.get("dependsOn") or [])
            for entry in data.get("dependencies") or []
            if isinstance(entry, dict) and root and entry.get("ref") == root
        ),
        None,
    )
    for component in _components(data.get("components") or []):
        if component.get("scope") == "excluded" or not isinstance(component.get("purl"), str):
            continue
        parsed = parse_purl(component["purl"])
        if parsed is None:
            continue
        kind, name, version = parsed
        reference = component.get("bom-ref", component["purl"])
        yield Dependency(
            kind,
            name,
            version or component.get("version"),
            path,
            direct=direct is None or reference in direct,
            locked=True,
            license=_cyclonedx_license(component.get("licenses") or []),
        )


def _components(components: Sequence[Any]) -> Iterator[Mapping[str, Any]]:
    for component in components:
        if isinstance(component, dict):
            yield component
            yield from _components(component.get("components") or [])


def _cyclonedx_license(licenses: Sequence[Any]) -> str | None:
    found = []
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str):
            found.append(entry["expression"])
        license_ = entry.get("license") or {}
        identifier = license_.get("id") or license_.get("name")
        if isinstance(identifier, str):
            found.append(identifier)
    return " AND ".join(found) if found else None


def _spdx(path: str, data: Mapping[str, Any]) -> Iterator[Dependency]:
    described = {
        str(item.get("relatedSpdxElement"))
        for item in data.get("relationships") or []
        if isinstance(item, dict) and item.get("relationshipType") == "DESCRIBES"
    } | set(data.get("documentDescribes") or [])
    direct = {
        str(item.get("relatedSpdxElement"))
        for item in data.get("relationships") or []
        if isinstance(item, dict)
        and item.get("relationshipType") == "DEPENDS_ON"
        and item.get("spdxElementId") in described
    }
    for package in data.get("packages") or []:
        if not isinstance(package, dict) or package.get("SPDXID") in described:
            continue
        purl = next(
            (
                ref.get("referenceLocator")
                for ref in package.get("externalRefs") or []
                if isinstance(ref, dict) and ref.get("referenceType") == "purl"
            ),
            None,
        )
        parsed = parse_purl(purl) if isinstance(purl, str) else None
        if parsed is None:
            continue
        kind, name, version = parsed
        declared = package.get("licenseConcluded") or package.get("licenseDeclared")
        yield Dependency(
            kind,
            name,
            version or package.get("versionInfo"),
            path,
            direct=not direct or package.get("SPDXID") in direct,
            locked=True,
            license=None if declared in (None, "NOASSERTION", "NONE") else str(declared),
        )


def imported(repo: Path, paths: Sequence[str]) -> tuple[list[Dependency], list[str]]:
    """Dependencies of the SBOMs named in `open_source.sbom` and those in `.spokeshave/sbom/`;
    files behind symbolic links or outside the repository are skipped."""
    directory = repo / SBOM_DIRECTORY
    candidates = [repo / path for path in paths]
    if directory.is_dir() and not directory.is_symlink():
        candidates += sorted(directory.glob("*.json"))
    found: list[Dependency] = []
    notes: list[str] = []
    for file in dict.fromkeys(candidates):
        relative = _inside(repo, file)
        if relative is None or file.is_symlink() or not file.is_file():
            notes.append(f"skipped SBOM {file.name}: not a file in the repository")
            continue
        try:
            found += read(relative, file.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, SbomError) as error:
            notes.append(f"skipped SBOM {relative}: {error}")
    return found, notes


def _inside(repo: Path, file: Path) -> str | None:
    try:
        return file.resolve().relative_to(repo.resolve()).as_posix()
    except (OSError, ValueError):
        return None


# -- export ------------------------------------------------------------------------------------


def cyclonedx(
    result: OpenSourceResult, *, name: str, revision: str | None, timestamp: str
) -> dict[str, Any]:
    """A CycloneDX 1.6 JSON document of the inventory with risk and rating properties, and the
    dependency graph the lockfiles record."""
    items = sorted(
        result.assessments, key=lambda item: (item.dependency.purl, item.dependency.manifest)
    )
    references = _references(items)
    components = [
        _cyclonedx_component(item, reference)
        for item, reference in zip(items, references, strict=True)
    ]
    root_properties = [
        {"name": f"spokeshave:ratings:{dimension}", "value": _number(value)}
        for dimension, value in result.ratings.dimensions.items()
        if value is not None
    ]
    if result.ratings.overall is not None:
        root_properties.append(
            {"name": "spokeshave:ratings:open_source", "value": _number(result.ratings.overall)}
        )
    direct = sorted(
        reference
        for item, reference in zip(items, references, strict=True)
        if item.dependency.direct
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{_identity(revision, components)}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": "spokeshave", "version": __version__}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "root",
                "name": name,
                **({"version": revision} if revision else {}),
                "properties": root_properties,
            },
        },
        "components": components,
        "dependencies": [{"ref": "root", "dependsOn": direct}, *_graph(items, references)],
        "vulnerabilities": _vulnerabilities(items, references),
    }


_METHODS = {"CVSS:4.0": "CVSSv4", "CVSS:3.1": "CVSSv31", "CVSS:3.0": "CVSSv3"}


def _references(items: Sequence[Any]) -> list[str]:
    """A unique `bom-ref` per component: its package URL, numbered when two manifests declare
    the same one differently (a range here, another there)."""
    counts = Counter(item.dependency.purl for item in items)
    seen: Counter[str] = Counter()
    references = []
    for item in items:
        purl = item.dependency.purl
        seen[purl] += 1
        references.append(purl if counts[purl] == 1 else f"{purl}#{seen[purl]}")
    return references


def _graph(items: Sequence[Any], references: Sequence[str]) -> list[dict[str, Any]]:
    """Each component's own dependencies, as its lockfile records them."""
    by_key: dict[tuple[str, str], list[str]] = defaultdict(list)
    for item, reference in zip(items, references, strict=True):
        by_key[(item.dependency.ecosystem, item.dependency.key)].append(reference)
    graph = []
    for item, reference in zip(items, references, strict=True):
        needed = sorted(
            {
                target
                for name in item.dependency.requires
                for target in by_key.get((item.dependency.ecosystem, name), [])
                if target != reference
            }
        )
        if needed:
            graph.append({"ref": reference, "dependsOn": needed})
    return graph


def _vulnerabilities(items: Sequence[Any], references: Sequence[str]) -> list[dict[str, Any]]:
    """CycloneDX vulnerabilities: one per advisory and affected component, with its rating."""
    found = []
    for item, reference in zip(items, references, strict=True):
        dependency: Dependency = item.dependency
        for advisory in item.advisories:
            rating: dict[str, Any] = {"source": {"name": "OSV"}, "severity": advisory.severity}
            if advisory.score is not None and advisory.vector:
                method = _METHODS.get(advisory.vector.split("/", 1)[0], "other")
                rating |= {"score": advisory.score, "method": method, "vector": advisory.vector}
            fix = advisory.fix_after(dependency.exact_version or "")
            entry: dict[str, Any] = {
                "bom-ref": f"{advisory.id}/{reference}",
                "id": advisory.id,
                "source": {"name": "OSV", "url": advisory.url},
                "ratings": [rating],
                "affects": [{"ref": reference}],
            }
            if advisory.cwe:
                entry["cwes"] = list(advisory.cwe)
            if advisory.aliases:
                entry["references"] = [
                    {"id": alias, "source": {"name": "OSV"}} for alias in advisory.aliases
                ]
            entry["recommendation"] = f"Upgrade to {fix}." if fix else "No fixed version yet."
            found.append(entry)
    return sorted(found, key=lambda entry: entry["bom-ref"])


def _cyclonedx_component(item: Any, reference: str) -> dict[str, Any]:
    dependency: Dependency = item.dependency
    group, _, simple = (
        dependency.name.partition(":")
        if dependency.ecosystem == "maven"
        else dependency.name.rpartition("/")
    )
    if dependency.ecosystem != "maven" and not simple:
        group, simple = "", dependency.name
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": reference,
        "name": simple or dependency.name,
        "purl": dependency.purl,
        "scope": "required",
        "evidence": {"occurrences": [{"location": dependency.manifest}]},
        "properties": [
            {"name": "spokeshave:transitive", "value": str(not dependency.direct).lower()},
            {"name": "spokeshave:managed", "value": str(dependency.managed).lower()},
            *_release_properties(item.releases),
            *(
                {"name": f"spokeshave:risk:{dimension}", "value": risk}
                for dimension, risk in item.risks.items()
                if risk is not None and dimension not in item.excluded
            ),
        ],
    }
    if group:
        component["group"] = group
    if dependency.version:
        component["version"] = dependency.version
    if item.license:  # from the lockfile, else the registry
        component["licenses"] = [_license_entry(item.license)]
    return component


def _release_properties(history: Any) -> list[dict[str, str]]:
    """The release date of the version in use, and the next and latest versions (SPEC §9.5.4)."""
    if history is None:
        return []
    found = []
    if history.released:
        found.append({"name": "spokeshave:release_date", "value": history.released})
    for label, entry in (("next", history.next), ("latest", history.latest)):
        if entry:
            found.append({"name": f"spokeshave:{label}_version", "value": entry[0]})
            found.append({"name": f"spokeshave:{label}_release_date", "value": entry[1]})
    return found


def _declared(license_: str) -> str:
    """An SPDX `licenseDeclared` value: the expression, when it is a valid one."""
    if license_ and expressions.is_valid(license_):
        return expressions.normalised(license_)
    return "NOASSERTION"


def _license_entry(license_: str) -> dict[str, Any]:
    if expressions.is_valid(license_.strip()):
        return {"expression": expressions.normalised(license_.strip())}
    return {"license": {"name": license_.strip()}}


def spdx(
    result: OpenSourceResult, *, name: str, revision: str | None, timestamp: str
) -> dict[str, Any]:
    """An SPDX 2.3 JSON document of the inventory; risks are package annotations."""
    items = sorted(
        result.assessments, key=lambda item: (item.dependency.purl, item.dependency.manifest)
    )
    creator = f"Tool: spokeshave-{__version__}"
    packages = [
        {
            "SPDXID": "SPDXRef-Root",
            "name": name,
            **({"versionInfo": revision} if revision else {}),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Root",
        }
    ]
    for index, item in enumerate(items, start=1):
        dependency: Dependency = item.dependency
        identifier = f"SPDXRef-Package-{index}"
        license_ = item.license.strip() if item.license else ""
        packages.append(
            {
                "SPDXID": identifier,
                "name": dependency.name,
                **({"versionInfo": dependency.version} if dependency.version else {}),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": _declared(license_),
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": dependency.purl,
                    }
                ],
                "annotations": [
                    {
                        "annotationType": "OTHER",
                        "annotator": creator,
                        "annotationDate": timestamp,
                        "comment": f"spokeshave:risk:{dimension}={risk}",
                    }
                    for dimension, risk in item.risks.items()
                    if risk is not None and dimension not in item.excluded
                ],
            }
        )
        relationship = "DEPENDS_ON" if dependency.direct else "OTHER"
        relationships.append(
            {
                "spdxElementId": "SPDXRef-Root",
                "relationshipType": relationship,
                "relatedSpdxElement": identifier,
                **({} if dependency.direct else {"comment": "transitive dependency"}),
            }
        )
    relationships += _spdx_edges(items)
    namespace = f"https://spdx.org/spdxdocs/spokeshave-{_identity(revision, packages)}"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{name} dependencies",
        "documentNamespace": namespace,
        "creationInfo": {"created": timestamp, "creators": [creator]},
        "packages": packages,
        "relationships": relationships,
    }


def utc(committed: str | None) -> str:
    """A commit date as `YYYY-MM-DDThh:mm:ssZ`, which SPDX requires and CycloneDX accepts; the
    epoch for a repository without commits."""
    if committed is None:
        return "1970-01-01T00:00:00Z"
    return datetime.fromisoformat(committed).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _spdx_edges(items: Sequence[Any]) -> list[dict[str, str]]:
    """`DEPENDS_ON` between packages, as their lockfiles record what each needs."""
    identifiers = [f"SPDXRef-Package-{index}" for index in range(1, len(items) + 1)]
    edges = _graph(items, identifiers)
    return [
        {"spdxElementId": edge["ref"], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": to}
        for edge in edges
        for to in edge["dependsOn"]
    ]


def _identity(revision: str | None, content: Any) -> uuid.UUID:
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
    return uuid.uuid5(uuid.NAMESPACE_URL, f"spokeshave:{revision}:{digest}")


def _number(value: float) -> str:
    return f"{value:.2f}"
