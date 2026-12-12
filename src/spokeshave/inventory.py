"""The dependency inventory: third-party dependencies from manifests and lockfiles (SPEC §9.5.1).

No package manager is ever run: files are parsed as data, so the inventory works offline and cannot
execute install scripts. Only production dependencies count; development, test and `provided`
dependencies are left out. Lockfiles give exact versions and the transitive dependencies; a
manifest alone gives declared ranges. Every dependency is identified by its package URL.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

# Ecosystems whose package managers write lockfiles (a manifest without one is `low` risk for
# management, SPEC §9.5.2).
LOCKING_ECOSYSTEMS = frozenset({"npm", "pypi", "cargo", "composer", "gem", "golang", "nuget"})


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

    @property
    def purl(self) -> str:
        """The package URL (https://github.com/package-url/purl-spec)."""
        namespace, _, name = (
            self.name.rpartition("/")
            if self.ecosystem in ("npm", "golang", "composer")
            else ("", "", self.name)
        )
        if self.ecosystem == "maven":
            namespace, _, name = self.name.partition(":")
        parts = [quote(part, safe="") for part in namespace.split("/") if part] if namespace else []
        path = "/".join([*parts, quote(name, safe="")])
        version = (
            f"@{quote(self.version, safe='')}" if self.version and _exact(self.version) else ""
        )
        return f"pkg:{self.ecosystem}/{path}{version}"


def _exact(version: str) -> bool:
    return bool(re.fullmatch(r"v?\d[\w.+-]*", version))


Parser = Callable[[str, str], Iterator[Dependency]]


# -- npm ---------------------------------------------------------------------------------------


def _package_lock(path: str, text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return
    root = packages.get("", {})
    direct = set(root.get("dependencies", {})) | set(root.get("optionalDependencies", {}))
    for key, entry in packages.items():
        if not key.startswith("node_modules/") or not isinstance(entry, dict) or entry.get("dev"):
            continue
        if entry.get("link"):
            continue  # a workspace package of this repository
        name = key.rsplit("node_modules/", 1)[1]
        nested = key.count("node_modules/") > 1
        yield Dependency(
            "npm",
            name,
            str(entry.get("version") or "") or None,
            path,
            direct=name in direct and not nested,
            locked=True,
            license=_license(entry.get("license")),
        )


def _package_json(path: str, text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    for section in ("dependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, str) and not spec.startswith(("workspace:", "file:", "link:")):
                yield Dependency("npm", name, spec, path)


_YARN_ENTRY = re.compile(r'^"?(?P<name>@?[^@\s"]+)@[^\n]*:\s*$')


def _yarn_lock(path: str, text: str) -> Iterator[Dependency]:
    """`yarn.lock`, classic and Berry: every resolved package; package.json marks direct ones."""
    name: str | None = None
    for line in text.splitlines():
        match = _YARN_ENTRY.match(line)
        if match and not line.startswith(" "):
            name = match.group("name")
            continue
        version = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if name and version:
            yield Dependency("npm", name, version.group(1), path, direct=False, locked=True)
            name = None


def _pnpm_lock(path: str, text: str) -> Iterator[Dependency]:
    """The production dependencies of each importer in `pnpm-lock.yaml` (lockfile v6 to v9),
    read line by line: Spokeshave has no YAML parser, and needs none for this part."""
    name: str | None = None
    in_production = False
    for indent, stripped in _importer_lines(text):
        if indent == _GROUP:  # `    dependencies:` under an importer
            in_production = stripped.rstrip(":") in ("dependencies", "optionalDependencies")
            name = None
        elif in_production and indent == _PACKAGE and stripped.endswith(":"):
            name = stripped.rstrip(":").strip("'\"")
        elif in_production and indent == _FIELD and name and stripped.startswith("version:"):
            version = stripped.split(":", 1)[1].strip().strip("'\"").split("(", 1)[0]
            if not version.startswith(("link:", "file:", "workspace:")):
                yield Dependency("npm", name, version, path, locked=True)


def _importer_lines(text: str) -> Iterator[tuple[int, str]]:
    """The non-blank lines of the `importers:` section, with their indentation."""
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            section = stripped.rstrip(":")
        elif section == "importers":
            yield indent, stripped


_GROUP, _PACKAGE, _FIELD = 4, 6, 8  # indentation in pnpm-lock.yaml importers


# -- Python ------------------------------------------------------------------------------------

_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*)"
)


def _requirement(path: str, line: str, *, locked: bool = False) -> Dependency | None:
    match = _REQUIREMENT.match(line)
    if match is None or line.lstrip().startswith(("-", "#", "git+", "http")):
        return None
    spec = match.group("spec").strip()
    exact = re.fullmatch(r"==\s*([^\s,]+)", spec)
    version = exact.group(1) if exact else (spec or None)
    return Dependency(
        "pypi", _pep503(match.group("name")), version, path, locked=locked and bool(exact)
    )


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirements(path: str, text: str) -> Iterator[Dependency]:
    for line in text.splitlines():
        # A pinned requirement (`==`) is as good as a lock: pip has no other.
        dependency = _requirement(path, line.split(" #", 1)[0], locked=True)
        if dependency is not None:
            yield dependency


def _pyproject(path: str, text: str) -> Iterator[Dependency]:
    data = tomllib.loads(text)
    for line in data.get("project", {}).get("dependencies", []) or []:
        dependency = _requirement(path, str(line))
        if dependency is not None:
            yield dependency
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for name, spec in poetry.items():
        if name.lower() != "python":
            version = (
                spec
                if isinstance(spec, str)
                else (spec.get("version") if isinstance(spec, dict) else None)
            )
            yield Dependency("pypi", _pep503(name), version, path)


def _poetry_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        groups = package.get("groups") or [package.get("category", "main")]
        if "main" in groups:
            yield Dependency(
                "pypi",
                _pep503(package["name"]),
                package.get("version"),
                path,
                direct=False,
                locked=True,
            )


def _uv_lock(path: str, text: str) -> Iterator[Dependency]:
    data = tomllib.loads(text)
    packages = data.get("package", [])
    roots = [
        package
        for package in packages
        if (package.get("source") or {}).get("editable")
        or (package.get("source") or {}).get("virtual")
    ]
    direct = {
        dependency.get("name") for root in roots for dependency in root.get("dependencies", [])
    }
    for package in packages:
        if package in roots:
            continue
        yield Dependency(
            "pypi",
            _pep503(package["name"]),
            package.get("version"),
            path,
            direct=package["name"] in direct,
            locked=True,
        )


def _pipfile_lock(path: str, text: str) -> Iterator[Dependency]:
    for name, entry in (json.loads(text).get("default") or {}).items():
        version = str(entry.get("version", "")).removeprefix("==") or None
        yield Dependency("pypi", _pep503(name), version, path, direct=False, locked=True)


# -- Go, Rust, PHP, Ruby, .NET, Java, Swift ---------------------------------------------------

_GO_REQUIRE = re.compile(
    r"^\s*(?:require\s+)?([\w.\-~]+(?:/[\w.\-~]+)+)\s+(v[\w.\-+]+)(\s*//\s*indirect)?", re.MULTILINE
)


def _go_mod(path: str, text: str) -> Iterator[Dependency]:
    for match in _GO_REQUIRE.finditer(text):
        yield Dependency(
            "golang", match.group(1), match.group(2), path, direct=not match.group(3), locked=True
        )


def _cargo_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        if "source" in package:  # path dependencies of the workspace have no source
            yield Dependency(
                "cargo", package["name"], package.get("version"), path, direct=False, locked=True
            )


def _cargo_toml(path: str, text: str) -> Iterator[Dependency]:
    data = tomllib.loads(text)
    for name, spec in (data.get("dependencies") or {}).items():
        if isinstance(spec, dict) and ("path" in spec or "workspace" in spec):
            continue
        version = (
            spec
            if isinstance(spec, str)
            else (spec.get("version") if isinstance(spec, dict) else None)
        )
        yield Dependency("cargo", name, version, path)


def _composer_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in json.loads(text).get("packages") or []:  # "packages-dev" is left out
        licenses = package.get("license") or []
        yield Dependency(
            "composer",
            package["name"],
            str(package.get("version", "")).removeprefix("v") or None,
            path,
            direct=False,
            locked=True,
            license=" OR ".join(licenses) if licenses else None,
        )


def _composer_json(path: str, text: str) -> Iterator[Dependency]:
    for name, spec in (json.loads(text).get("require") or {}).items():
        if "/" in name:  # platform requirements (php, ext-*) are not packages
            yield Dependency("composer", name, spec, path)


def _gemfile_lock(path: str, text: str) -> Iterator[Dependency]:
    """`Gemfile.lock`: gems under `GEM` / `specs:` (four spaces), direct ones under
    `DEPENDENCIES`."""
    section = ""
    gems: list[tuple[str, str]] = []
    direct: set[str] = set()
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            continue
        spec = re.match(r"^    ([^\s(]+) \(([^)]+)\)$", line)
        if section == "GEM" and spec:
            gems.append((spec.group(1), spec.group(2)))
        declared = re.match(r"^  ([^\s(!]+)", line)
        if section == "DEPENDENCIES" and declared:
            direct.add(declared.group(1))
    for name, version in gems:
        yield Dependency("gem", name, version, path, direct=name in direct, locked=True)


def _nuget_lock(path: str, text: str) -> Iterator[Dependency]:
    for packages in (json.loads(text).get("dependencies") or {}).values():
        for name, entry in packages.items():
            if entry.get("type") in ("Direct", "Transitive", "CentralTransitive"):
                yield Dependency(
                    "nuget",
                    name,
                    entry.get("resolved"),
                    path,
                    direct=entry.get("type") == "Direct",
                    locked=True,
                )


def _csproj(path: str, text: str) -> Iterator[Dependency]:
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    for reference in root.iter():
        if reference.tag.rsplit("}", 1)[-1] == "PackageReference" and reference.get("Include"):
            if (reference.get("PrivateAssets") or "").lower() == "all":
                continue  # build-time only (analyzers, tooling)
            yield Dependency("nuget", str(reference.get("Include")), reference.get("Version"), path)


def _pom(path: str, text: str) -> Iterator[Dependency]:
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    properties = {
        child.tag.removeprefix(ns): (child.text or "").strip()
        for element in root.findall(f"{ns}properties")
        for child in element
    }
    for dependencies in root.findall(f"{ns}dependencies"):  # not dependencyManagement
        for dependency in dependencies.findall(f"{ns}dependency"):
            scope = (dependency.findtext(f"{ns}scope") or "compile").strip()
            if scope in ("test", "provided", "system"):
                continue
            group = (dependency.findtext(f"{ns}groupId") or "").strip()
            artifact = (dependency.findtext(f"{ns}artifactId") or "").strip()
            version = _property(dependency.findtext(f"{ns}version"), properties)
            if group and artifact:
                yield Dependency("maven", f"{group}:{artifact}", version, path)


def _property(value: str | None, properties: Mapping[str, str]) -> str | None:
    if value is None:
        return None
    value = value.strip()
    match = re.fullmatch(r"\$\{([^}]+)\}", value)
    return properties.get(match.group(1)) if match else value


def _swift_resolved(path: str, text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    for pin in pins:
        location = pin.get("location") or pin.get("repositoryURL") or ""
        name = (
            re.sub(r"^https?://|\.git$", "", location) or pin.get("identity") or pin.get("package")
        )
        version = (pin.get("state") or {}).get("version")
        if name:
            yield Dependency("swift", name, version, path, direct=False, locked=True)


# -- discovery ---------------------------------------------------------------------------------

PARSERS: dict[str, Parser] = {
    "package-lock.json": _package_lock,
    "package.json": _package_json,
    "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock,
    "pyproject.toml": _pyproject,
    "poetry.lock": _poetry_lock,
    "uv.lock": _uv_lock,
    "Pipfile.lock": _pipfile_lock,
    "go.mod": _go_mod,
    "Cargo.lock": _cargo_lock,
    "Cargo.toml": _cargo_toml,
    "composer.lock": _composer_lock,
    "composer.json": _composer_json,
    "Gemfile.lock": _gemfile_lock,
    "packages.lock.json": _nuget_lock,
    "pom.xml": _pom,
    "Package.resolved": _swift_resolved,
}
# A lockfile next to a manifest replaces the manifest's declared ranges with exact versions.
LOCKFILES = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
}
_REQUIREMENTS = re.compile(r"(^|/)requirements[\w.-]*\.(txt|in)$")


def parser_for(path: str) -> Parser | None:
    name = PurePosixPath(path).name
    if name in PARSERS:
        return PARSERS[name]
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return _csproj
    if _REQUIREMENTS.search(path) and not re.search(r"(dev|test|doc|lint)", name):
        return _requirements
    return None


def inventory(files: Mapping[str, bytes]) -> tuple[list[Dependency], list[str]]:
    """Dependencies from every manifest and lockfile among `files`, with notes on files that could
    not be read. A manifest whose directory has a lockfile is used only to mark direct
    dependencies of the lockfile."""
    found: list[Dependency] = []
    notes: list[str] = []
    declared: dict[str, list[Dependency]] = {}
    for path in sorted(files):
        parse = parser_for(path)
        if parse is None:
            continue
        try:
            entries = list(parse(path, files[path].decode("utf-8-sig", "replace")))
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            ET.ParseError,
            tomllib.TOMLDecodeError,
        ) as error:
            notes.append(f"skipped {path}: {type(error).__name__}")
            continue
        name = PurePosixPath(path).name
        if name in LOCKFILES:
            declared[path] = entries
        else:
            found += entries
    for manifest, entries in declared.items():
        directory = PurePosixPath(manifest).parent
        names = LOCKFILES[PurePosixPath(manifest).name]
        # The lockfile of a workspace (npm, pnpm, Yarn, Cargo, uv) sits at the workspace root.
        folders = [directory, *directory.parents]
        locks = {str(folder / lock).removeprefix("./") for folder in folders for lock in names}
        present = locks.intersection(files)
        if any(dependency.manifest in present for dependency in found):
            found = _mark_direct(found, entries, locks)
        else:  # no lockfile, or one Spokeshave cannot read: keep what the manifest declares
            found += [replace(dependency, locked=bool(present)) for dependency in entries]
    return _merged(found), notes


def _mark_direct(
    found: list[Dependency], declared: Iterable[Dependency], locks: set[str]
) -> list[Dependency]:
    names = {(dependency.ecosystem, dependency.name) for dependency in declared}
    return [
        replace(dependency, direct=True)
        if dependency.manifest in locks and (dependency.ecosystem, dependency.name) in names
        else dependency
        for dependency in found
    ]


def _merged(found: list[Dependency]) -> list[Dependency]:
    """One entry per package and version: the direct declaration wins, then the locked one."""
    best: dict[tuple[str, str, str | None], Dependency] = {}
    for dependency in found:
        key = (dependency.ecosystem, dependency.name, dependency.version)
        current = best.get(key)
        if current is None or (dependency.direct, dependency.locked) > (
            current.direct,
            current.locked,
        ):
            best[key] = dependency
    return sorted(best.values(), key=lambda item: (item.ecosystem, item.name, item.version or ""))


def _license(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, dict) and isinstance(value.get("type"), str):
        return str(value["type"])
    return None


__all__ = ["LOCKING_ECOSYSTEMS", "Dependency", "inventory", "parser_for"]
