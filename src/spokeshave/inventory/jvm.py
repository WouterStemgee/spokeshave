"""Java and other JVM languages: Maven, Gradle (with version catalogs and lockfiles), Ivy and
sbt. Test, `provided` and annotation-processor dependencies are left out."""

from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping
from typing import Any

from spokeshave.inventory.core import Dependency


def pom(path: str, text: str) -> Iterator[Dependency]:
    """`pom.xml` dependencies (not `dependencyManagement`), with `${property}` versions resolved
    from the same file. Maven has no lockfile."""
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    properties = {
        child.tag.removeprefix(ns): (child.text or "").strip()
        for element in root.findall(f"{ns}properties")
        for child in element
    }
    for dependencies in root.findall(f"{ns}dependencies"):
        for dependency in dependencies.findall(f"{ns}dependency"):
            scope = (dependency.findtext(f"{ns}scope") or "compile").strip()
            if scope in ("test", "provided", "system", "import"):
                continue
            group = (dependency.findtext(f"{ns}groupId") or "").strip()
            artifact = (dependency.findtext(f"{ns}artifactId") or "").strip()
            version = _property(dependency.findtext(f"{ns}version"), properties)
            if group and artifact:
                yield Dependency("maven", f"{group}:{artifact}", version, path, lockable=False)


def _property(value: str | None, properties: Mapping[str, str]) -> str | None:
    if value is None:
        return None
    value = value.strip()
    match = re.fullmatch(r"\$\{([^}]+)\}", value)
    return properties.get(match.group(1)) if match else value


# Gradle configurations whose dependencies ship with the application.
_GRADLE_PRODUCTION = re.compile(
    r"^\s*(?P<configuration>implementation|api|runtimeOnly|compile|runtime|"
    r"releaseImplementation|releaseApi|releaseRuntimeOnly)\b\s*\(?\s*(?P<argument>.*?)\)?\s*$"
)
# `group:name`, `group:name:version`, optionally `:classifier` and `@extension`.
_COORDINATE = re.compile(r"""^['"]([^'":]+):([^'":]+)(?::([^'":@]+))?(?::[^'"@]+)?(?:@\w+)?['"]""")
_MAP_NOTATION = re.compile(
    r"""group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*name\s*[:=]\s*['"]([^'"]+)['"]"""
    r"""(?:\s*,\s*version\s*[:=]\s*['"]([^'"]+)['"])?"""
)
_CATALOG_REFERENCE = re.compile(r"^libs\.([\w.]+?)(?:\.get\(\))?$")


Catalog = Mapping[str, list[tuple[str, str | None]]]


def gradle(path: str, text: str, catalog: Catalog) -> Iterator[Dependency]:
    """`build.gradle` and `build.gradle.kts`: dependencies of production configurations, written
    as coordinates, as `group:/name:/version:` maps, or as version catalog references
    (`libs.some.library`). Platforms, projects and file dependencies are left out."""
    for line in text.splitlines():
        match = _GRADLE_PRODUCTION.match(line.split("//", 1)[0])
        if match is None:
            continue
        argument = match.group("argument").strip().rstrip(")").strip()
        if argument.startswith(("project", "platform", "enforcedPlatform", "files", "fileTree")):
            continue
        yield from _gradle_dependencies(path, argument, catalog)


def _gradle_dependencies(path: str, argument: str, catalog: Catalog) -> Iterator[Dependency]:
    reference = _CATALOG_REFERENCE.match(argument)
    if reference:
        for name, version in catalog.get(_alias(reference.group(1)), []):
            yield Dependency("maven", name, version, path)
        return
    coordinate = _COORDINATE.match(argument)
    if coordinate:
        group, name, version = coordinate.groups()
        yield Dependency("maven", f"{group}:{name}", _literal(version), path)
        return
    mapped = _MAP_NOTATION.search(argument)
    if mapped:
        group, name, version = mapped.groups()
        yield Dependency("maven", f"{group}:{name}", _literal(version), path)


def _literal(version: str | None) -> str | None:
    """A version written out; an interpolated one (`$guavaVersion`) is unknown here."""
    return None if version is None or "$" in version else version


def _alias(name: str) -> str:
    """Gradle's accessor for a catalog alias: `-`, `_` and `.` all become `.`."""
    return re.sub(r"[-_.]", ".", name).lower()


def version_catalog(text: str) -> dict[str, list[tuple[str, str | None]]]:
    """`gradle/libs.versions.toml`: library and bundle accessors to coordinates and versions."""
    data = tomllib.loads(text)
    versions = {
        str(key): str(value)
        for key, value in (data.get("versions") or {}).items()
        if isinstance(value, str)
    }
    libraries: dict[str, list[tuple[str, str | None]]] = {}
    for alias, spec in (data.get("libraries") or {}).items():
        entry = _catalog_entry(spec, versions)
        if entry is not None:
            libraries[_alias(alias)] = [entry]
    for alias, members in (data.get("bundles") or {}).items():
        libraries[f"bundles.{_alias(alias)}"] = [
            entry for member in members or [] for entry in libraries.get(_alias(str(member)), [])
        ]
    return libraries


def _catalog_entry(spec: Any, versions: Mapping[str, str]) -> tuple[str, str | None] | None:
    if isinstance(spec, str):
        group, _, rest = spec.partition(":")
        name, _, version = rest.partition(":")
        return (f"{group}:{name}", version or None) if group and name else None
    if not isinstance(spec, dict):
        return None
    module = spec.get("module") or (
        f"{spec['group']}:{spec['name']}" if "group" in spec and "name" in spec else None
    )
    declared = spec.get("version")
    if isinstance(declared, dict):
        declared = (
            versions.get(str(declared.get("ref")))
            or declared.get("strictly")
            or declared.get("require")
        )
    return (str(module), str(declared) if declared else None) if module else None


def gradle_lockfile(path: str, text: str) -> Iterator[Dependency]:
    """`gradle.lockfile`: `group:name:version=configurations`, kept when a production classpath
    (not a test or annotation-processor one) needs it."""
    for line in text.splitlines():
        coordinate, _, configurations = line.strip().partition("=")
        parts = coordinate.split(":")
        if line.startswith("#") or len(parts) != 3 or not configurations:  # noqa: PLR2004
            continue
        if any(_production_classpath(item) for item in configurations.split(",")):
            yield Dependency(
                "maven", f"{parts[0]}:{parts[1]}", parts[2], path, direct=False, locked=True
            )


def _production_classpath(configuration: str) -> bool:
    """A runtime classpath of a production variant. `compileClasspath` also holds `compileOnly`
    dependencies, which production does not ship."""
    lowered = configuration.strip().lower()
    return (
        lowered.endswith("runtimeclasspath")
        and "test" not in lowered
        and not lowered.startswith(("debug", "benchmark"))
    )


def ivy(path: str, text: str) -> Iterator[Dependency]:
    """`ivy.xml` dependencies outside test configurations. Ivy has no lockfile."""
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    for dependency in root.iter("dependency"):
        configuration = (dependency.get("conf") or "").split("->", 1)[0].lower()
        if "test" in configuration or "provided" in configuration:
            continue
        group, name = dependency.get("org"), dependency.get("name")
        if group and name:
            version = dependency.get("rev")
            yield Dependency("maven", f"{group}:{name}", version, path, lockable=False)


_SBT_DEPENDENCY = re.compile(
    r'"([^"]+)"\s*(%{1,3})\s*"([^"]+)"\s*%\s*"([^"]+)"(?:\s*%\s*("?)(\w+)\5)?'
)
_SCALA_VERSION = re.compile(r'scalaVersion\s*:=\s*"(\d+)\.(\d+)[^"]*"')


def sbt(path: str, text: str) -> Iterator[Dependency]:
    """`build.sbt` library dependencies outside the test and provided configurations; `%%`
    appends the Scala binary version to the artifact. sbt has no lockfile."""
    scala = _SCALA_VERSION.search(text)
    binary = (
        None
        if scala is None
        else scala.group(1)
        if scala.group(1) == "3"
        else ".".join(scala.groups())
    )
    for match in _SBT_DEPENDENCY.finditer(text):
        group, cross, artifact, version, _, configuration = match.groups()
        if configuration and configuration.lower() in ("test", "it", "integrationtest", "provided"):
            continue
        if len(cross) > 1 and binary:
            artifact = f"{artifact}_{binary}"
        yield Dependency("maven", f"{group}:{artifact}", version, path, lockable=False)
