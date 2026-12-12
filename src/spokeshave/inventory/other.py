"""Go, Rust, PHP, Ruby, .NET, Swift, Dart and Elixir manifests and lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping

from spokeshave.inventory.core import Dependency, indented, license_of, unquoted

_GO_REQUIRE = re.compile(
    r"^\s*(?:require\s+)?([\w.\-~]+(?:/[\w.\-~]+)+)\s+(v[\w.\-+]+)(\s*//\s*indirect)?", re.MULTILINE
)


def go_mod(path: str, text: str) -> Iterator[Dependency]:
    """`go.mod` requirements; `go.sum` pins them, so they count as locked."""
    replaced = set(re.findall(r"^\s*(?:replace\s+)?([\w.\-~/]+)(?:\s+v\S+)?\s+=>\s+\.", text, re.M))
    for match in _GO_REQUIRE.finditer(text):
        if match.group(1) not in replaced:  # replaced by a local directory
            yield Dependency(
                "golang",
                match.group(1),
                match.group(2),
                path,
                direct=not match.group(3),
                locked=True,
            )


def cargo_toml(path: str, text: str) -> Iterator[Dependency]:
    """`[dependencies]` and target-specific dependencies; development and build dependencies and
    path or workspace members are left out."""
    data = tomllib.loads(text)
    tables = [data.get("dependencies") or {}]
    tables += [
        (target or {}).get("dependencies") or {} for target in (data.get("target") or {}).values()
    ]
    for table in tables:
        for name, spec in table.items():
            if isinstance(spec, dict) and ("path" in spec or spec.get("workspace") is True):
                continue
            package = spec.get("package", name) if isinstance(spec, dict) else name
            version = (
                spec
                if isinstance(spec, str)
                else (spec.get("version") if isinstance(spec, dict) else None)
            )
            yield Dependency("cargo", str(package), version, path)


def cargo_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        if "source" not in package:  # a member of the workspace
            continue
        needed = [str(item).split(" ", 1)[0] for item in package.get("dependencies") or []]
        yield Dependency(
            "cargo",
            package["name"],
            package.get("version"),
            path,
            direct=False,
            locked=True,
            requires=tuple(needed),
        )


def composer_json(path: str, text: str) -> Iterator[Dependency]:
    """`require` (`require-dev` is left out); platform requirements are not packages."""
    for name, spec in (json.loads(text).get("require") or {}).items():
        if "/" in name:
            yield Dependency("composer", name, spec, path)


def composer_lock(path: str, text: str) -> Iterator[Dependency]:
    """`packages` of `composer.lock` (`packages-dev` is left out)."""
    for package in json.loads(text).get("packages") or []:
        yield Dependency(
            "composer",
            package["name"],
            str(package.get("version", "")).removeprefix("v") or None,
            path,
            direct=False,
            locked=True,
            license=license_of(package.get("license")),
            requires=tuple(name for name in package.get("require") or {} if "/" in name),
        )


_GEM = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](.*)$""")
_GROUP_BLOCK = re.compile(r"^\s*group\s+(.+?)\s+do\b")
_DEVELOPMENT = frozenset({"development", "test"})


def gemfile(path: str, text: str) -> Iterator[Dependency]:
    """Gems of a `Gemfile` outside `development` and `test` groups (blocks or `group:` options).
    Gems from a local `path:` are left out."""
    groups: list[set[str]] = []
    for line in text.splitlines():
        code = line.split("#", 1)[0]
        block = _GROUP_BLOCK.match(code)
        if block:
            groups.append(set(re.findall(r":(\w+)", block.group(1))))
            continue
        if re.match(r"^\s*end\b", code) and groups:
            groups.pop()
            continue
        gem = _GEM.match(code)
        if gem is None or re.search(r"\bpath:", gem.group(2)):
            continue
        options = set(re.findall(r"groups?:\s*\[?([^\]]+)", gem.group(2)))
        named = {group for option in options for group in re.findall(r":(\w+)", option)}
        active = [*groups, named] if named else groups
        if active and all(group <= _DEVELOPMENT for group in active if group):
            continue
        version = re.search(r"""['"]([~><=! \d.]+[\w.]*)['"]""", gem.group(2))
        yield Dependency("gem", gem.group(1), version.group(1) if version else None, path)


def gemfile_lock(path: str, text: str) -> Iterator[Dependency]:
    """`Gemfile.lock`: gems under `specs:` of `GEM` (four spaces) with what they need (six
    spaces); `DEPENDENCIES` marks the direct ones, of every group."""
    section = ""
    gems: dict[tuple[str, str], list[str]] = {}
    current: tuple[str, str] | None = None
    direct: set[str] = set()
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section, current = line.strip(), None
            continue
        spec = re.match(r"^    ([^\s(]+) \(([^)]+)\)$", line)
        if section == "GEM" and spec:
            current = (spec.group(1), spec.group(2))
            gems[current] = []
        needed = re.match(r"^      ([^\s(]+)", line)
        if section == "GEM" and needed and current is not None:
            gems[current].append(needed.group(1))
        declared = re.match(r"^  ([^\s(!]+)", line)
        if section == "DEPENDENCIES" and declared:
            direct.add(declared.group(1))
    for (name, version), needed_names in gems.items():
        yield Dependency(
            "gem",
            name,
            version.split("-", 1)[0]
            if re.search(r"-(?:x86|arm|aarch|java|universal)", version)
            else version,
            path,
            direct=name in direct,
            locked=True,
            requires=tuple(needed_names),
        )


def csproj(path: str, text: str) -> Iterator[Dependency]:
    """`PackageReference` items; build-time ones (`PrivateAssets="all"`) are left out."""
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    for reference in root.iter():
        if reference.tag.rsplit("}", 1)[-1] != "PackageReference":
            continue
        name = reference.get("Include") or reference.get("Update")
        private = reference.get("PrivateAssets") or reference.findtext("PrivateAssets") or ""
        if name and private.strip().lower() != "all":
            version = reference.get("Version") or reference.findtext("Version")
            yield Dependency("nuget", name, version, path)


def nuget_lock(path: str, text: str) -> Iterator[Dependency]:
    """`packages.lock.json`, for every target framework."""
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
                    requires=tuple(entry.get("dependencies") or {}),
                )


_SWIFT_PACKAGE = re.compile(
    r"""\.package\s*\(\s*(?:name:\s*"[^"]*"\s*,\s*)?url:\s*"([^"]+)"([^)]*)\)"""
)


def package_swift(path: str, text: str) -> Iterator[Dependency]:
    """Remote packages of `Package.swift` (local `path:` packages are left out)."""
    for match in _SWIFT_PACKAGE.finditer(text):
        version = re.search(r'(?:from|exact):\s*"([^"]+)"', match.group(2))
        yield Dependency(
            "swift", _swift_name(match.group(1)), version.group(1) if version else None, path
        )


def _swift_name(location: str) -> str:
    return re.sub(r"^(?:https?://|git@)|\.git$", "", location).replace(":", "/")


def package_resolved(path: str, text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    for pin in pins:
        location = pin.get("location") or pin.get("repositoryURL") or ""
        name = _swift_name(location) if location else pin.get("identity") or pin.get("package")
        version = (pin.get("state") or {}).get("version")
        if name:
            yield Dependency("swift", name, version, path, direct=False, locked=True)


def pubspec_yaml(path: str, text: str) -> Iterator[Dependency]:
    """`dependencies:` of a `pubspec.yaml` (`dev_dependencies:` is left out); SDK, path and git
    dependencies are not packages from the registry."""
    section, name, special = "", None, False
    for indent, stripped in indented(text):
        if indent == 0:
            yield from _pub_dependency(path, name, None, special)
            section, name, special = stripped.rstrip(":"), None, False
        elif section == "dependencies" and indent == 2:  # noqa: PLR2004 - a dependency
            yield from _pub_dependency(path, name, None, special)
            key, _, value = stripped.partition(":")
            name, special = key.strip(), False
            if value.strip():
                yield from _pub_dependency(path, name, unquoted(value), special)
                name = None
        elif section == "dependencies" and name and indent > 2:  # noqa: PLR2004
            special = special or stripped.startswith(("sdk:", "path:", "git:"))


def _pub_dependency(
    path: str, name: str | None, version: str | None, special: bool
) -> Iterator[Dependency]:
    if name and not special:
        yield Dependency("pub", name, version, path)


def pubspec_lock(path: str, text: str) -> Iterator[Dependency]:
    """`pubspec.lock`: hosted packages that are `direct main` or `transitive` (`direct dev` and
    `direct overridden` are left out)."""
    entry: dict[str, str] = {}
    in_packages = False
    for indent, stripped in indented(text):
        if indent == 0:
            yield from _pub_locked(path, entry)
            entry, in_packages = {}, stripped == "packages:"
        elif in_packages and indent == 2:  # noqa: PLR2004 - a package
            yield from _pub_locked(path, entry)
            entry = {"name": stripped.rstrip(":")}
        elif in_packages and indent == 4 and ":" in stripped:  # noqa: PLR2004
            key, _, value = stripped.partition(":")
            entry[key.strip()] = unquoted(value)
    yield from _pub_locked(path, entry)


def _pub_locked(path: str, entry: Mapping[str, str]) -> Iterator[Dependency]:
    kind = entry.get("dependency", "")
    if (
        entry.get("name")
        and entry.get("source") == "hosted"
        and kind in ("direct main", "transitive")
    ):
        yield Dependency(
            "pub",
            entry["name"],
            entry.get("version"),
            path,
            direct=kind == "direct main",
            locked=True,
        )


_MIX_DEPENDENCY = re.compile(r"\{\s*:(\w+)\s*,([^{}]*)\}")


def mix_exs(path: str, text: str) -> Iterator[Dependency]:
    """Dependencies in `deps` of a `mix.exs`, unless only for development or tests; path and git
    dependencies are left out."""
    start = re.search(r"\bdefp?\s+deps\b", text)
    if start is None:
        return
    for match in _MIX_DEPENDENCY.finditer(text, start.end()):
        name, options = match.groups()
        only = re.search(r"only:\s*(\[[^\]]*\]|:\w+)", options)
        if only and "prod" not in only.group(1):
            continue
        if re.search(r"\b(?:path|git|github|in_umbrella):", options):
            continue
        version = re.search(r'"([^"]+)"', options)
        yield Dependency("hex", name, version.group(1) if version else None, path)


_MIX_LOCK = re.compile(r'^\s*"([^"]+)":\s*\{:hex,\s*:(\w+),\s*"([^"]+)"(.*)$')


def mix_lock(path: str, text: str) -> Iterator[Dependency]:
    """`mix.lock` Hex packages with what they need."""
    for line in text.splitlines():
        match = _MIX_LOCK.match(line)
        if match:
            needed = re.findall(r"\{:(\w+),", match.group(4))
            yield Dependency(
                "hex",
                match.group(2),
                match.group(3),
                path,
                direct=False,
                locked=True,
                requires=tuple(needed),
            )
