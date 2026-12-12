"""Go, Rust, PHP, Ruby, .NET, Swift, Dart and Elixir manifests and lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping

from spokeshave.inventory.core import Dependency, indented, license_of, unquoted

_GO_MODULE = re.compile(r"([\w.\-~]+(?:/[\w.\-~]+)+)[ \t]+(v[\w.\-+]+)")


def go_mod(path: str, text: str) -> Iterator[Dependency]:
    """`go.mod` requirements (`require` lines and blocks only; `replace` and `exclude` are not
    dependencies); `go.sum` pins them, so they count as locked. Read line by line."""
    block = ""
    local: set[str] = set()
    required: list[tuple[str, str, bool]] = []
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if block and line == ")":
            block = ""
            continue
        keyword, rest = (block, line) if block else _go_directive(line)
        if not block and rest == "(":
            block = keyword
        elif keyword == "require" and (match := _GO_MODULE.match(rest)):
            required.append((match.group(1), match.group(2), "// indirect" in raw))
        elif keyword == "replace" and "=>" in rest:
            local |= _local_replacement(rest)
    for module, version, indirect in required:
        if module not in local:  # replaced by a folder of this repository
            yield Dependency("golang", module, version, path, direct=not indirect, locked=True)


def _go_directive(line: str) -> tuple[str, str]:
    keyword, _, rest = line.partition(" ")
    return keyword, rest.strip()


def _local_replacement(line: str) -> set[str]:
    old, _, new = line.partition("=>")
    return {old.split()[0]} if new.strip().startswith((".", "/")) and old.split() else set()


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
            if isinstance(spec, dict) and "path" in spec:
                continue  # a member of this repository
            # `{ workspace = true }` inherits from the workspace root: the lockfile has the version.
            package = spec.get("package", name) if isinstance(spec, dict) else name
            version = (
                spec
                if isinstance(spec, str)
                else (spec.get("version") if isinstance(spec, dict) else None)
            )
            yield Dependency("cargo", str(package), version, path)


def cargo_lock(path: str, text: str) -> Iterator[Dependency]:
    for package in tomllib.loads(text).get("package", []):
        needed = [str(item).split(" ", 1)[0] for item in package.get("dependencies") or []]
        if "source" not in package:  # a member of the workspace, or a path dependency
            yield Dependency(
                "cargo", package["name"], None, path, requires=tuple(needed), provided=True
            )
            continue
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
        for name in {**(package.get("provide") or {}), **(package.get("replace") or {})}:
            yield Dependency("composer", name, None, path, locked=True, provided=True)


_GEM = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](.*)$""")
_BLOCK = re.compile(r"\bdo\s*(?:\|[^|]*\|)?\s*$")
_GROUP_BLOCK = re.compile(r"^\s*group\s+(.+?)\s+do\b")
# `if x then gem "y" end` on one line: the statement inside counts, no block opens.
_ONE_LINE_IF = re.compile(r"^\s*(?:if|unless)\b.*?\bthen\b(.*)\bend\s*$")


def _one_line_if(code: str) -> str:
    match = _ONE_LINE_IF.match(code)
    return match.group(1) if match else code


# Statements that open a block closed by `end` (a modifier `gem "x" if y` does not).
_STATEMENT = re.compile(r"^\s*(?:if|unless|case|while|until|begin)\b")
_DEVELOPMENT = frozenset({"development", "test"})


def gemfile(path: str, text: str) -> Iterator[Dependency]:
    """Gems of a `Gemfile` outside `development` and `test` groups (`group` blocks, `group:` or
    `:group =>` options). Gems from a local `path:` are left out."""
    blocks: list[set[str] | None] = []  # a set of groups for `group ... do`, None for other blocks
    for line in text.splitlines():
        code = _one_line_if(line.split("#", 1)[0].rstrip())
        group = _GROUP_BLOCK.match(code)
        if group:
            blocks.append(set(re.findall(r":(\w+)", group.group(1))))
            continue
        if _BLOCK.search(code) or _STATEMENT.match(code):
            blocks.append(None)  # platforms, source, git, install_if, if, unless, ...
            continue
        if re.match(r"^\s*end\b", code):
            if blocks:
                blocks.pop()
            continue
        gem = _GEM.match(code)
        if gem is None or re.search(r"\bpath\s*(?::|=>)", gem.group(2)):
            continue
        options = re.search(r"\bgroups?\s*(?::|=>)\s*(\[[^\]]*\]|:\w+)", gem.group(2))
        named = set(re.findall(r":(\w+)", options.group(1))) if options else set()
        active = [found for found in blocks if found] + ([named] if named else [])
        if active and all(groups <= _DEVELOPMENT for groups in active):
            continue
        version = re.search(r"""['"]([~><=! \d.]+[\w.]*)['"]""", gem.group(2))
        yield Dependency("gem", gem.group(1), version.group(1) if version else None, path)


def gemfile_lock(path: str, text: str) -> Iterator[Dependency]:
    """`Gemfile.lock`: gems under `specs:` of `GEM` (four spaces) with what they need (six
    spaces); `DEPENDENCIES` marks the direct ones, of every group. Gems of `GIT` and `PATH` come
    from the repository or a git checkout: provided, not registry dependencies."""
    lock = _GemLock()
    for line in text.splitlines():
        lock.read(line)
    yield from (
        Dependency("gem", name, None, path, requires=tuple(needed), provided=True)
        for name, needed in lock.provided.items()
    )
    for (name, version), needed_names in lock.gems.items():
        yield Dependency(
            "gem",
            name,
            version.split("-", 1)[0]
            if re.search(r"-(?:x86|arm|aarch|java|universal)", version)
            else version,
            path,
            direct=name in lock.direct or name in lock.gemspec_roots,
            locked=True,
            requires=tuple(needed_names),
            root=name in lock.gemspec_roots,
        )


class _GemLock:
    """What a `Gemfile.lock` records, read line by line."""

    def __init__(self) -> None:
        self.section = ""
        self.gems: dict[tuple[str, str], list[str]] = {}
        self.current: tuple[str, str] | None = None
        self.direct: set[str] = set()
        self.gemspec_roots: set[str] = set()  # what this repository's own gem needs to run
        self.provided: dict[str, list[str]] = {}  # git and path gems, with what they need
        self.source = ""

    def read(self, line: str) -> None:
        if line and not line.startswith(" "):
            self.section, self.current, self.source = line.strip(), None, ""
        elif self.section in ("GIT", "PATH"):
            self._source(line)
        elif self.section == "GEM":
            self._gem(line)
        elif self.section == "DEPENDENCIES" and (declared := re.match(r"^  ([^\s(!]+)", line)):
            self.direct.add(declared.group(1))
            # Declared, if only for another platform (`tzinfo-data`): not missing from the lock.
            self.provided.setdefault(declared.group(1), [])

    def _source(self, line: str) -> None:
        spec = re.match(r"^    ([^\s(]+) \(", line)
        if spec:
            self.source = spec.group(1)
            self.provided[self.source] = []
        needed = re.match(r"^      ([^\s(]+)", line)
        if needed and self.source:
            self.provided[self.source].append(needed.group(1))
        if needed and self.section == "PATH":
            self.gemspec_roots.add(needed.group(1))

    def _gem(self, line: str) -> None:
        spec = re.match(r"^    ([^\s(]+) \(([^)]+)\)$", line)
        needed = re.match(r"^      ([^\s(]+)", line)
        if spec:
            self.current = (spec.group(1), spec.group(2))
            self.gems[self.current] = []
        elif needed and self.current is not None:
            self.gems[self.current].append(needed.group(1))


def csproj(path: str, text: str) -> Iterator[Dependency]:
    """`PackageReference Include` items (an `Update` item only changes one); build-time ones
    (`PrivateAssets="all"`) and those under a condition on test projects are left out."""
    root = ET.fromstring(text)  # noqa: S314 - project files are data; entities are not expanded
    for group in root.iter():
        if _local(group.tag) != "ItemGroup" or _for_tests(group):
            continue
        for reference in group:
            name = reference.get("Include")
            if _local(reference.tag) != "PackageReference" or not name or _for_tests(reference):
                continue
            private = reference.get("PrivateAssets") or reference.findtext("PrivateAssets") or ""
            if private.strip().lower() != "all":
                version = reference.get("Version") or reference.findtext("Version")
                yield Dependency("nuget", name, version, path)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _for_tests(element: ET.Element) -> bool:
    """A condition that holds only in test projects: `'$(IsTestProject)' == 'true'`, or one on
    the project name that asks for a `Test` or `Tests` word (`EndsWith('.Tests')`)."""
    condition = element.get("Condition") or ""
    if re.search(r"\$\(IsTestProject\)'?\s*==\s*'?true\b", condition, re.IGNORECASE):
        return True
    named = re.search(r"MSBuildProjectName", condition, re.IGNORECASE)
    return bool(named and re.search(r"(?<![A-Za-z])Tests?(?![A-Za-z])", condition))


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
        pin = re.search(r'exact:\s*"([^"]+)"', match.group(2))  # `from:` is a lower bound
        version = pin.group(1) if pin else None
        yield Dependency("swift", _swift_name(match.group(1)), version, path, locked=bool(pin))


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
    if entry.get("name") and entry.get("source") != "hosted":
        # a path, git or SDK package: not a hosted dependency, but not missing either
        yield Dependency("pub", entry["name"], None, path, provided=True)
    if (
        entry.get("name")
        and entry.get("source") == "hosted"
        and kind in ("direct main", "transitive", "direct overridden")  # an override pins it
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
        package = re.search(r"\bhex:\s*:(\w+)", options)  # `{:my_jason, "~> 1.4", hex: :jason}`
        real = package.group(1) if package else name
        yield Dependency(
            "hex",
            real,
            version.group(1) if version else None,
            path,
            installed_as=name if real != name else None,
        )


_MIX_LOCK = re.compile(r'^\s*"([^"]+)":\s*\{:hex,\s*:(\w+),\s*"([^"]+)"(.*)$')


def mix_lock(path: str, text: str) -> Iterator[Dependency]:
    """`mix.lock` Hex packages with what they need."""
    for line in text.splitlines():
        match = _MIX_LOCK.match(line)
        if match:
            needed = re.findall(r"\{:(\w+),", match.group(4))
            installed, package = match.group(1), match.group(2)
            yield Dependency(
                "hex",
                package,
                match.group(3),
                path,
                direct=False,
                locked=True,
                requires=tuple(needed),
                installed_as=installed if installed != package else None,
            )
