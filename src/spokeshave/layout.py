"""How files map onto components (SPEC §4, §9.2.2).

The architecture model's components are the directories below each source root, nested, except
the directories `architecture.flatten` names: their files and subdirectories belong to the nearest
ancestor that is a component. Components defined in `architecture.components` replace the
directories: each file belongs to the first defined component that includes it and does not
exclude it, and files that no defined component takes form the component `(other)`. Groups
(`architecture.groups`) sit between a source root and the top-level components they include.

The maintainability model's top-level components are the components `component_depth` levels
below each source root, counting only directories that are not flattened, or the defined
components. Groups are an architecture view and do not change them.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from spokeshave.config import Config, ConfigError
from spokeshave.globs import matches_any, names_any
from spokeshave.scope import source_root_of

ROOT = "."
ROOT_FILES = "(root)"  # files directly in the repository root, in the maintainability model
REMAINDER = "(other)"  # files that no defined component includes

DIRECTORY = "directory"
DEFINED = "defined"
GROUP = "group"


@dataclass(frozen=True)
class Defined:
    """A component or group defined in configuration: a name and include and exclude globs."""

    name: str
    include: tuple[str, ...]
    exclude: tuple[str, ...] = ()

    def covers(self, path: str) -> bool:
        """Whether a path is included and not excluded (an exclusion wins)."""
        return matches_any(path, self.include) and not matches_any(path, self.exclude)


@dataclass(frozen=True)
class Layout:
    """The settings that place files in components."""

    roots: tuple[str, ...] = (ROOT,)
    depth: int = 1
    components: tuple[Defined, ...] = ()
    groups: tuple[Defined, ...] = ()
    flatten: tuple[str, ...] = ()

    @property
    def tree_roots(self) -> tuple[str, ...]:
        """The roots of the architecture model: one root when components are defined."""
        return (ROOT,) if self.components else self.roots

    def top_level(self, path: str) -> str:
        """The maintainability model's top-level component of a file (SPEC §4)."""
        if self.components:
            return self.defined_of(path)
        chain = self.directories(path)
        if self.depth < 1 or len(chain) == 1:
            return ROOT_FILES if chain[0] == ROOT else chain[0]
        return chain[min(self.depth, len(chain) - 1)]

    def defined_of(self, path: str) -> str:
        """The first defined component that takes a file, or the remainder."""
        return next((item.name for item in self.components if item.covers(path)), REMAINDER)

    def directories(self, path: str) -> list[str]:
        """A file's source root and the directories below it down to the file's own, leaving out
        flattened directories. The source root itself is never flattened."""
        root = source_root_of(path, self.roots) or ROOT
        current = "" if root == ROOT else root
        chain = [root]
        for part in filter(None, posixpath.dirname(path)[len(current) :].split("/")):
            current = f"{current}/{part}" if current else part
            if not names_any(current, self.flatten):
                chain.append(current)
        return chain

    def base_chain(self, path: str) -> list[str]:
        """The components containing a file, outermost first, before groups are added."""
        return [ROOT, self.defined_of(path)] if self.components else self.directories(path)

    def group_of(self, component: str) -> str | None:
        """The first group that includes a top-level component, matched on its path (its name,
        for a defined component)."""
        return next((group.name for group in self.groups if group.covers(component)), None)


@dataclass(frozen=True)
class Tree:
    """The components containing each module, outermost first, and which of them are groups."""

    chains: dict[str, list[str]]
    groups: frozenset[str]
    defined: bool  # whether the components below the root are defined ones

    def kind_of(self, name: str) -> str:
        """Whether a component is a directory, a defined component or a group."""
        if name in self.groups:
            return GROUP
        return DEFINED if self.defined and name != ROOT else DIRECTORY


def tree(layout: Layout, modules: Iterable[str]) -> Tree:
    """Each module's components, with each top-level component's group between it and its
    source root (SPEC §9.2.2)."""
    base = {module: layout.base_chain(module) for module in sorted(modules)}
    placed = _groups(layout, base)
    chains = {
        module: [chain[0], placed[chain[1]], *chain[1:]]
        if len(chain) > 1 and chain[1] in placed
        else chain
        for module, chain in base.items()
    }
    return Tree(chains, frozenset(placed.values()), bool(layout.components))


def _groups(layout: Layout, base: Mapping[str, list[str]]) -> dict[str, str]:
    """The group of each grouped top-level component. A group is one component of the model, so
    its name may not be another component's and its members must share a source root."""
    taken = {name for chain in base.values() for name in chain}
    placed: dict[str, str] = {}
    parents: dict[str, str] = {}
    for chain in base.values():
        group = layout.group_of(chain[1]) if len(chain) > 1 else None
        if group is None:
            continue
        if group in taken:
            raise ConfigError(f"architecture.groups: {group} is also the name of a component")
        if parents.setdefault(group, chain[0]) != chain[0]:
            raise ConfigError(f"architecture.groups: {group} includes components of two roots")
        placed[chain[1]] = group
    return placed


def layout_of(config: Config) -> Layout:
    """The layout from configuration."""
    roots = config.get("project", "source_roots")
    return Layout(
        roots=tuple(PurePosixPath(root).as_posix() for root in roots),
        depth=int(config.get("maintainability", "component_depth")),
        components=tuple(_defined(entry) for entry in config.get("architecture", "components")),
        groups=tuple(_defined(entry) for entry in config.get("architecture", "groups")),
        flatten=tuple(config.get("architecture", "flatten")),
    )


def _defined(entry: Mapping[str, Any]) -> Defined:  # Any: a table read from TOML, validated
    return Defined(str(entry["name"]), tuple(entry["include"]), tuple(entry.get("exclude", ())))
