"""Version ordering across ecosystems, for finding fixed, next and latest versions (SPEC §9.5.2).

One ordering covers SemVer (npm, Cargo, Go, NuGet, Composer, pub, Hex), PEP 440 (PyPI), RubyGems
and Maven well enough to order the releases of one package: numeric parts compare as numbers,
pre-releases (alpha, beta, milestone, rc, snapshot, dev) sort before their release and
post-releases after it.
"""

from __future__ import annotations

import re
from functools import total_ordering

# Ranks of qualifier words: below zero sort before the plain release, above it after. Words not
# listed (`jre`, `android`, `Final`) are variants of the release itself.
_QUALIFIERS = {
    "dev": -9,
    "snapshot": -8,
    "nightly": -7,
    "canary": -7,
    "experimental": -7,
    "insiders": -7,
    "alpha": -6,
    "a": -6,
    "beta": -5,
    "b": -5,
    "milestone": -4,
    "m": -4,
    "next": -3,
    "pre": -2,
    "preview": -2,
    "rc": -1,
    "cr": -1,
    "c": -1,
    "post": 1,
    "sp": 1,
    "r": 1,
}
_TOKEN = re.compile(r"\d+|[a-z]+")
_RELEASE = (0, 0)  # the neutral qualifier: the release itself

Key = tuple[tuple[int, ...], tuple[tuple[int, int], ...]]


@total_ordering
class Version:
    """A version of a package, ordered within its ecosystem."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.numbers, self.qualifiers = _key(text)

    def _padded(self, length: int) -> Key:
        numbers = self.numbers + (0,) * (length - len(self.numbers))
        return numbers, self.qualifiers

    def _compare(self, other: Version) -> int:
        length = max(len(self.numbers), len(other.numbers))
        mine, theirs = self._padded(length)[0], other._padded(length)[0]
        if mine != theirs:
            return -1 if mine < theirs else 1
        size = max(len(self.qualifiers), len(other.qualifiers))
        left = self.qualifiers + (_RELEASE,) * (size - len(self.qualifiers))
        right = other.qualifiers + (_RELEASE,) * (size - len(other.qualifiers))
        return 0 if left == right else (-1 if left < right else 1)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self._compare(other) == 0

    def __lt__(self, other: Version) -> bool:
        return self._compare(other) < 0

    def __hash__(self) -> int:
        numbers = list(self.numbers)
        while numbers and numbers[-1] == 0:
            numbers.pop()
        qualifiers = list(self.qualifiers)
        while qualifiers and qualifiers[-1] == _RELEASE:
            qualifiers.pop()
        return hash((tuple(numbers), tuple(qualifiers)))

    def __repr__(self) -> str:
        return f"Version({self.text!r})"

    @property
    def stable(self) -> bool:
        """Not a pre-release."""
        return all(rank >= 0 for rank, _ in self.qualifiers)


def _key(text: str) -> Key:
    """Release numbers and qualifiers: `1.2.0-rc.1` → ((1, 2, 0), ((-1, 1),))."""
    lowered = text.strip().lower().removeprefix("v").split("+", 1)[0]
    match = re.match(r"^(\d+(?:\.\d+)*)(.*)$", lowered)
    numbers = tuple(int(part) for part in match.group(1).split(".")) if match else ()
    rest = match.group(2) if match else lowered
    qualifiers: list[tuple[int, int]] = []
    for token in _TOKEN.findall(rest):
        if token.isdigit():
            if qualifiers and qualifiers[-1][1] == 0 and qualifiers[-1][0] != 0:
                qualifiers[-1] = (qualifiers[-1][0], int(token))  # `rc.1`, `beta2`, `post1`
            else:
                qualifiers.append((1, int(token)))  # `1.0-1`: a build after the release
        else:
            qualifiers.append((_QUALIFIERS.get(token, 0), 0))
    return numbers, tuple(qualifiers)


def newer(versions: list[str], current: str, *, stable: bool = True) -> list[str]:
    """The versions after `current`, oldest first; with `stable`, releases only."""
    base = Version(current)
    later = [Version(text) for text in versions if Version(text) > base]
    return [version.text for version in sorted(later) if version.stable or not stable]
