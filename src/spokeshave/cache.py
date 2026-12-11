"""User cache and state directories, and the extraction cache keyed by content hash (SPEC §17)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from importlib.metadata import version
from pathlib import Path

from spokeshave import __version__
from spokeshave.units import SourceFacts, Unit, extract


def _platform_dir(kind: str) -> Path:
    if sys.platform == "win32":
        return (
            Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
            / "spokeshave"
            / kind
        )
    if sys.platform == "darwin" and kind == "cache":
        return Path.home() / "Library" / "Caches" / "spokeshave"
    variable, fallback = (
        ("XDG_CACHE_HOME", ".cache") if kind == "cache" else ("XDG_STATE_HOME", ".local/state")
    )
    return Path(os.environ.get(variable) or Path.home() / fallback) / "spokeshave"


def cache_dir() -> Path:
    """The user cache directory, overridable with ``SPOKESHAVE_CACHE_DIR``."""
    override = os.environ.get("SPOKESHAVE_CACHE_DIR")
    return Path(override) if override else _platform_dir("cache")


def state_dir() -> Path:
    """The user state directory, overridable with ``SPOKESHAVE_STATE_DIR``."""
    override = os.environ.get("SPOKESHAVE_STATE_DIR")
    return Path(override) if override else _platform_dir("state")


_EXTRACTOR = f"spokeshave-{__version__}/lizard-{version('lizard')}"


def cached_extract(path: str, text: str, reader_path: str | None = None) -> SourceFacts:
    """Extract facts, reusing an earlier result for identical content and file type."""
    suffix = Path(reader_path or path).suffix.lower()
    key = hashlib.sha256(f"{_EXTRACTOR}\0{suffix}\0{text}".encode()).hexdigest()
    entry = cache_dir() / "facts" / key[:2] / f"{key}.json"
    cached = _load(entry)
    if cached is not None:
        return cached
    facts = extract(path, text, reader_path)
    _store(entry, facts)
    return facts


def _load(entry: Path) -> SourceFacts | None:
    try:
        data = json.loads(entry.read_text(encoding="utf-8"))
        units = tuple(Unit(**unit) for unit in data["units"])
        return SourceFacts(loc=data["loc"], code_lines=frozenset(data["code_lines"]), units=units)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _store(entry: Path, facts: SourceFacts) -> None:
    data = {
        "loc": facts.loc,
        "code_lines": sorted(facts.code_lines),
        "units": [unit.__dict__ for unit in facts.units],
    }
    try:
        entry.parent.mkdir(parents=True, exist_ok=True)
        temporary = entry.with_suffix(f".{os.getpid()}.tmp")
        temporary.write_text(json.dumps(data), encoding="utf-8")
        temporary.replace(entry)
    except OSError:
        return  # a cache that cannot be written is only slower, never wrong
