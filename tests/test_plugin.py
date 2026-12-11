"""Consistency of the plugin and marketplace files (SPEC §12.7)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from spokeshave.hooks import EVENTS, RUNTIMES

ROOT = Path(__file__).parent.parent
PLUGIN = ROOT / "plugins" / "spokeshave"
JSON_FILES = sorted(
    [
        *PLUGIN.rglob("*.json"),
        *(ROOT / ".claude-plugin").glob("*.json"),
        *(ROOT / ".agents").rglob("*.json"),
    ]
)
SKILLS = sorted(path for path in (PLUGIN / "skills").iterdir() if path.is_dir())
_COMMAND = re.compile(r"spokeshave-run\"? hook (?P<event>[\w-]+) --runtime (?P<runtime>[\w-]+)")


def _base_version() -> str:
    version: str = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    return re.sub(r"\.dev\d+$", "", version)


@pytest.mark.parametrize(
    "path", JSON_FILES, ids=[str(path.relative_to(ROOT)) for path in JSON_FILES]
)
def test_json_files_parse(path: Path) -> None:
    json.loads(path.read_text(encoding="utf-8"))


def test_versions_agree() -> None:
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    marketplace = json.loads(
        (ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )
    launcher = (PLUGIN / "bin" / "spokeshave-run").read_text(encoding="utf-8")
    pinned = re.search(r'SPOKESHAVE_PLUGIN_VERSION="([^"]+)"', launcher)
    assert pinned is not None
    versions = {
        manifest["version"],
        marketplace["plugins"][0]["version"],
        pinned.group(1),
        _base_version(),
    }
    assert len(versions) == 1, versions


def test_hook_commands_use_known_events_and_runtimes() -> None:
    for hooks_file in sorted((PLUGIN / "hooks").glob("*.json")):
        config = json.loads(hooks_file.read_text(encoding="utf-8"))
        commands = [
            handler["command"]
            for groups in config["hooks"].values()
            for group in groups
            for handler in group["hooks"]
        ]
        assert commands
        for command in commands:
            match = _COMMAND.search(command)
            assert match is not None, command
            assert match.group("event") in EVENTS
            assert match.group("runtime") in RUNTIMES


@pytest.mark.parametrize("skill", SKILLS, ids=[path.name for path in SKILLS])
def test_skills_have_frontmatter(skill: Path) -> None:
    text = (skill / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---\n")
    frontmatter = text.split("---\n")[1]
    assert re.search(rf"^name: {re.escape(skill.name)}$", frontmatter, re.MULTILINE)
    assert re.search(r"^description: ", frontmatter, re.MULTILINE)


def test_launcher_is_executable() -> None:
    assert (PLUGIN / "bin" / "spokeshave-run").stat().st_mode & 0o111
