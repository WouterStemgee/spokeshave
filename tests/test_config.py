"""Configuration loading and validation (SPEC §14)."""

from __future__ import annotations

from pathlib import Path

import pytest

from spokeshave.config import ConfigError, load_config


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_without_a_file(tmp_path: Path) -> None:
    config = load_config(tmp_path, environ={})
    assert config.source is None
    assert config.get("objectives", "maintainability") == 3.5
    assert config.get("agent", "mode") == "continue-once"
    assert config.get("network", "enabled") is False


def test_values_from_spokeshave_toml(tmp_path: Path) -> None:
    _write(
        tmp_path / "spokeshave.toml",
        '[objectives]\nmaintainability = 4\n[scope]\nexclude = ["docs/"]\n',
    )
    config = load_config(tmp_path, environ={})
    assert config.get("objectives", "maintainability") == 4.0
    assert config.get("scope", "exclude") == ["docs/"]


def test_values_from_pyproject(tmp_path: Path) -> None:
    _write(tmp_path / "pyproject.toml", "[tool.spokeshave.agent]\nmax_findings = 3\n")
    assert load_config(tmp_path, environ={}).get("agent", "max_findings") == 3


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[scope]\nnonsense = 1\n", "unknown key: scope.nonsense"),
        ("[agent]\nmax_findings = 'ten'\n", "agent.max_findings: expected int"),
        ("[agent]\nmode = 'loud'\n", "agent.mode: expected one of"),
        ("[objectives]\nmaintainability = 9\n", "expected a rating from 0.5 to 5.5"),
        (
            "[objectives]\nsecurity_max_severity = 'severe'\n",
            "security_max_severity: expected one of",
        ),
        ("[scope\n", "spokeshave.toml"),
    ],
)
def test_invalid_configuration_names_the_key(tmp_path: Path, text: str, message: str) -> None:
    _write(tmp_path / "spokeshave.toml", text)
    with pytest.raises(ConfigError, match=message.replace(".", r"\.")):
        load_config(tmp_path, environ={})


def test_environment_overrides_use_toml_values(tmp_path: Path) -> None:
    environ = {
        "SPOKESHAVE__AGENT__MAX_FINDINGS": "5",
        "SPOKESHAVE__AGENT__MODE": "notify",
        "SPOKESHAVE__SCOPE__EXCLUDE": '["docs/"]',
        "SPOKESHAVE__OBJECTIVES__MAINTAINABILITY": "4",
        "SPOKESHAVE_DISABLE": "1",
    }
    config = load_config(tmp_path, environ=environ)
    assert config.get("agent", "max_findings") == 5
    assert config.get("agent", "mode") == "notify"
    assert config.get("scope", "exclude") == ["docs/"]
    assert config.get("objectives", "maintainability") == 4.0


def test_extends_merges_a_local_base(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    _write(shared / "base.toml", "[objectives]\nmaintainability = 4.5\n[agent]\nmax_findings = 4\n")
    _write(
        tmp_path / "spokeshave.toml", 'extends = "shared/base.toml"\n[agent]\nmax_findings = 7\n'
    )
    config = load_config(tmp_path, environ={})
    assert config.get("objectives", "maintainability") == 4.5
    assert config.get("agent", "max_findings") == 7


def test_extends_refuses_urls(tmp_path: Path) -> None:
    _write(tmp_path / "spokeshave.toml", 'extends = "https://example.com/base.toml"\n')
    with pytest.raises(ConfigError, match="local path"):
        load_config(tmp_path, environ={})


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[scope]\nexclude = [1]\n", "every item must be a string"),
        ("[scope]\nlanguages = ['klingon']\n", "unknown language klingon"),
        ("[project]\nsource_roots = ['../other']\n", "relative paths inside the repository"),
    ],
)
def test_list_values_are_validated(tmp_path: Path, text: str, message: str) -> None:
    _write(tmp_path / "spokeshave.toml", text)
    with pytest.raises(ConfigError, match=message):
        load_config(tmp_path, environ={})
