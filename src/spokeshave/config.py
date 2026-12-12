"""Configuration: ``spokeshave.toml`` or ``[tool.spokeshave]`` in ``pyproject.toml`` (SPEC §14)."""

from __future__ import annotations

import copy
import os
import posixpath
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from spokeshave.globs import compile_glob
from spokeshave.languages import language_named
from spokeshave.rating import BEST, WORST

MAX_EXTENDS_DEPTH = 5
RATING_OBJECTIVES = (
    "maintainability",
    "architecture",
    "new_and_changed_code",
    "duplication",
    "unit_size",
    "unit_complexity",
    "unit_interfacing",
    "module_coupling",
    "component_independence",
    "component_entanglement",
    "test_code_ratio",
)
SEVERITY_OBJECTIVES = (
    "security_max_severity",
    "reliability_max_severity",
    "open_source_max_severity",
    "open_source_max_license_risk",
    "open_source_max_freshness_risk",
)
_LEVELS = ("none", "information", "low", "medium", "high", "critical")

DEFAULTS: dict[str, Any] = {
    "extends": "",
    "project": {"base": "", "source_roots": ["."], "deployment": "public-facing", "metadata": {}},
    "scope": {
        "default_excludes": True,
        "exclude": [],
        "languages": [],
        "test": [],
        "generated": [],
        "vendored": [],
        "check_tests": False,
    },
    "model": {"name": "spokeshave-2026", "thresholds": {}},
    "objectives": {
        **dict.fromkeys(RATING_OBJECTIVES),
        **dict.fromkeys(SEVERITY_OBJECTIVES),
        "maintainability": 3.5,
        "architecture": 3.5,
        "security_max_severity": "high",
        "reliability_max_severity": "high",
        "open_source_max_severity": "high",
    },
    "maintainability": {"component_depth": 1},
    "architecture": {
        "utility": ["(^|/)(common|core|shared|utils?|libs?|helpers?|framework)(/|$)"],
        "rules": [],
        "layers": [],
        "components": [],
        "groups": [],
        "flatten": [],
        "add_dependencies": [],
        "remove_dependencies": [],
        "merge_data_stores": [],
        "history_months": 12,
        "process_metrics": True,
    },
    "security": {
        "model": "owasp-top10-2021",
        "scanners": [],
        "rules": [],
        "include": [],
        "exclude": [],
        "enabled_rules": [],
        "disabled_rules": [],
        "sla_days": {"critical": 14, "high": 30, "medium": 60, "low": 90},
    },
    "reliability": {
        "model": "reliability-top10",
        "scanners": [],
        "rules": [],
        "include": [],
        "exclude": [],
        "enabled_rules": [],
        "disabled_rules": [],
    },
    "open_source": {
        "source": "all",
        "sbom": [],
        "transitive": False,
        "license_policy": "default",
        "blocklist": [],
        "exclude": [],
        "osv_database": "",
    },
    "agent": {
        "enabled": True,
        "mode": "continue-once",
        "max_findings": 10,
        "budget_seconds": 20,
        "post_edit": False,
        "report_touched": False,
        "session_context": False,
        "nudges": {
            "guardrails": True,
            "architecture_explorer": True,
            "architecture_drift": False,
            "profile": True,
        },
    },
    "tools": {},
    "network": {"enabled": False},
}

_FREE_FORM = {
    ("project", "metadata"),
    ("model", "thresholds"),
    ("security", "sla_days"),
    ("tools",),
}
_TABLE_LISTS = {
    ("architecture", "rules"),
    ("architecture", "components"),
    ("architecture", "groups"),
    ("architecture", "add_dependencies"),
    ("architecture", "remove_dependencies"),
    ("architecture", "merge_data_stores"),
    ("open_source", "exclude"),
}
# Lists of gitignore-style globs (SPEC §14, "Pattern syntax").
_GLOB_LISTS = {
    ("scope", "exclude"),
    ("scope", "test"),
    ("scope", "generated"),
    ("scope", "vendored"),
    ("security", "include"),
    ("security", "exclude"),
    ("reliability", "include"),
    ("reliability", "exclude"),
}
# The security and reliability models whose CWE mappings ship with Spokeshave (SPEC §9.3.2).
SECURITY_MODELS = ("owasp-top10-2021", "owasp-top10-2025", "cwe-top25", "iso-5055-security")
RELIABILITY_MODELS = ("reliability-top10", "iso-5055-reliability")
_CHOICES = {
    ("security", "model"): SECURITY_MODELS,
    ("reliability", "model"): RELIABILITY_MODELS,
    ("project", "deployment"): ("public-facing", "connected", "internal", "physical"),
    ("agent", "mode"): ("continue-once", "notify", "off"),
    ("open_source", "source"): ("all", "sbom"),
}


class ConfigError(ValueError):
    """The configuration is invalid. The message names the offending key."""


@dataclass(frozen=True)
class Config:
    """Validated configuration with defaults applied."""

    values: Mapping[str, Any]
    source: Path | None

    def get(self, section: str, key: str) -> Any:
        return self.values[section][key]


def load_config(repo: Path, environ: Mapping[str, str] | None = None) -> Config:
    """Load, validate and merge configuration for a repository."""
    raw, source = _read_repository_config(repo)
    repository = _resolve_extends(repo, raw, depth=0)
    if repository.get("tools"):
        raise ConfigError(
            "[tools]: scanner paths come from the environment (SPOKESHAVE__TOOLS__<NAME>), "
            "never from repository configuration, so a repository cannot choose what runs"
        )
    merged = _merge(copy.deepcopy(DEFAULTS), repository)
    _apply_environment(merged, os.environ if environ is None else environ)
    _check_architecture(merged["architecture"])
    _check_sla(merged["security"]["sla_days"])
    _check_open_source(merged["open_source"])
    return Config(merged, source)


_RULE_KEYS = {"from", "to", "type", "bidirectional", "reason"}


def _check_architecture(section: Mapping[str, Any]) -> None:
    """Regular expressions compile, rules are well formed and the history period is positive,
    so a mistake fails as a configuration error with the key named, not later (SPEC §14)."""
    for index, pattern in enumerate(section["utility"]):
        _regex(f"architecture.utility[{index}]", pattern)
    for index, pattern in enumerate(section["layers"]):
        _regex(f"architecture.layers[{index}]", pattern)
    for index, rule in enumerate(section["rules"]):
        _check_rule(f"architecture.rules[{index}]", rule)
    _check_defined(section)
    for index, merge in enumerate(section["merge_data_stores"]):
        _check_merge(f"architecture.merge_data_stores[{index}]", merge)
    months = section["history_months"]
    if isinstance(months, bool) or not isinstance(months, int) or months < 1:
        raise ConfigError("architecture.history_months: expected a whole number of at least 1")


_DEFINED_KEYS = {"name", "include", "exclude"}
# Names the component tree uses itself: the repository root, its files, and the files that no
# defined component includes (SPEC §4, §9.2.2).
RESERVED_NAMES = (".", "(root)", "(other)")


def _check_defined(section: Mapping[str, Any]) -> None:
    """Defined components and groups have unique names and include patterns, and flattening
    names something (SPEC §9.2.2)."""
    seen: set[str] = set()
    for key in ("components", "groups"):
        for index, entry in enumerate(section[key]):
            where = f"architecture.{key}[{index}]"
            name = _check_entry(where, entry)
            if name in seen:
                raise ConfigError(f"{where}.name: {name} is defined twice")
            seen.add(name)
    if any(not pattern.strip("/ ") for pattern in section["flatten"]):
        raise ConfigError("architecture.flatten: an empty pattern names no directory")
    for index, pattern in enumerate(section["flatten"]):
        _glob(f"architecture.flatten[{index}]", pattern)


def _check_entry(where: str, entry: Mapping[str, Any]) -> str:  # Any: values read from TOML
    unknown = set(entry) - _DEFINED_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown key {sorted(unknown)[0]!r}")
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip() or name in RESERVED_NAMES:
        raise ConfigError(f"{where}.name: expected a name other than {', '.join(RESERVED_NAMES)}")
    if posixpath.normpath(name) != name or name.startswith("/") or ".." in name.split("/"):
        raise ConfigError(f"{where}.name: write {name!r} as a plain name, such as api or web/ui")
    _check_globs(f"{where}.include", entry.get("include"))
    if entry.get("exclude", []) != []:
        _check_globs(f"{where}.exclude", entry["exclude"])
    return name


def _check_merge(where: str, merge: Mapping[str, Any]) -> None:
    """A merge names the store it makes and the detected stores it takes in (SPEC §9.2.3)."""
    unknown = set(merge) - {"name", "stores"}
    if unknown:
        raise ConfigError(f"{where}: unknown key {sorted(unknown)[0]!r}")
    if not isinstance(merge.get("name"), str) or not merge["name"].strip():
        raise ConfigError(f"{where}.name: expected the name of the merged store")
    stores = merge.get("stores")
    if (
        not isinstance(stores, list)
        or not stores
        or not all(isinstance(store, str) and store.strip() for store in stores)
    ):
        raise ConfigError(f"{where}.stores: expected a list of data store names")


def _check_globs(where: str, value: Any) -> None:  # Any: a value read from TOML
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{where}: expected a list of glob patterns")
    if any(not isinstance(item, str) or not item.strip("/ ") for item in value):
        raise ConfigError(f"{where}: every pattern is a non-empty glob")
    for index, pattern in enumerate(value):
        _glob(f"{where}[{index}]", pattern)


def _glob(where: str, pattern: str) -> None:
    """A glob whose character classes compile, so a typo is a configuration error."""
    try:
        compile_glob(pattern)
    except re.error as error:
        raise ConfigError(f"{where}: invalid glob {pattern!r}: {error}") from error


def _check_sla(sla: Mapping[str, Any]) -> None:
    """Remediation periods are whole days per severity (SPEC §9.3.5)."""
    for severity, days in sla.items():
        if severity not in ("critical", "high", "medium", "low"):
            raise ConfigError(f"security.sla_days.{severity}: not a severity with a deadline")
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise ConfigError(f"security.sla_days.{severity}: expected a whole number of days")


OPEN_SOURCE_DIMENSIONS = (
    "vulnerability",
    "license",
    "freshness",
    "activity",
    "stability",
    "management",
)
_EXCLUDE_SELECTORS = ("purl", "path", "advisory", "license", "dimension")


def _check_open_source(section: Mapping[str, Any]) -> None:
    """Blocklist patterns compile and every exclusion names what it covers and why (SPEC §9.5)."""
    for index, pattern in enumerate(section["blocklist"]):
        _regex(f"open_source.blocklist[{index}]", pattern)
    if not isinstance(section["license_policy"], str) or not section["license_policy"]:
        raise ConfigError('open_source.license_policy: expected "default" or a file path')
    for index, entry in enumerate(section["exclude"]):
        _check_exclusion(f"open_source.exclude[{index}]", entry)


def _check_exclusion(where: str, entry: Any) -> None:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: expected a table such as {{ purl = ..., reason = ... }}")
    unknown = set(entry) - {*_EXCLUDE_SELECTORS, "reason"}
    if unknown:
        raise ConfigError(f"{where}: unknown key {sorted(unknown)[0]!r}")
    if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
        raise ConfigError(f"{where}.reason: every exclusion needs a reason")
    if not any(key in entry for key in _EXCLUDE_SELECTORS):
        raise ConfigError(f"{where}: name a purl, path, advisory, license or dimension")
    if not all(isinstance(entry.get(key, ""), str) for key in _EXCLUDE_SELECTORS):
        raise ConfigError(f"{where}: selectors are strings")
    empty = [key for key in _EXCLUDE_SELECTORS if key in entry and not entry[key].strip()]
    if empty:
        raise ConfigError(f"{where}.{empty[0]}: an empty selector would match everything")
    if entry.get("dimension", "vulnerability") not in OPEN_SOURCE_DIMENSIONS:
        raise ConfigError(f"{where}.dimension: one of {', '.join(OPEN_SOURCE_DIMENSIONS)}")


def _check_rule(where: str, rule: Mapping[str, Any]) -> None:
    unknown = set(rule) - _RULE_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown key {sorted(unknown)[0]!r}")
    for key in ("from", "to"):
        _regex(f"{where}.{key}", rule.get(key))
    if rule.get("type", "CODE_CALL") != "CODE_CALL":
        raise ConfigError(f"{where}.type: only CODE_CALL dependencies are measured yet")
    if not isinstance(rule.get("bidirectional", False), bool):
        raise ConfigError(f"{where}.bidirectional: expected true or false")


def _regex(where: str, pattern: Any) -> None:
    if not isinstance(pattern, str):
        raise ConfigError(f"{where}: expected a regular expression")
    try:
        re.compile(pattern)
    except re.error as error:
        raise ConfigError(f"{where}: invalid regular expression: {error}") from error


def _read_repository_config(repo: Path) -> tuple[dict[str, Any], Path | None]:
    dedicated = repo / "spokeshave.toml"
    if dedicated.is_file():
        return _parse(dedicated), dedicated
    pyproject = repo / "pyproject.toml"
    if pyproject.is_file():
        section = _parse(pyproject).get("tool", {}).get("spokeshave")
        if isinstance(section, dict):
            return section, pyproject
    return {}, None


def _parse(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path.name}: {error}") from error


def _resolve_extends(repo: Path, raw: dict[str, Any], depth: int) -> dict[str, Any]:
    target = raw.get("extends", "")
    if not target:
        return raw
    if not isinstance(target, str) or "://" in target:
        raise ConfigError("extends: must be a local path")
    if depth >= MAX_EXTENDS_DEPTH:
        raise ConfigError(f"extends: more than {MAX_EXTENDS_DEPTH} levels")
    path = (repo / target).resolve()
    if not path.is_file():
        raise ConfigError(f"extends: {target} not found")
    parent = _resolve_extends(path.parent, _parse(path), depth + 1)
    child = {key: value for key, value in raw.items() if key != "extends"}
    return _merge(copy.deepcopy(parent), child, validate=False)


def _merge(
    base: dict[str, Any],
    override: Mapping[str, Any],
    path: tuple[str, ...] = (),
    *,
    validate: bool = True,
) -> dict[str, Any]:
    for key, value in override.items():
        here = (*path, key)
        if validate and key not in base:
            raise ConfigError(f"unknown key: {'.'.join(here)}")
        if isinstance(base.get(key), dict) and here not in _FREE_FORM:
            if not isinstance(value, dict):
                raise ConfigError(f"{'.'.join(here)}: expected a table")
            _merge(base[key], value, here, validate=validate)
        else:
            base[key] = _checked(here, base.get(key), value) if validate else value
    return base


def _checked(path: tuple[str, ...], default: Any, value: Any) -> Any:
    name = ".".join(path)
    if path in _CHOICES and value not in _CHOICES[path]:
        raise ConfigError(f"{name}: expected one of {', '.join(_CHOICES[path])}")
    if path[0] == "objectives":
        return _checked_objective(name, path[-1], value)
    if isinstance(default, list) and isinstance(value, list):
        return _checked_list(path, value)
    if default is None or isinstance(value, type(default)) or _is_number_pair(default, value):
        return value
    raise ConfigError(f"{name}: expected {type(default).__name__}, got {type(value).__name__}")


def _checked_list(path: tuple[str, ...], value: list[Any]) -> list[Any]:
    name = ".".join(path)
    expected = dict if path in _TABLE_LISTS else str
    if any(not isinstance(item, expected) for item in value):
        raise ConfigError(
            f"{name}: every item must be a {'table' if expected is dict else 'string'}"
        )
    if path == ("scope", "languages"):
        unknown = [item for item in value if language_named(item) is None]
        if unknown:
            raise ConfigError(f"{name}: unknown language {', '.join(unknown)}")
    if path in _GLOB_LISTS:
        for index, pattern in enumerate(value):
            _glob(f"{name}[{index}]", pattern)
    if path == ("project", "source_roots"):
        bad = [item for item in value if item.startswith("/") or ".." in item.split("/")]
        if bad:
            raise ConfigError(f"{name}: roots must be relative paths inside the repository")
    return value


def _is_number_pair(default: Any, value: Any) -> bool:
    numbers = (int, float)
    return (
        isinstance(default, numbers) and isinstance(value, numbers) and not isinstance(value, bool)
    )


def _checked_objective(name: str, key: str, value: Any) -> Any:
    if key in SEVERITY_OBJECTIVES:
        if value not in _LEVELS:
            raise ConfigError(f"{name}: expected one of {', '.join(_LEVELS)}")
        return value
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{name}: expected a number")
    if key != "test_code_ratio" and not WORST <= value <= BEST:
        raise ConfigError(f"{name}: expected a rating from 0.5 to 5.5")
    return float(value)


def _apply_environment(config: dict[str, Any], environ: Mapping[str, str]) -> None:
    """Apply ``SPOKESHAVE__<SECTION>__<KEY>`` overrides; values are parsed as TOML (SPEC §14)."""
    for name, text in sorted(environ.items()):
        prefix, _, rest = name.partition("__")
        section, _, key = rest.lower().partition("__")
        if prefix.upper() != "SPOKESHAVE" or not section or not key or "__" in key:
            continue
        override = {section: {key: _toml_value(name, text)}}
        _merge(config, override)


def _toml_value(name: str, text: str) -> Any:
    try:
        return tomllib.loads(f"value = {text}")["value"]
    except tomllib.TOMLDecodeError:
        if text.strip() and not any(char in text for char in '[]{}="\n'):
            return text  # a bare word, for example SPOKESHAVE__AGENT__MODE=notify
        raise ConfigError(f"{name}: not a valid TOML value") from None
