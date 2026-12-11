"""Quality model definitions loaded from versioned data files (SPEC §9, ADR 0006)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from importlib import resources
from typing import Any

from spokeshave.rating import Scale, derived_scale

DEFAULT_MODEL = "spokeshave-2026"
UNIT_PROPERTIES = ("unit_size", "unit_complexity", "unit_interfacing")
PROFILE_PROPERTIES = (*UNIT_PROPERTIES, "module_coupling")


class ModelError(ValueError):
    """The requested model does not exist or its overrides are invalid."""


@dataclass(frozen=True)
class Model:
    """Thresholds and mappings of one quality model version."""

    name: str
    calibrated: bool
    risk_edges: dict[str, tuple[int, int, int]]
    profile_scales: dict[str, tuple[Scale, Scale, Scale]]
    system_scales: dict[str, Scale]
    sub_characteristics: dict[str, tuple[str, ...]]

    @property
    def label(self) -> str:
        return self.name if self.calibrated else f"{self.name} (uncalibrated)"


def load_model(name: str = DEFAULT_MODEL, overrides: dict[str, Any] | None = None) -> Model:
    """Load a model by name, applying threshold overrides from configuration."""
    data = _read(name)
    if overrides:
        data = _merge(data, overrides)
        data["name"] = "custom"
    try:
        return _build(data)
    except (KeyError, TypeError, ValueError) as error:
        raise ModelError(f"invalid model thresholds: {error}") from error


def _read(name: str) -> dict[str, Any]:
    resource = resources.files("spokeshave").joinpath("data", "models", f"{name}.toml")
    if not resource.is_file():
        raise ModelError(f"unknown model: {name}")
    return tomllib.loads(resource.read_text(encoding="utf-8"))


def _merge(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overrides.items():
        if key not in base:
            raise ModelError(f"unknown model threshold key: {key}")
        merged[key] = _merge(base[key], value) if isinstance(value, dict) else value
    return merged


def _build(data: dict[str, Any]) -> Model:
    derivation = data["derivation"]
    factors = (float(derivation["five"]), float(derivation["three"]), float(derivation["two"]))
    profiles = data["four_star"]["profiles"]
    system = data["four_star"]["system"]
    return Model(
        name=str(data["name"]),
        calibrated=bool(data["calibrated"]),
        risk_edges={key: _edges(value) for key, value in data["risk_categories"].items()},
        profile_scales={key: _profile_scales(values, factors) for key, values in profiles.items()},
        system_scales={key: derived_scale(float(value), factors) for key, value in system.items()},
        sub_characteristics={
            key: tuple(value) for key, value in data["sub_characteristics"].items()
        },
    )


def _edges(values: list[int]) -> tuple[int, int, int]:
    low, moderate, high = (int(value) for value in values)
    return (low, moderate, high)


def _profile_scales(
    values: list[float], factors: tuple[float, float, float]
) -> tuple[Scale, Scale, Scale]:
    moderate, high, very_high = (derived_scale(float(value), factors) for value in values)
    return (moderate, high, very_high)
