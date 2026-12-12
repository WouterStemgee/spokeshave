"""Quality model definitions loaded from versioned data files (SPEC §9, ADR 0006)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from spokeshave.rating import (
    PERCENT,
    Scale,
    derived_scale,
    rate,
    rate_higher,
    rate_points,
    unbounded_scale,
)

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
    architecture_limits: dict[str, tuple[float, str]] = field(default_factory=dict)
    # Explicit (value, rating) points of properties rated with kind "points" (SPEC §9.2.4).
    architecture_points: dict[str, tuple[tuple[float, float], ...]] = field(default_factory=dict)
    architecture_sub_characteristics: dict[str, tuple[str, ...]] = field(default_factory=dict)
    derivation: tuple[float, float, float] = (0.5, 1.5, 2.25)

    @property
    def label(self) -> str:
        return self.name if self.calibrated else f"{self.name} (uncalibrated)"

    def rate_architecture(self, prop: str, value: float) -> float:
        """Rate an architecture property value (SPEC §9.2.4, §9.6.1)."""
        four, kind = self.architecture_limits[prop]
        if kind == "points":
            return rate_points(value, self.architecture_points[prop])
        if kind == "higher-unbounded":
            return rate_higher(value, four)
        if kind == "lower-count":
            return rate(value, unbounded_scale(four, self.derivation))
        if kind == "higher-percent":
            return rate(PERCENT - value, derived_scale(PERCENT - four, self.derivation))
        return rate(value, derived_scale(four, self.derivation))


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
        architecture_limits={
            key: (float(value["limit"]), _kind(str(value["kind"])))
            for key, value in data["architecture"]["four_star"].items()
        },
        architecture_points={
            key: tuple((float(x), float(rating)) for x, rating in value["points"])
            for key, value in data["architecture"]["four_star"].items()
            if value["kind"] == "points"
        },
        architecture_sub_characteristics={
            key: tuple(value) for key, value in data["architecture"]["sub_characteristics"].items()
        },
        derivation=factors,
    )


_KINDS = ("lower-count", "lower-percent", "higher-percent", "higher-unbounded", "points")


def _kind(kind: str) -> str:
    if kind not in _KINDS:
        raise ValueError(f"unknown rating kind {kind!r}")
    return kind


def _edges(values: list[int]) -> tuple[int, int, int]:
    low, moderate, high = (int(value) for value in values)
    return (low, moderate, high)


def _profile_scales(
    values: list[float], factors: tuple[float, float, float]
) -> tuple[Scale, Scale, Scale]:
    moderate, high, very_high = (derived_scale(float(value), factors) for value in values)
    return (moderate, high, very_high)
