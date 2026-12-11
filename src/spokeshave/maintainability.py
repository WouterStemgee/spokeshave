"""The maintainability model: risk profiles, ratings and sub-characteristics (SPEC §9.1)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from spokeshave.model import UNIT_PROPERTIES, Model
from spokeshave.rating import PERCENT, Risk, geometric_mean, mean, rate, risk_category
from spokeshave.units import Unit

METRIC_OF: dict[str, str] = {
    "unit_size": "loc",
    "unit_complexity": "mccabe",
    "unit_interfacing": "parameters",
}


def metric_value(unit: Unit, prop: str) -> int:
    """Return the metric of a unit for a unit property."""
    value: int = getattr(unit, METRIC_OF[prop])
    return value


@dataclass(frozen=True)
class LocatedUnit:
    """A unit with the file and language it belongs to."""

    path: str
    language: str
    unit: Unit


@dataclass(frozen=True)
class CodeVolume:
    """Production code to rate: its units and LOC and redundant LOC per language."""

    units: tuple[LocatedUnit, ...]
    loc_by_language: Mapping[str, int]
    redundant_by_language: Mapping[str, int] = field(default_factory=dict)

    @property
    def loc(self) -> int:
        return sum(self.loc_by_language.values())


@dataclass(frozen=True)
class Structure:
    """Fan-in and LOC of the modules in the dependency graph (SPEC §9.1.4)."""

    fan_in: Mapping[str, int]
    loc: Mapping[str, int]


@dataclass(frozen=True)
class PropertyResult:
    """A property's rating and, for risk-profile properties, its profile in % of LOC."""

    rating: float | None
    profile: dict[str, float] | None = None
    value: float | None = None


@dataclass(frozen=True)
class MaintainabilityRatings:
    """Property, sub-characteristic and overall ratings."""

    properties: dict[str, PropertyResult]
    sub_characteristics: dict[str, float | None]
    overall: float | None


def risk_profile(
    units: Iterable[LocatedUnit], prop: str, edges: tuple[int, int, int], loc: int
) -> dict[str, float]:
    """Percentage of LOC in units of each risk category (SPEC §9.1.2)."""
    totals: dict[Risk, int] = defaultdict(int)
    for located in units:
        totals[risk_category(metric_value(located.unit, prop), edges)] += located.unit.loc
    return {risk.label: _percent(totals[risk], loc) for risk in Risk if risk != Risk.LOW}


def _percent(part: float, whole: float) -> float:
    return PERCENT * part / whole if whole else 0.0


def rate_profile(profile: Mapping[str, float], model: Model, prop: str) -> float:
    """Rate a risk profile on its cumulative categories and take the minimum (SPEC §9.6.1)."""
    moderate, high, very_high = model.profile_scales[prop]
    cumulative = _cumulative(profile)
    return min(
        rate(value, scale)
        for value, scale in zip(cumulative, (moderate, high, very_high), strict=True)
    )


def _cumulative(profile: Mapping[str, float]) -> tuple[float, float, float]:
    very_high = profile["very_high"]
    high = profile["high"] + very_high
    return (profile["moderate"] + high, high, very_high)


def rate_volume(
    volume: CodeVolume,
    model: Model,
    structure: Structure | None = None,
    *,
    independence: float | None = None,
    entanglement: float | None = None,
) -> MaintainabilityRatings:
    """Rate production code (SPEC §9.1.1).

    Unit properties and duplication are rated per language and combined weighted by language LOC.
    Module coupling is rated over the modules in `structure`; component independence (% hidden
    LOC) and component entanglement (violation degree %) are system values. Properties without a
    value are `not measured` and left out.
    """
    properties = {prop: _rate_unit_property(volume, model, prop) for prop in UNIT_PROPERTIES}
    properties["duplication"] = _rate_duplication(volume, model)
    if structure is not None and any(structure.loc.values()):
        properties["module_coupling"] = rate_module_coupling(structure, model)
    if independence is not None:
        exposed = PERCENT - independence
        rating = rate(exposed, model.system_scales["component_exposure"])
        properties["component_independence"] = PropertyResult(rating, value=independence)
    if entanglement is not None:
        rating = rate(entanglement, model.system_scales["component_entanglement"])
        properties["component_entanglement"] = PropertyResult(rating, value=entanglement)
    return _aggregate(properties, model)


def rate_module_coupling(structure: Structure, model: Model) -> PropertyResult:
    """Rate the fan-in risk profile of modules, weighted by module LOC (SPEC §9.1.4)."""
    edges = model.risk_edges["module_coupling"]
    total = sum(structure.loc.values())
    totals: dict[Risk, int] = defaultdict(int)
    for path, loc in structure.loc.items():
        totals[risk_category(structure.fan_in.get(path, 0), edges)] += loc
    profile = {risk.label: _percent(totals[risk], total) for risk in Risk if risk != Risk.LOW}
    return PropertyResult(rate_profile(profile, model, "module_coupling"), profile)


def _rate_unit_property(volume: CodeVolume, model: Model, prop: str) -> PropertyResult:
    edges = model.risk_edges[prop]
    weighted = []
    for language, loc in volume.loc_by_language.items():
        units = [located for located in volume.units if located.language == language]
        weighted.append((rate_profile(risk_profile(units, prop, edges, loc), model, prop), loc))
    profile = risk_profile(volume.units, prop, edges, volume.loc)
    return PropertyResult(_weighted_mean(weighted), profile)


def _rate_duplication(volume: CodeVolume, model: Model) -> PropertyResult:
    scale = model.system_scales["duplication"]
    weighted = [
        (rate(_percent(volume.redundant_by_language.get(language, 0), loc), scale), loc)
        for language, loc in volume.loc_by_language.items()
    ]
    overall = _percent(sum(volume.redundant_by_language.values()), volume.loc)
    return PropertyResult(_weighted_mean(weighted), value=overall)


def _weighted_mean(pairs: list[tuple[float, int]]) -> float | None:
    total = sum(weight for _, weight in pairs)
    return sum(value * weight for value, weight in pairs) / total if total else None


def _aggregate(properties: dict[str, PropertyResult], model: Model) -> MaintainabilityRatings:
    ratings = {
        name: result.rating for name, result in properties.items() if result.rating is not None
    }
    subs = {
        name: mean([ratings[prop] for prop in members if prop in ratings])
        for name, members in model.sub_characteristics.items()
    }
    measured = [value for value in subs.values() if value is not None]
    return MaintainabilityRatings(properties, subs, geometric_mean(measured))
