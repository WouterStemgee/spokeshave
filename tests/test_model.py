"""The shipped model must match the tables in SPEC §9.1.8."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

import pytest

from spokeshave.model import ModelError, load_model

# SPEC §9.1.8, columns for 5 / 4 / 3 / 2 stars, per cumulative category.
SPEC_TABLES = {
    "unit_size": [(24.0, 48.0, 72.0, 100), (12.1, 24.2, 36.3, 54.5), (4.6, 9.1, 13.7, 20.5)],
    "unit_complexity": [(10.4, 20.7, 31.1, 46.6), (3.8, 7.5, 11.3, 16.9), (0.6, 1.1, 1.7, 2.5)],
    "unit_interfacing": [(7.7, 15.4, 23.1, 34.7), (1.7, 3.4, 5.1, 7.7), (0.5, 0.9, 1.4, 2.0)],
    "module_coupling": [(4.9, 9.7, 14.6, 21.8), (2.7, 5.3, 8.0, 11.9), (0.9, 1.8, 2.7, 4.1)],
}
SPEC_SYSTEM = {
    "duplication": (2.9, 5.8, 8.7, 13.1),
    "component_entanglement": (2.5, 5.0, 7.5, 11.3),
}


def _shown(value: float) -> float:
    capped = min(value, 100.0)
    return float(Decimal(str(round(capped, 6))).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


@pytest.mark.parametrize("prop", sorted(SPEC_TABLES))
def test_profile_tables_match_the_spec(prop: str) -> None:
    model = load_model()
    for scale, expected in zip(model.profile_scales[prop], SPEC_TABLES[prop], strict=True):
        shown = tuple(_shown(value) for value in (scale.five, scale.four, scale.three, scale.two))
        assert shown == pytest.approx(expected)


@pytest.mark.parametrize("prop", sorted(SPEC_SYSTEM))
def test_system_tables_match_the_spec(prop: str) -> None:
    scale = load_model().system_scales[prop]
    shown = tuple(_shown(value) for value in (scale.five, scale.four, scale.three, scale.two))
    assert shown == pytest.approx(SPEC_SYSTEM[prop])


def test_component_independence_uses_the_exposed_share() -> None:
    scale = load_model().system_scales["component_exposure"]
    hidden = tuple(
        _shown(100 - value) for value in (scale.five, scale.four, scale.three, scale.two)
    )
    assert hidden == pytest.approx((97.3, 94.5, 91.8, 87.6))


def test_risk_categories_match_the_spec() -> None:
    edges = load_model().risk_edges
    assert edges == {
        "unit_size": (15, 30, 60),
        "unit_complexity": (5, 10, 25),
        "unit_interfacing": (2, 4, 6),
        "module_coupling": (10, 20, 50),
    }


def test_model_is_labelled_uncalibrated() -> None:
    assert load_model().label == "spokeshave-2026 (uncalibrated)"


def test_overrides_rename_the_model() -> None:
    model = load_model(overrides={"risk_categories": {"unit_size": [10, 20, 40]}})
    assert model.name == "custom"
    assert model.risk_edges["unit_size"] == (10, 20, 40)


def test_unknown_model_and_override_keys_fail() -> None:
    with pytest.raises(ModelError):
        load_model("spokeshave-1999")
    with pytest.raises(ModelError):
        load_model(overrides={"nonsense": 1})
