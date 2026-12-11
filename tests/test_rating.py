"""Tests for the rating scale and interpolation (SPEC §9.6.1)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spokeshave.rating import (
    Risk,
    Scale,
    derived_scale,
    display,
    geometric_mean,
    rate,
    risk_category,
    stars,
)

SCALE = Scale(10.0, 20.0, 30.0, 40.0)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0.0, 5.5),
        (10.0, 4.5),
        (20.0, 3.5),
        (30.0, 2.5),
        (40.0, 1.5),
        (100.0, 0.5),
        (15.0, 4.0),
        (70.0, 1.0),
    ],
)
def test_interpolates_between_points(value: float, expected: float) -> None:
    assert rate(value, SCALE) == pytest.approx(expected)


def test_values_beyond_the_limit_rate_worst() -> None:
    assert rate(150.0, SCALE) == 0.5


def test_capped_point_gives_the_higher_rating_at_the_shared_point() -> None:
    capped = derived_scale(48.0, (0.5, 1.5, 2.25))  # 2 stars would be 108%, capped at 100%
    assert rate(100.0, capped) == pytest.approx(1.5)


def test_zero_maxima_rate_zero_as_best() -> None:
    zero = Scale(0.0, 0.0, 2.0, 5.0)
    assert rate(0.0, zero) == 5.5
    assert rate(1.0, zero) == pytest.approx(3.0)


@given(st.floats(min_value=0, max_value=100), st.floats(min_value=0, max_value=100))
def test_rating_never_improves_when_the_value_worsens(a: float, b: float) -> None:
    low, high = sorted((a, b))
    assert rate(low, SCALE) >= rate(high, SCALE)


@pytest.mark.parametrize(
    ("rating", "expected"), [(0.5, 1), (1.49, 1), (1.5, 2), (3.49, 3), (3.5, 4), (5.5, 5)]
)
def test_star_level_rounds_half_up(rating: float, expected: int) -> None:
    assert stars(rating) == expected


def test_display_truncates_to_one_decimal() -> None:
    assert display(3.49) == "3.4"
    assert display(2.0) == "2.0"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1, Risk.LOW),
        (15, Risk.LOW),
        (16, Risk.MODERATE),
        (30, Risk.MODERATE),
        (31, Risk.HIGH),
        (61, Risk.VERY_HIGH),
    ],
)
def test_risk_category_edges_are_inclusive(value: int, expected: Risk) -> None:
    assert risk_category(value, (15, 30, 60)) is expected


def test_geometric_mean() -> None:
    assert geometric_mean([2.0, 8.0]) == pytest.approx(4.0)
    assert geometric_mean([]) is None
