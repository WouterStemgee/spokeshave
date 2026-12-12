"""Rating scale and interpolation (SPEC §9.6.1)."""

from __future__ import annotations

import enum
import math
from dataclasses import dataclass
from itertools import pairwise

BEST = 5.5
WORST = 0.5
PERCENT = 100.0


class Risk(enum.IntEnum):
    """Risk category of a unit or module (SPEC §9.1.2)."""

    LOW = 0
    MODERATE = 1
    HIGH = 2
    VERY_HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


def risk_category(value: int, edges: tuple[int, int, int]) -> Risk:
    """Return the risk category for a metric value, given inclusive upper bounds."""
    for risk, edge in zip((Risk.LOW, Risk.MODERATE, Risk.HIGH), edges, strict=True):
        if value <= edge:
            return risk
    return Risk.VERY_HIGH


@dataclass(frozen=True)
class Scale:
    """Maxima for 5, 4, 3 and 2 stars of a "lower is better" value, and the value rating 0.5."""

    five: float
    four: float
    three: float
    two: float
    limit: float = PERCENT

    def points(self) -> list[tuple[float, float]]:
        maxima = (self.five, self.four, self.three, self.two)
        capped = [min(value, self.limit) for value in maxima]
        return [(0.0, BEST), *zip(capped, (4.5, 3.5, 2.5, 1.5), strict=True), (self.limit, WORST)]


def derived_scale(
    four: float, factors: tuple[float, float, float], limit: float = PERCENT
) -> Scale:
    """Derive the full scale from a 4-star maximum (SPEC §9.1.8)."""
    five, three, two = factors
    return Scale(four * five, four, four * three, four * two, limit)


def unbounded_scale(four: float, factors: tuple[float, float, float]) -> Scale:
    """A "lower is better" count: rating 0.5 at twice the 2-star maximum (SPEC §9.6.1)."""
    two = four * factors[2]
    return Scale(four * factors[0], four, four * factors[1], two, 2 * two)


def rate_points(value: float, points: tuple[tuple[float, float], ...]) -> float:
    """Rate a value by linear interpolation between explicit (value, rating) points, in
    increasing order of value; beyond the first and last point the rating is theirs."""
    if value <= points[0][0]:
        return points[0][1]
    for (x0, r0), (x1, r1) in pairwise(points):
        if value <= x1:
            return r0 + (r1 - r0) * (value - x0) / (x1 - x0)
    return points[-1][1]


def rate_higher(value: float, four: float) -> float:
    """Rate a "higher is better" unbounded value from its 4-star minimum (SPEC §9.6.1)."""
    five, three, two = 2 * four, four / 1.5, four / 2.25
    points = [(0.0, WORST), (two, 1.5), (three, 2.5), (four, 3.5), (five, 4.5), (2 * five, BEST)]
    for (x0, r0), (x1, r1) in pairwise(points):
        if value <= x1:
            return r0 + (r1 - r0) * (max(value, x0) - x0) / (x1 - x0)
    return BEST


def rate(value: float, scale: Scale) -> float:
    """Rate a "lower is better" value by linear interpolation between the scale's points."""
    for (x0, r0), (x1, r1) in pairwise(scale.points()):
        if value <= x1:
            return r0 if x1 == x0 else r0 + (r1 - r0) * (max(value, x0) - x0) / (x1 - x0)
    return WORST


def stars(rating: float) -> int:
    """Return the star level: the rating rounded half up, clamped to 1-5."""
    return max(1, min(5, math.floor(rating + 0.5)))


def display(rating: float) -> str:
    """Format a rating truncated to one decimal."""
    return f"{math.floor(rating * 10 + 1e-9) / 10:.1f}"


def geometric_mean(values: list[float]) -> float | None:
    """Return the geometric mean of positive values, or ``None`` when there are none."""
    if not values:
        return None
    return math.exp(sum(math.log(value) for value in values) / len(values))


def mean(values: list[float]) -> float | None:
    """Return the arithmetic mean, or ``None`` when there are no values."""
    return sum(values) / len(values) if values else None
