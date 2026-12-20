"""Summary statistics over a sequence of numbers.

Written out rather than imported from numpy so the package stays dependency
free, and so the empty and single-element cases are explicit: a flow with one
packet has no inter-arrival times at all, and that must not raise.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Summary:
    """Descriptive statistics for one measurement series."""

    count: int
    total: float
    minimum: float
    maximum: float
    mean: float
    std: float
    variance: float

    def as_dict(self, prefix: str) -> dict[str, float]:
        """Flatten to ``{prefix}_mean`` style keys for feature vectors."""
        return {
            f"{prefix}_count": float(self.count),
            f"{prefix}_total": self.total,
            f"{prefix}_min": self.minimum,
            f"{prefix}_max": self.maximum,
            f"{prefix}_mean": self.mean,
            f"{prefix}_std": self.std,
            f"{prefix}_var": self.variance,
        }


EMPTY = Summary(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)


def summarize(values: Sequence[float]) -> Summary:
    """Summarise ``values``; an empty series yields all zeros.

    Variance uses the population denominator because a flow is the whole
    population of its own packets, not a sample drawn from something larger.
    """
    count = len(values)
    if count == 0:
        return EMPTY

    total = float(sum(values))
    mean = total / count
    variance = sum((value - mean) ** 2 for value in values) / count
    return Summary(
        count=count,
        total=total,
        minimum=float(min(values)),
        maximum=float(max(values)),
        mean=mean,
        std=math.sqrt(variance),
        variance=variance,
    )


def percentile(values: Sequence[float], fraction: float) -> float:
    """Linear-interpolated percentile; ``fraction`` in ``[0, 1]``."""
    if not 0.0 <= fraction <= 1.0:
        raise ValueError(f"fraction must be in [0, 1], got {fraction}")
    if not values:
        return 0.0

    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])

    position = fraction * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    weight = position - lower
    return float(ordered[lower] * (1 - weight) + ordered[upper] * weight)


def deltas(timestamps: Sequence[float]) -> list[float]:
    """Gaps between consecutive timestamps; ``n`` packets give ``n-1`` gaps."""
    return [b - a for a, b in zip(timestamps, timestamps[1:])]
