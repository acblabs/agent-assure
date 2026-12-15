"""Strict threshold comparisons over canonical v1 numeric result bytes."""

from __future__ import annotations

from typing import Literal, TypeAlias

from agent_assure.canonical.v1_numbers import as_fraction
from agent_assure.schema.v1_statistics import StatisticalWorkProfile
from agent_assure.statistics.v1_number_serialization import read_numeric_result

IntervalRelation: TypeAlias = Literal["strictly_above", "strictly_below", "inconclusive"]


def compare_serialized_interval(
    original: bytes, *, threshold: object, expected_profile: StatisticalWorkProfile
) -> IntervalRelation:
    """Locate an asserted interval relative to an explicit exact threshold.

    Incomplete work and intervals that contain the threshold are inconclusive.
    Comparisons are exact on the profile-bounded rational components. The
    relation describes the asserted endpoints. Assurance of the method and
    enclosure requires separate evidence.
    """
    result = read_numeric_result(original, expected_profile=expected_profile).result
    limit = expected_profile.maximum_digits
    boundary = as_fraction(threshold, maximum_digits=limit)
    if result.work_status != "completed":
        return "inconclusive"
    if as_fraction(result.lower, maximum_digits=limit) > boundary:
        return "strictly_above"
    if as_fraction(result.upper, maximum_digits=limit) < boundary:
        return "strictly_below"
    return "inconclusive"
