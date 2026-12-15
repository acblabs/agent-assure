"""Consumer reference for strict decisions over exact and enclosed v1 numbers."""

from __future__ import annotations

import json
from fractions import Fraction
from itertools import combinations_with_replacement, product
from math import ceil, floor
from pathlib import Path

import pytest

from agent_assure.canonical.v1_decision_serialization import compare_serialized_interval
from agent_assure.canonical.v1_numbers import (
    NumericResolutionInsufficient,
    from_fraction,
    outward_enclosure,
)
from agent_assure.schema.v1_base import V1ExactRational
from agent_assure.schema.v1_statistics import StatisticalNumericResult, StatisticalWorkProfile
from agent_assure.statistics.v1_number_serialization import serialize_numeric_result

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/v1/numeric/num-02/threshold-cases.json"
CASES: list[dict[str, str]] = json.loads(FIXTURE.read_bytes())


def _reference_relation(lower: Fraction, upper: Fraction, threshold: Fraction) -> str:
    signs = []
    for bound in (lower, upper):
        difference = (
            bound.numerator * threshold.denominator - threshold.numerator * bound.denominator
        )
        signs.append((difference > 0) - (difference < 0))
    lower_sign, upper_sign = signs
    return {
        (-1, -1): "strictly_below",
        (1, 1): "strictly_above",
    }.get((lower_sign, upper_sign), "inconclusive")


def _reference_enclosure(
    lower: Fraction, upper: Fraction, quantum: Fraction
) -> tuple[Fraction, Fraction]:
    return floor(lower / quantum) * quantum, ceil(upper / quantum) * quantum


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_exact_reference_matches_frozen_consumer_cases(case: dict[str, str]) -> None:
    lower = Fraction(case["lower"])
    upper = Fraction(case["upper"])
    threshold = Fraction(case["threshold"])
    quantum = Fraction(case["quantum"])

    assert _reference_relation(lower, upper, threshold) == case["exact"]
    enclosed_lower, enclosed_upper = _reference_enclosure(lower, upper, quantum)
    assert enclosed_lower <= lower <= upper <= enclosed_upper
    assert _reference_relation(enclosed_lower, enclosed_upper, threshold) == case["enclosed"]
    assert case["enclosed"] in {case["exact"], "inconclusive"}


DIGEST = "sha256:" + "ab" * 32
SYNTHETIC_CERTIFICATE_DIGEST = "sha256:" + "cd" * 32
PROFILE = StatisticalWorkProfile(
    work_profile_digest=DIGEST,
    arithmetic_profile_digest=DIGEST,
    maximum_digits=64,
    maximum_operations=100,
    maximum_precision_bits=256,
    maximum_wall_seconds=5,
    maximum_memory_bytes=1048576,
)


def _wire(value: Fraction) -> V1ExactRational:
    return from_fraction(value, maximum_digits=PROFILE.maximum_digits)


def _result_bytes(
    lower: V1ExactRational,
    upper: V1ExactRational,
    *,
    work_status: str = "completed",
) -> bytes:
    payload = StatisticalNumericResult.model_validate(
        {
            "assurance": "exact" if lower == upper else "certified_enclosure",
            "lower": lower,
            "upper": upper,
            "algorithm_id": "synthetic-threshold-cases/v1",
            "algorithm_version_digest": DIGEST,
            "source_digest": DIGEST,
            "protocol_digest": DIGEST,
            "arithmetic_profile_digest": DIGEST,
            "precision_bits": 128,
            "rounding_policy_digest": DIGEST,
            "work_profile_digest": DIGEST,
            "work_status": work_status,
            "platform_dependency_profile_digest": DIGEST,
            "randomization_identity_digest": None,
            "enclosure_certificate_digest": None
            if lower == upper
            else SYNTHETIC_CERTIFICATE_DIGEST,
        }
    )
    return serialize_numeric_result(payload, expected_profile=PROFILE)


def _persisted_endpoints(raw: bytes) -> tuple[Fraction, Fraction]:
    value = json.loads(raw)
    return (
        Fraction(int(value["lower"]["numerator"]), int(value["lower"]["denominator"])),
        Fraction(int(value["upper"]["numerator"]), int(value["upper"]["denominator"])),
    )


def _assert_conservative_readback(
    lower: Fraction, upper: Fraction, threshold: Fraction, quantum: Fraction
) -> tuple[str, str]:
    input_lower, input_upper = _wire(lower), _wire(upper)
    original = _result_bytes(input_lower, input_upper)
    assert _persisted_endpoints(original) == (lower, upper)
    expected = _reference_relation(lower, upper, threshold)
    assert (
        compare_serialized_interval(original, threshold=_wire(threshold), expected_profile=PROFILE)
        == expected
    )

    enclosure = outward_enclosure(
        input_lower,
        input_upper,
        _wire(quantum),
        maximum_digits=PROFILE.maximum_digits,
        maximum_operations=PROFILE.maximum_operations,
    )
    # Check enclosure against the exact inputs independently of the synthetic certificate digest.
    serialized = _result_bytes(enclosure.lower, enclosure.upper)
    persisted_lower, persisted_upper = _persisted_endpoints(serialized)
    assert (persisted_lower, persisted_upper) == _reference_enclosure(lower, upper, quantum)
    assert persisted_lower <= lower <= upper <= persisted_upper
    enclosed = _reference_relation(persisted_lower, persisted_upper, threshold)
    assert (
        compare_serialized_interval(
            serialized, threshold=_wire(threshold), expected_profile=PROFILE
        )
        == enclosed
    )
    assert enclosed in {expected, "inconclusive"}
    return expected, enclosed


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_serialized_intervals_match_consumer_cases(case: dict[str, str]) -> None:
    assert _assert_conservative_readback(
        Fraction(case["lower"]),
        Fraction(case["upper"]),
        Fraction(case["threshold"]),
        Fraction(case["quantum"]),
    ) == (case["exact"], case["enclosed"])


@pytest.mark.parametrize("threshold", [Fraction(-1, 3), Fraction(0), Fraction(2, 7)])
def test_outward_serialization_preserves_conservative_decisions_on_a_grid(
    threshold: Fraction,
) -> None:
    values = [
        Fraction(-1),
        Fraction(-1, 3),
        Fraction(-1, 7),
        Fraction(0),
        Fraction(1, 7),
        Fraction(1, 3),
        Fraction(1),
    ]
    for (lower, upper), quantum in product(
        combinations_with_replacement(values, 2), [Fraction(1, 2), Fraction(1, 7), Fraction(2, 9)]
    ):
        _assert_conservative_readback(lower, upper, threshold, quantum)


@pytest.mark.parametrize("work_status", ["NUMERIC_RESOLUTION_INSUFFICIENT", "resource_exhausted"])
@pytest.mark.parametrize(("lower", "upper"), [(-2, -1), (1, 2), (2, 2)])
def test_incomplete_results_cannot_supply_a_strict_relation(
    work_status: str, lower: int, upper: int
) -> None:
    raw = _result_bytes(_wire(Fraction(lower)), _wire(Fraction(upper)), work_status=work_status)
    assert (
        compare_serialized_interval(raw, threshold=_wire(Fraction(0)), expected_profile=PROFILE)
        == "inconclusive"
    )


def test_readback_requires_canonical_bytes_and_a_bounded_exact_threshold() -> None:
    raw = _result_bytes(_wire(Fraction(1)), _wire(Fraction(1)))
    with pytest.raises(ValueError, match="exact canonical JSON"):
        compare_serialized_interval(
            raw + b"\n", threshold=_wire(Fraction(1)), expected_profile=PROFILE
        )
    with pytest.raises(ValueError, match="expected an exact v1 rational"):
        compare_serialized_interval(raw, threshold=1.0, expected_profile=PROFILE)
    large = from_fraction(Fraction(10**PROFILE.maximum_digits), maximum_digits=128)
    with pytest.raises(NumericResolutionInsufficient, match="selected integer-text digit limit"):
        compare_serialized_interval(raw, threshold=large, expected_profile=PROFILE)
