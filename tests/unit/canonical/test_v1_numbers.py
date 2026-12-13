"""Independent exact-number and outward-rounded arithmetic oracles."""

from __future__ import annotations

import itertools
import json
from fractions import Fraction
from math import ceil, floor
from pathlib import Path
from typing import Any

import pytest

from agent_assure.canonical.v1_numbers import (
    MAX_NUMERIC_OPERATIONS,
    NumericResolutionInsufficient,
    as_fraction,
    decimal_pair_to_rational,
    from_fraction,
    outward_enclosure,
)
from agent_assure.schema.v1_base import MAX_V1_RATIONAL_DIGITS, V1ExactRational

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures/v1/numeric/NUM-01A-vectors.json").read_bytes()
)
DIGITS = MAX_V1_RATIONAL_DIGITS


def _raw(numerator: object, denominator: object) -> dict[str, object]:
    return {"representation": "rational", "numerator": numerator, "denominator": denominator}


def _wire(value: Fraction, *, digits: int = DIGITS) -> V1ExactRational:
    return from_fraction(value, maximum_digits=digits)


@pytest.mark.parametrize(("numerator", "denominator"), VECTORS["accepted_rational_roundtrips"])
def test_accepted_rational_roundtrip(numerator: str, denominator: str) -> None:
    expected = Fraction(int(numerator), int(denominator))
    raw = _raw(numerator, denominator)
    assert as_fraction(raw, maximum_digits=DIGITS) == expected
    wire = from_fraction(expected, maximum_digits=DIGITS)
    assert wire.model_dump(mode="json") == raw
    assert as_fraction(wire, maximum_digits=DIGITS) == expected


@pytest.mark.parametrize(("numerator", "denominator"), VECTORS["rejected_rational_pairs"])
def test_rejected_rational_pairs(numerator: object, denominator: object) -> None:
    with pytest.raises(ValueError):
        as_fraction(_raw(numerator, denominator), maximum_digits=DIGITS)


@pytest.mark.parametrize("maximum_digits", [0, 1025, True, -1])
def test_invalid_explicit_digit_limits(maximum_digits: int) -> None:
    with pytest.raises(ValueError, match="digit limit"):
        as_fraction(_raw("1", "1"), maximum_digits=maximum_digits)
    with pytest.raises(ValueError, match="digit limit"):
        from_fraction(Fraction(1), maximum_digits=maximum_digits)


def test_input_exact_type_no_coercion_or_unvalidated_model() -> None:
    for value in (Fraction(1), True, 1, 1.0, ["1", "1"]):
        with pytest.raises(ValueError):
            as_fraction(value, maximum_digits=DIGITS)
    with pytest.raises(ValueError):
        as_fraction({**_raw("1", "1"), "representation": "other"}, maximum_digits=DIGITS)
    with pytest.raises(ValueError):
        as_fraction({**_raw("1", "1"), "extra": "field"}, maximum_digits=DIGITS)
    invalid = V1ExactRational.model_construct(
        representation="rational", numerator="2", denominator="4"
    )
    with pytest.raises(ValueError):
        as_fraction(invalid, maximum_digits=DIGITS)
    with pytest.raises(ValueError, match="expected exactly fractions.Fraction"):
        from_fraction(1, maximum_digits=10)  # type: ignore[arg-type]
    with pytest.raises(NumericResolutionInsufficient, match="selected integer-text digit limit"):
        as_fraction(_raw("100", "1"), maximum_digits=2)
    with pytest.raises(NumericResolutionInsufficient, match="selected integer-text digit limit"):
        as_fraction(_raw("1", "100"), maximum_digits=2)
    with pytest.raises(ValueError) as invalid:
        as_fraction(_raw("000", "1"), maximum_digits=2)
    assert not isinstance(invalid.value, NumericResolutionInsufficient)


@pytest.mark.parametrize(
    "value",
    [Fraction(10**1024), Fraction(-(10**1024)), Fraction(1, 10**5000)],
)
def test_fraction_oversize_rejected_before_decimal_conversion(value: Fraction) -> None:
    with pytest.raises(NumericResolutionInsufficient, match="integer digit limit"):
        from_fraction(value, maximum_digits=DIGITS)


@pytest.mark.parametrize(
    ("coefficient", "exponent", "expected"),
    [
        ("1200", "-2", Fraction(12)),
        ("-1200", "-3", Fraction(-6, 5)),
        ("100", "0", Fraction(100)),
        ("0", "9", Fraction(0)),
        ("1", "-90", Fraction(1, 10**90)),
        ("-3", "2", Fraction(-300)),
        ("7", "0", Fraction(7)),
    ],
)
def test_decimal_pair_exact_conversion(coefficient: str, exponent: str, expected: Fraction) -> None:
    result = decimal_pair_to_rational(
        coefficient, exponent, maximum_digits=DIGITS, maximum_abs_exponent=1024
    )
    assert result.model_dump(mode="json") == _wire(expected).model_dump(mode="json")


@pytest.mark.parametrize(
    ("coefficient", "exponent"),
    [
        ("-0", "1"),
        ("+1", "0"),
        ("01", "0"),
        ("1.5", "0"),
        ("1", "-0"),
        ("1", "+1"),
        ("1", "01"),
        ("1", "1.0"),
        (True, "1"),
        ("1", 1),
        ("1", "99999"),
    ],
)
def test_decimal_pair_noncanonical_components(coefficient: Any, exponent: Any) -> None:
    with pytest.raises(ValueError):
        decimal_pair_to_rational(
            coefficient, exponent, maximum_digits=DIGITS, maximum_abs_exponent=1024
        )


@pytest.mark.parametrize("exponent_limit", [-1, 1025, True])
def test_decimal_exponent_limit_must_be_explicit_valid_integer(exponent_limit: int) -> None:
    with pytest.raises(ValueError, match="exponent limit"):
        decimal_pair_to_rational("1", "0", maximum_digits=10, maximum_abs_exponent=exponent_limit)


@pytest.mark.parametrize(
    ("coefficient", "exponent", "digits", "exponent_limit", "expected"),
    [
        ("1", "101", 200, 100, "decimal exponent limit"),
        ("10", "10", 20, 10, "normalized decimal exponent limit"),
        ("99", "1", 2, 10, "decimal numerator"),
        ("1", "-2", 2, 10, "decimal denominator"),
    ],
)
def test_decimal_bounds_before_power_allocation(
    coefficient: str, exponent: str, digits: int, exponent_limit: int, expected: str
) -> None:
    with pytest.raises(NumericResolutionInsufficient, match=expected):
        decimal_pair_to_rational(
            coefficient, exponent, maximum_digits=digits, maximum_abs_exponent=exponent_limit
        )


def _rounded(
    lower: Fraction,
    upper: Fraction,
    quantum: Fraction,
    *,
    digits: int = DIGITS,
    operations: int = 100,
) -> tuple[Fraction, Fraction]:
    result = outward_enclosure(
        _wire(lower, digits=digits),
        _wire(upper, digits=digits),
        _wire(quantum, digits=digits),
        maximum_digits=digits,
        maximum_operations=operations,
    )
    assert result.operations <= operations
    assert as_fraction(result.quantum, maximum_digits=digits) == quantum
    return as_fraction(result.lower, maximum_digits=digits), as_fraction(
        result.upper, maximum_digits=digits
    )


def test_all_480_small_exact_intervals_against_independent_grid_oracle() -> None:
    grid = VECTORS["rounding_grid"]
    values = sorted(
        {
            Fraction(n, d)
            for n, d in itertools.product(grid["integer_numerators"], grid["positive_denominators"])
        }
    )
    count = 0
    for lower, upper in itertools.combinations_with_replacement(values, 2):
        for n, d in grid["quantums"]:
            quantum = Fraction(n, d)
            first, last = _rounded(lower, upper, quantum)
            # Independent arithmetic oracle: stdlib floor and ceil directly.
            assert (first, last) == (
                quantum * floor(lower / quantum),
                quantum * ceil(upper / quantum),
            )
            assert first <= lower <= upper <= last
            assert 0 <= lower - first < quantum and 0 <= last - upper < quantum
            assert (first / quantum).denominator == (last / quantum).denominator == 1
            assert _rounded(first, last, quantum) == (first, last)
            count += 1
    assert count == grid["expected_distinct_ordered_interval_quantum_checks"] == 480


def test_strict_lower_and_upper_margin_arithmetic_not_a_result_claim() -> None:
    vectors = VECTORS["strict_margin_examples"]
    gap = Fraction(1, 10 ** vectors["positive_gap_denominator_power"])
    coarse = Fraction(1, 10 ** vectors["coarse_quantum_denominator_power"])
    fine = Fraction(1, 10 ** vectors["fine_quantum_denominator_power"])
    threshold = Fraction(1)
    exact = threshold + gap
    coarse_lower, _ = _rounded(exact, exact, coarse)
    fine_lower, _ = _rounded(exact, exact, fine)
    assert (coarse_lower > threshold) is vectors["coarse_lower_strictly_exceeds"]
    assert (fine_lower > threshold) is vectors["fine_lower_strictly_exceeds"]
    alpha = Fraction(1, 20)
    _, coarse_upper = _rounded(alpha - gap, alpha - gap, coarse)
    _, fine_upper = _rounded(alpha - gap, alpha - gap, fine)
    assert (coarse_upper < alpha) is vectors["coarse_upper_strictly_below"]
    assert (fine_upper < alpha) is vectors["fine_upper_strictly_below"]
    equal_lower, equal_upper = _rounded(threshold, threshold, coarse)
    assert (equal_lower > threshold) is vectors["equal_margin_strict_result"]
    assert (equal_upper < threshold) is vectors["equal_margin_strict_result"]


def test_negative_point_rounding_and_exact_limits() -> None:
    point = Fraction(-1, 3)
    quantum = Fraction(1, 10)
    assert _rounded(point, point, quantum) == (Fraction(-2, 5), Fraction(-3, 10))
    result = outward_enclosure(
        _wire(point), _wire(point), _wire(quantum), maximum_digits=30, maximum_operations=100
    )
    # Exact same arithmetic work cannot silently proceed with a smaller budget.
    with pytest.raises(NumericResolutionInsufficient, match="operation limit"):
        outward_enclosure(
            _wire(point),
            _wire(point),
            _wire(quantum),
            maximum_digits=30,
            maximum_operations=result.operations - 1,
        )
    assert not hasattr(result, "assurance")
    assert not hasattr(result, "enclosure_certificate_digest")


@pytest.mark.parametrize(
    ("lower", "upper", "quantum", "message"),
    [
        (Fraction(2), Fraction(1), Fraction(1), "ordered endpoints"),
        (Fraction(1), Fraction(-1), Fraction(1), "ordered endpoints"),
        (Fraction(1), Fraction(2), Fraction(0), "positive quantum"),
        (Fraction(1), Fraction(2), Fraction(-1), "positive quantum"),
    ],
)
def test_invalid_enclosure_requests_fail_closed(
    lower: Fraction, upper: Fraction, quantum: Fraction, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _rounded(lower, upper, quantum)


@pytest.mark.parametrize("operations", (0, True, MAX_NUMERIC_OPERATIONS + 1))
def test_invalid_arithmetic_operation_limits(operations: int) -> None:
    with pytest.raises(ValueError, match="operation limit"):
        _rounded(Fraction(1), Fraction(1), Fraction(1), operations=operations)


def test_digit_cap_refuses_intermediate_and_output_overflow() -> None:
    with pytest.raises(NumericResolutionInsufficient, match="intermediate product"):
        _rounded(Fraction(98, 99), Fraction(99, 98), Fraction(1), digits=2)
    with pytest.raises(NumericResolutionInsufficient, match="intermediate product"):
        _rounded(Fraction(99), Fraction(99), Fraction(2), digits=2)
    # Cross-cancellation avoids a needless intermediate overflow for equal
    # denominators and a reciprocal quantum, staying within the declared cap.
    assert _rounded(Fraction(1, 99), Fraction(2, 99), Fraction(1, 99), digits=2) == (
        Fraction(1, 99),
        Fraction(2, 99),
    )
