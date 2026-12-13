"""Bounded exact arithmetic on accepted v1 rational representation.

These helpers do not evaluate a statistical method, certify an enclosure, or
admit evidence. In particular, arithmetic exactness is not result assurance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fractions import Fraction
from math import gcd

from agent_assure.schema.v1_base import MAX_V1_RATIONAL_DIGITS, V1ExactRational

NUMERIC_RESOLUTION_INSUFFICIENT = "NUMERIC_RESOLUTION_INSUFFICIENT"
MAX_NUMERIC_OPERATIONS = 10_000_000
_SIGNED_INTEGER = re.compile(r"(?:0|-?[1-9][0-9]*)")
_POSITIVE_INTEGER = re.compile(r"[1-9][0-9]*")


class NumericResolutionInsufficient(ValueError):
    """The exact arithmetic requested cannot fit the explicit utility limits."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"{NUMERIC_RESOLUTION_INSUFFICIENT}: {detail}")


def _require_digits(maximum_digits: int) -> None:
    if type(maximum_digits) is not int or not 1 <= maximum_digits <= MAX_V1_RATIONAL_DIGITS:
        raise ValueError("invalid exact-number digit limit")


def _require_integer_text(value: object, *, positive: bool = False, maximum_digits: int) -> str:
    pattern = _POSITIVE_INTEGER if positive else _SIGNED_INTEGER
    if (
        type(value) is not str
        or len(value) > MAX_V1_RATIONAL_DIGITS + (0 if positive else 1)
        or len(value.removeprefix("-")) > MAX_V1_RATIONAL_DIGITS
        or pattern.fullmatch(value) is None
    ):
        raise ValueError("not a bounded canonical integer-text value")
    if len(value.removeprefix("-")) > maximum_digits:
        raise NumericResolutionInsufficient("selected integer-text digit limit exceeded")
    return value


def as_fraction(value: object, *, maximum_digits: int) -> Fraction:
    """Read exact accepted-D rational data without numeric coercion.

    Check requested lexical bounds before the accepted DTO's own gcd arithmetic.
    """
    _require_digits(maximum_digits)
    numerator: object
    denominator: object
    if type(value) is V1ExactRational:
        numerator, denominator = value.numerator, value.denominator
    elif type(value) is dict:
        numerator, denominator = value.get("numerator"), value.get("denominator")
    else:
        raise ValueError("expected an exact v1 rational value")
    _require_integer_text(numerator, maximum_digits=maximum_digits)
    _require_integer_text(denominator, positive=True, maximum_digits=maximum_digits)
    checked = V1ExactRational.model_validate(value)
    return Fraction(int(checked.numerator), int(checked.denominator))


def _check_integer(value: int, exclusive_limit: int) -> None:
    # An already allocated oversize Fraction supplied by a caller is rejected
    # before integer-to-decimal conversion or copying its absolute magnitude.
    if value.bit_length() > exclusive_limit.bit_length() or not (
        -exclusive_limit < value < exclusive_limit
    ):
        raise NumericResolutionInsufficient("integer digit limit exceeded")


def from_fraction(value: Fraction, *, maximum_digits: int) -> V1ExactRational:
    """Represent a bounded exact Fraction using the existing accepted DTO."""
    _require_digits(maximum_digits)
    if type(value) is not Fraction:
        raise ValueError("expected exactly fractions.Fraction")
    exclusive_limit = 10**maximum_digits
    _check_integer(value.numerator, exclusive_limit)
    _check_integer(value.denominator, exclusive_limit)
    return V1ExactRational.model_validate(
        {
            "representation": "rational",
            "numerator": str(value.numerator),
            "denominator": str(value.denominator),
        }
    )


def decimal_pair_to_rational(
    coefficient: str,
    exponent: str,
    *,
    maximum_digits: int,
    maximum_abs_exponent: int,
) -> V1ExactRational:
    """Convert internal exact coefficient*10**exponent to the D rational form.

    This is not a persisted decimal profile. Component spellings are canonical;
    redundant scale (including zero at any bounded exponent) is normalized.
    The normalized exponent and any allocated integer must fit the stated caps.
    """
    _require_digits(maximum_digits)
    if type(maximum_abs_exponent) is not int or not 0 <= maximum_abs_exponent <= 1024:
        raise ValueError("invalid exact-decimal exponent limit")
    raw_coefficient = _require_integer_text(coefficient, maximum_digits=maximum_digits)
    raw_exponent = _require_integer_text(exponent, maximum_digits=4)
    power = int(raw_exponent)
    if abs(power) > maximum_abs_exponent:
        raise NumericResolutionInsufficient("decimal exponent limit exceeded")
    if raw_coefficient == "0":
        return from_fraction(Fraction(0), maximum_digits=maximum_digits)
    stripped = raw_coefficient.rstrip("0")
    power += len(raw_coefficient) - len(stripped)
    if abs(power) > maximum_abs_exponent:
        raise NumericResolutionInsufficient("normalized decimal exponent limit exceeded")
    if power >= 0:
        if len(stripped.removeprefix("-")) + power > maximum_digits:
            raise NumericResolutionInsufficient("decimal numerator would exceed digit limit")
        fraction = Fraction(int(stripped) * 10**power)
    else:
        # Bound the unreduced denominator before allocation, not only the
        # reduced answer. Refuse rather than silently increase the budget.
        if -power >= maximum_digits:
            raise NumericResolutionInsufficient("decimal denominator would exceed digit limit")
        fraction = Fraction(int(stripped), 10 ** (-power))
    return from_fraction(fraction, maximum_digits=maximum_digits)


@dataclass(frozen=True, slots=True)
class ArithmeticEnclosure:
    """Conservative arithmetic endpoints only; not an asserted result/certificate."""

    lower: V1ExactRational
    upper: V1ExactRational
    quantum: V1ExactRational
    operations: int


class _Arithmetic:
    """Count explicit integer arithmetic primitives, not CPU instructions.

    Operands/intermediate results are bounded before any multiplication.
    Only the selected rounding/comparison gcd, division, multiplication and
    sign/ordering primitives are charged. DTO validation, parsing, Python's
    internal arithmetic work and budget checking itself are not counted as
    additional primitives. This is not a statistical method work certificate.
    """

    def __init__(self, maximum_digits: int, maximum_operations: int) -> None:
        _require_digits(maximum_digits)
        if (
            type(maximum_operations) is not int
            or not 1 <= maximum_operations <= MAX_NUMERIC_OPERATIONS
        ):
            raise ValueError("invalid exact arithmetic operation limit")
        self.maximum_digits = maximum_digits
        self.maximum_operations = maximum_operations
        self.exclusive_limit = 10**maximum_digits
        self.operations = 0

    def charge(self, units: int = 1) -> None:
        if self.operations + units > self.maximum_operations:
            raise NumericResolutionInsufficient("arithmetic operation limit exceeded")
        self.operations += units

    def multiply(self, left: int, right: int) -> int:
        self.charge()
        _check_integer(left, self.exclusive_limit)
        _check_integer(right, self.exclusive_limit)
        if left and abs(right) > (self.exclusive_limit - 1) // abs(left):
            raise NumericResolutionInsufficient("intermediate product would exceed digit limit")
        return left * right

    def compare(self, left: Fraction, right: Fraction) -> bool:
        """Exact <= via cross-cancellation without an oversize product."""
        self.charge()
        if left.numerator < 0 <= right.numerator:
            return True
        if right.numerator < 0 <= left.numerator:
            return False
        self.charge(2)
        common_denominator = gcd(left.denominator, right.denominator)
        common_numerator = gcd(abs(left.numerator), abs(right.numerator)) or 1
        self.charge(4)
        left_reduced = left.numerator // common_numerator
        right_reduced = right.numerator // common_numerator
        right_factor = right.denominator // common_denominator
        left_factor = left.denominator // common_denominator
        left_product = self.multiply(left_reduced, right_factor)
        right_product = self.multiply(right_reduced, left_factor)
        return left_product <= right_product

    def quotient(self, value: Fraction, quantum: Fraction, *, ceiling: bool) -> int:
        self.charge(2)
        common_numerator = gcd(abs(value.numerator), quantum.numerator)
        common_denominator = gcd(value.denominator, quantum.denominator)
        self.charge(4)
        numerator_factor = value.numerator // common_numerator
        quantum_numerator = quantum.numerator // common_numerator
        denominator_factor = value.denominator // common_denominator
        quantum_denominator = quantum.denominator // common_denominator
        numerator = self.multiply(numerator_factor, quantum_denominator)
        denominator = self.multiply(denominator_factor, quantum_numerator)
        self.charge()
        return -((-numerator) // denominator) if ceiling else numerator // denominator

    def scale(self, quantum: Fraction, count: int) -> V1ExactRational:
        self.charge()
        common = gcd(abs(count), quantum.denominator)
        self.charge(2)
        numerator_factor = count // common
        denominator = quantum.denominator // common
        numerator = self.multiply(quantum.numerator, numerator_factor)
        return from_fraction(Fraction(numerator, denominator), maximum_digits=self.maximum_digits)


def outward_enclosure(
    lower: object,
    upper: object,
    quantum: object,
    *,
    maximum_digits: int,
    maximum_operations: int,
) -> ArithmeticEnclosure:
    """Compute q*floor(L/q), q*ceil(U/q), conservatively and exactly.

    A cap breach refuses output; it does not claim a crossing or result.
    This utility does not generate an enclosure certificate.
    """
    arithmetic = _Arithmetic(maximum_digits, maximum_operations)
    lower_value = as_fraction(lower, maximum_digits=maximum_digits)
    upper_value = as_fraction(upper, maximum_digits=maximum_digits)
    quantum_value = as_fraction(quantum, maximum_digits=maximum_digits)
    if quantum_value.numerator <= 0:
        raise ValueError("outward enclosure requires positive quantum")
    if not arithmetic.compare(lower_value, upper_value):
        raise ValueError("outward enclosure requires ordered endpoints")
    lower_count = arithmetic.quotient(lower_value, quantum_value, ceiling=False)
    upper_count = arithmetic.quotient(upper_value, quantum_value, ceiling=True)
    return ArithmeticEnclosure(
        lower=arithmetic.scale(quantum_value, lower_count),
        upper=arithmetic.scale(quantum_value, upper_count),
        quantum=from_fraction(quantum_value, maximum_digits=maximum_digits),
        operations=arithmetic.operations,
    )
