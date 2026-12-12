"""Canonical serialization of the accepted nested statistical numeric value.

This preserves asserted provenance, assurance and unsuccessful work statuses.
It does not certify arithmetic results or authenticate the expected profile.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal, NoReturn

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1_numbers import as_fraction
from agent_assure.schema.base import RFC8785_SAFE_INTEGER_MAX
from agent_assure.schema.v1_statistics import StatisticalNumericResult, StatisticalWorkProfile

MAX_NUMERIC_RESULT_BYTES = 65_536


@dataclass(frozen=True, slots=True)
class NumericResultReadback:
    """Measured exact nested value; no semantic or authorization claim."""

    result: StatisticalNumericResult
    original_sha256: str
    original_bytes_count: int
    authorization_effect: Literal["none"] = field(default="none", init=False)


def _validate_profile(profile: StatisticalWorkProfile) -> StatisticalWorkProfile:
    if type(profile) is not StatisticalWorkProfile:
        raise ValueError("expected an explicit accepted statistical work profile")
    return StatisticalWorkProfile.model_validate(profile)


def _validate_numeric_result(
    value: object, expected_profile: StatisticalWorkProfile
) -> StatisticalNumericResult:
    profile = _validate_profile(expected_profile)
    lower: object
    upper: object
    if type(value) is StatisticalNumericResult:
        lower, upper = value.lower, value.upper
    elif type(value) is dict:
        lower, upper = value.get("lower"), value.get("upper")
    else:
        raise ValueError("expected accepted statistical numeric result data")
    # Enforce requested profile bounds before accepted-D rational arithmetic.
    as_fraction(lower, maximum_digits=profile.maximum_digits)
    as_fraction(upper, maximum_digits=profile.maximum_digits)
    # The frozen D DTO structurally compares the two already bounded rational
    # endpoints. Its cross-products may use up to twice the endpoint digit
    # length. That check is not an execution of the selected numeric method or
    # the selected rounding utility, and must not be presented as conforming
    # to a method-local intermediate digit or operation budget.
    checked = StatisticalNumericResult.model_validate(value)
    if checked.work_profile_digest != profile.work_profile_digest:
        raise ValueError("numeric result does not bind the expected work profile")
    if checked.arithmetic_profile_digest != profile.arithmetic_profile_digest:
        raise ValueError("numeric result does not bind the expected arithmetic profile")
    if checked.precision_bits > profile.maximum_precision_bits:
        raise ValueError("numeric result precision exceeds the expected work profile")
    return checked


def serialize_numeric_result(
    result: StatisticalNumericResult, *, expected_profile: StatisticalWorkProfile
) -> bytes:
    """Validate requested work bindings and emit exact accepted-D nested bytes.

    No profile or metadata is discovered or invented. Both exact and asserted
    enclosure representations, including incomplete work, can be preserved.
    """
    if type(result) is not StatisticalNumericResult:
        raise ValueError("serialize accepts an exact StatisticalNumericResult only")
    checked = _validate_numeric_result(result, expected_profile)
    encoded = canonical_bytes(checked.model_dump(mode="json"))
    if not encoded or len(encoded) > MAX_NUMERIC_RESULT_BYTES:
        raise ValueError("numeric result exceeds canonical byte limit")
    return encoded


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate numeric result JSON object key")
        result[key] = value
    return result


def _reject_non_integer(_: str) -> NoReturn:
    raise ValueError("numeric result JSON numbers must be exact integers")


def _bounded_integer(value: str) -> int:
    if len(value.lstrip("-")) > 16:
        raise ValueError("numeric result JSON integer exceeds safe integer domain")
    result = int(value)
    if not -RFC8785_SAFE_INTEGER_MAX <= result <= RFC8785_SAFE_INTEGER_MAX:
        raise ValueError("numeric result JSON integer exceeds safe integer domain")
    return result


def read_numeric_result(
    original: bytes, *, expected_profile: StatisticalWorkProfile
) -> NumericResultReadback:
    """Read exact original nested value and preserve all asserted fields.

    The expected profile must come from the caller's independent context;
    matching digests and structural bounds are not method admission.
    """
    if type(original) is not bytes or not 0 < len(original) <= MAX_NUMERIC_RESULT_BYTES:
        raise ValueError("numeric result original exceeds byte limit")
    try:
        payload = json.loads(
            original.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_int=_bounded_integer,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid or too deeply nested numeric result original") from exc
    checked = _validate_numeric_result(payload, expected_profile)
    if canonical_bytes(checked.model_dump(mode="json")) != original:
        raise ValueError("numeric result original is not exact canonical JSON")
    return NumericResultReadback(
        result=checked,
        original_sha256="sha256:" + hashlib.sha256(original).hexdigest(),
        original_bytes_count=len(original),
    )
