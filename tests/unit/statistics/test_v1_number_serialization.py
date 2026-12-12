"""Accepted-D numeric values retain exact data and explicit profile bindings."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1_numbers import (
    NumericResolutionInsufficient,
    from_fraction,
    outward_enclosure,
)
from agent_assure.schema.v1_statistics import StatisticalNumericResult, StatisticalWorkProfile
from agent_assure.statistics.v1_number_serialization import (
    MAX_NUMERIC_RESULT_BYTES,
    NumericResultReadback,
    read_numeric_result,
    serialize_numeric_result,
)

D = "sha256:" + "ab" * 32
OTHER = "sha256:" + "02" * 32
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/v1/numeric/NUM-01A-vectors.json"


def _profile(**changes: Any) -> StatisticalWorkProfile:
    value = {
        "work_profile_digest": D,
        "arithmetic_profile_digest": D,
        "maximum_digits": 1024,
        "maximum_operations": 1000,
        "maximum_precision_bits": 512,
        "maximum_wall_seconds": 10,
        "maximum_memory_bytes": 1048576,
        **changes,
    }
    return StatisticalWorkProfile.model_validate(value)


def _wire(value: Fraction) -> dict[str, Any]:
    return from_fraction(value, maximum_digits=1024).model_dump(mode="json")


def _numeric_result(*, assurance: str = "exact", work_status: str = "completed") -> dict[str, Any]:
    exact = assurance == "exact"
    return {
        "assurance": assurance,
        "lower": _wire(Fraction(-1, 3) if exact else Fraction(-2, 5)),
        "upper": _wire(Fraction(-1, 3) if exact else Fraction(-3, 10)),
        "algorithm_id": "synthetic-reference-only/v1",
        "algorithm_version_digest": D,
        "source_digest": OTHER,
        "protocol_digest": D,
        "arithmetic_profile_digest": D,
        "precision_bits": 128,
        "rounding_policy_digest": OTHER,
        "work_profile_digest": D,
        "work_status": work_status,
        "platform_dependency_profile_digest": OTHER,
        "randomization_identity_digest": None,
        "enclosure_certificate_digest": None if exact else OTHER,
    }


@pytest.mark.parametrize("assurance", ("exact", "certified_enclosure"))
@pytest.mark.parametrize(
    "work_status", ("completed", "NUMERIC_RESOLUTION_INSUFFICIENT", "resource_exhausted")
)
@pytest.mark.parametrize("randomized", (False, True))
def test_exact_serialization_preserves_every_asserted_field_and_unresolved_status(
    assurance: str, work_status: str, randomized: bool
) -> None:
    payload = _numeric_result(assurance=assurance, work_status=work_status)
    if randomized:
        payload["randomization_identity_digest"] = OTHER
    model = StatisticalNumericResult.model_validate(payload)
    raw = serialize_numeric_result(model, expected_profile=_profile())
    assert raw == canonical_bytes(payload)
    # Original bytes and readback are exact; no claimed work result promotes itself.
    read = read_numeric_result(raw, expected_profile=_profile())
    assert read.authorization_effect == "none"
    assert read.result == model
    assert read.original_bytes_count == len(raw)
    assert read.original_sha256 == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert read.result.model_dump(mode="json") == payload


@pytest.mark.parametrize(
    ("profile_changes", "message"),
    [
        ({"maximum_digits": 1, "maximum_precision_bits": 127}, "precision"),
        ({"maximum_precision_bits": 127}, "precision"),
        ({"work_profile_digest": OTHER}, "work profile"),
        ({"arithmetic_profile_digest": OTHER}, "arithmetic profile"),
    ],
)
def test_result_work_profile_binding(profile_changes: dict[str, Any], message: str) -> None:
    payload = _numeric_result()
    model = StatisticalNumericResult.model_validate(payload)
    profile = _profile(**profile_changes)
    for operation in (
        lambda: serialize_numeric_result(model, expected_profile=profile),
        lambda: read_numeric_result(canonical_bytes(payload), expected_profile=profile),
    ):
        with pytest.raises(ValueError, match=message):
            operation()


def test_result_digit_bound_including_upper_and_explicit_profile_type() -> None:
    payload = _numeric_result(assurance="certified_enclosure")
    payload["lower"] = _wire(Fraction(1))
    payload["upper"] = _wire(Fraction(100))
    model = StatisticalNumericResult.model_validate(payload)
    with pytest.raises(NumericResolutionInsufficient, match="selected integer-text digit limit"):
        serialize_numeric_result(model, expected_profile=_profile(maximum_digits=2))
    payload["lower"] = _wire(Fraction(-100))
    payload["upper"] = _wire(Fraction(1))
    with pytest.raises(NumericResolutionInsufficient, match="selected integer-text digit limit"):
        read_numeric_result(canonical_bytes(payload), expected_profile=_profile(maximum_digits=2))
    with pytest.raises(ValueError, match="explicit accepted statistical work profile"):
        serialize_numeric_result(
            StatisticalNumericResult.model_validate(_numeric_result()),
            expected_profile={},  # type: ignore[arg-type]
        )
    invalid_profile = StatisticalWorkProfile.model_construct(
        **{
            **_profile().model_dump(),
            "maximum_digits": 1025,
        }
    )
    with pytest.raises(ValueError):
        read_numeric_result(canonical_bytes(_numeric_result()), expected_profile=invalid_profile)


def test_structural_d_enclosure_check_is_not_the_selected_arithmetic_budget() -> None:
    payload = _numeric_result(assurance="certified_enclosure")
    payload["lower"] = _wire(Fraction(98, 99))
    payload["upper"] = _wire(Fraction(99, 98))
    profile = _profile(maximum_digits=2)
    # The typed D value is structurally ordered, but exact rounding under the
    # narrower selected arithmetic cap refuses its intermediate product.
    model = StatisticalNumericResult.model_validate(payload)
    raw = serialize_numeric_result(model, expected_profile=profile)
    assert read_numeric_result(raw, expected_profile=profile).authorization_effect == "none"
    with pytest.raises(NumericResolutionInsufficient, match="intermediate product"):
        outward_enclosure(
            model.lower,
            model.upper,
            from_fraction(Fraction(1), maximum_digits=2),
            maximum_digits=2,
            maximum_operations=100,
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"assurance": "diagnostic"},
        {"work_status": "invented"},
        {"precision_bits": True},
        {"precision_bits": 0},
        {"upper": _wire(Fraction(1))},
        {"lower": _wire(Fraction(1))},
        {"enclosure_certificate_digest": D},
        {"extra": "forbidden"},
        {"assurance": "certified_enclosure", "enclosure_certificate_digest": None},
        {"lower": {"representation": "rational", "numerator": "2", "denominator": "4"}},
        {"source_digest": None},
    ],
)
def test_existing_d_model_rejects_inconsistent_or_unknown_assertions(
    changes: dict[str, Any],
) -> None:
    payload = {**_numeric_result(), **changes}
    with pytest.raises(ValueError):
        read_numeric_result(canonical_bytes(payload), expected_profile=_profile())


def test_accepted_d_required_fields_cannot_be_omitted() -> None:
    for field in tuple(_numeric_result()):
        payload = _numeric_result()
        del payload[field]
        with pytest.raises(ValueError):
            read_numeric_result(canonical_bytes(payload), expected_profile=_profile())


def test_no_arithmetic_promotion_and_revalidate_constructed_value() -> None:
    point = from_fraction(Fraction(1, 3), maximum_digits=10)
    quantum = from_fraction(Fraction(1, 10), maximum_digits=10)
    rounded = outward_enclosure(point, point, quantum, maximum_digits=10, maximum_operations=100)
    with pytest.raises(ValueError, match="exact StatisticalNumericResult"):
        serialize_numeric_result(rounded, expected_profile=_profile())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exact StatisticalNumericResult"):
        serialize_numeric_result(
            _numeric_result(),
            expected_profile=_profile(),  # type: ignore[arg-type]
        )
    invalid = StatisticalNumericResult.model_construct(
        **{
            **StatisticalNumericResult.model_validate(_numeric_result()).model_dump(),
            "enclosure_certificate_digest": D,
        }
    )
    with pytest.raises(ValueError):
        serialize_numeric_result(invalid, expected_profile=_profile())


def test_bounded_exact_json_readback_rejects_noncanonical_and_invalid_raw_bytes() -> None:
    raw = canonical_bytes(_numeric_result())
    invalid_values = [
        raw + b"\n",
        raw.replace(b'"precision_bits":128', b'"precision_bits":1.28e2'),
        b'{"assurance":"exact",' + raw[1:],
        b'{"x":99999999999999999}',
        b'{"x":NaN}',
        b"[]",
        b"\xff",
        b"",
        b"x" * (MAX_NUMERIC_RESULT_BYTES + 1),
        b"{" * 2000,
        b"{no-json",
    ]
    for invalid in invalid_values:
        with pytest.raises(ValueError):
            read_numeric_result(invalid, expected_profile=_profile())
    with pytest.raises(ValueError, match="byte limit"):
        read_numeric_result(bytearray(raw), expected_profile=_profile())  # type: ignore[arg-type]
    for outside_safe_integer in (b"9007199254740992", b"-9007199254740992"):
        with pytest.raises(ValueError, match="safe integer domain"):
            read_numeric_result(b'{"x":' + outside_safe_integer + b"}", expected_profile=_profile())


def test_readback_authorization_effect_is_not_a_constructor_argument() -> None:
    result = StatisticalNumericResult.model_validate(_numeric_result())
    with pytest.raises(TypeError, match="authorization_effect"):
        NumericResultReadback(  # type: ignore[call-arg]
            result=result,
            original_sha256=D,
            original_bytes_count=1,
            authorization_effect="authorized",
        )


def test_serialize_refuses_output_larger_than_utility_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The accepted D structure itself is tightly bounded; exercise the
    # additional writer defense under a deliberately smaller local test cap.
    from agent_assure.statistics import v1_number_serialization

    monkeypatch.setattr(v1_number_serialization, "MAX_NUMERIC_RESULT_BYTES", 1)
    with pytest.raises(ValueError, match="canonical byte limit"):
        serialize_numeric_result(
            StatisticalNumericResult.model_validate(_numeric_result()), expected_profile=_profile()
        )


def test_retained_downstream_seed_dispositions_are_not_numeric_authority() -> None:
    fixture = json.loads(FIXTURE.read_bytes())
    assert fixture["authorization_effect"] == "none"
    assert fixture["projection"] == "public-reference/v1"
    assert fixture["reference_encoding"] == "RFC8785"
    records = {record["seed_id"]: record for record in fixture["retained_downstream_seeds"]}
    assert records.keys() == {"AUTH-003", "IO-002", "TEMP-006"}
    assert records["AUTH-003"]["reference"]["expected"] == {"release_authorized": False}
    assert records["IO-002"]["reference"]["expected"] == {"execution_status": "invalid"}
    assert records["TEMP-006"]["reference"]["expected"] == {"conclusion": "inconclusive"}
    for identifier, record in records.items():
        assert record["retained_for_future_owner"] is True
        assert record["executed_by_num01a"] is False
        assert record["reference"]["id"] == identifier
        body = canonical_bytes(record["reference"])
        assert record["source_json_body_bytes"] == len(body)
        assert record["source_json_body_sha256"] == "sha256:" + hashlib.sha256(body).hexdigest()
        # Exact number syntax cannot cure a missing supporting fact, changed
        # bytes, or open history. No downstream evaluator is invoked here.
        result = deepcopy(_numeric_result())
        result["source_digest"] = record["source_json_body_sha256"]
        readback = read_numeric_result(canonical_bytes(result), expected_profile=_profile())
        assert readback.authorization_effect == "none"
        assert readback.result.source_digest == record["source_json_body_sha256"]
