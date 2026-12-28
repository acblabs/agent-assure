"""Independent acceptance checks for the bounded STAT-01 estimand bridge."""

from __future__ import annotations

import json
from collections.abc import Mapping
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.canonical.v1 import v1_root_digest
from agent_assure.schema.v1_statistics import StatisticalRegistration
from agent_assure.statistics.v1_fixture_replay import (
    FixtureEstimandTranslationUnsatisfied,
    FixtureEstimandVerifierContext,
    FixtureMeanBridgePin,
    FixtureMethodAssumptionsUnsatisfied,
    FixtureMethodDecisionAdapterUnadmitted,
    replay_binary_history,
    validate_fixture_estimand_translation,
    validate_fixture_method,
)

_TESTS = Path(__file__).resolve().parents[2]
_FIXTURE = _TESTS / "fixtures/v1/stat-01"
_DESIGN = _TESTS.parent / "docs/governance/v1/revision-6.6/design/stat-01-estimand-translation"
_D1 = "bounded-mean-directional-e/v1"
_B1 = "uniform-beta-binomial/v1"
_BRIDGE = "iid-full-filtration-common-mean/v1"
_MEAN = "common_conditional_mean"
_TIER = "provider_attested_immutable_revision"
_ESTIMAND = "sha256:" + "e" * 64
_SUBJECT = "sha256:" + "b" * 64
_OTHER = "sha256:" + "a" * 64
_EVALUATED = "2026-11-12T00:00:00Z"


def _read(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_bytes())
    return value


@pytest.fixture
def registration() -> dict[str, Any]:
    return _read(_FIXTURE / "close-drain/registration.json")


@pytest.fixture
def checkpoint() -> dict[str, Any]:
    return _read(_FIXTURE / "close-drain/checkpoint.json")


def _bridge_wire(registration: Mapping[str, Any]) -> dict[str, Any]:
    """Project the independent, explicit expected bridge from pinned fixture inputs."""
    endpoint = registration["endpoints"][0]
    direction = endpoint["pass_direction"]
    protocol = registration["protocol"]
    return {
        "bridge_id": _BRIDGE,
        "admission_subject_digest": _SUBJECT,
        "valid_from_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2026-12-01T00:00:00Z",
        "binding": {
            "registration_digest": registration["self_digest"],
            "statistical_identity_digest": registration["statistical_identity_digest"],
            "model_identity_digest": registration["model_identity_digest"],
            "model_identity_tier": _TIER,
            "endpoint_id": endpoint["endpoint_id"],
            "endpoint_definition_digest": endpoint["endpoint_definition_digest"],
            "endpoint_protocol_digest": endpoint["endpoint_protocol_digest"],
            "direction": "PASS",
            "method_version_digest": direction["method_version_digest"],
            "decision_adapter_digest": direction["decision_adapter_digest"],
            "registered_margin": endpoint["registered_margin"],
            "effective_alpha": direction["effective_alpha"],
            "allocation_receipt_digest": direction["allocation_receipt_digest"],
            "estimand_digest": _ESTIMAND,
            "estimand_kind": _MEAN,
            "population_frame_digest": registration["scope"]["population_frame_digest"],
            "frozen_probability_distribution_digest": protocol[
                "frozen_probability_distribution_digest"
            ],
            "sampling_design_id": protocol["sampling_design_id"],
            "sampling_design_digest": protocol["sampling_design_digest"],
            "reducer_digest": protocol["reducer_digest"],
            "within_draw_protocol_digest": protocol["within_draw_protocol_digest"],
            "full_filtration_contract_digest": protocol["full_filtration_contract_digest"],
        },
    }


def _ascii_wire(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _context(
    bridge: bytes | None = None,
    checkpoint: Mapping[str, Any] | None = None,
    **overrides: Any,
) -> FixtureEstimandVerifierContext:
    fields = {
        "estimand_digest": _ESTIMAND,
        "estimand_kind": _MEAN,
        "model_identity_tier": _TIER,
        "evaluated_at_utc": _EVALUATED,
        "bridge_pin": (
            None
            if bridge is None
            else FixtureMeanBridgePin(
                bridge_file_sha256="sha256:" + sha256(bridge).hexdigest(),
                admission_subject_digest=_SUBJECT,
            )
        ),
        "checkpoint_digest": None if checkpoint is None else checkpoint["self_digest"],
    }
    return FixtureEstimandVerifierContext.model_validate(fields | overrides)


def _validate(
    registration: Mapping[str, Any],
    verifier_context: FixtureEstimandVerifierContext,
    *,
    bridge_bytes: bytes | None = None,
    checkpoint: Mapping[str, Any] | None = None,
    **overrides: Any,
) -> StatisticalRegistration:
    endpoint = registration["endpoints"][0]
    binding = {
        "endpoint_id": endpoint["endpoint_id"],
        "method_id": _D1,
        "role": "PASS",
        "endpoint_protocol_digest": endpoint["endpoint_protocol_digest"],
    }
    return validate_fixture_estimand_translation(
        registration,
        verifier_context=verifier_context,
        bridge_bytes=bridge_bytes,
        checkpoint=checkpoint,
        **(binding | overrides),
    )


def _assert_translation_reason(error: FixtureEstimandTranslationUnsatisfied) -> None:
    assert error.reason_code == "ESTIMAND_TRANSLATION_UNSATISFIED"
    assert error.authorization_decision == "REVIEW"
    assert error.authorization_supported is False
    assert error.authorization_effect == "none"


def test_same_wire_and_exact_crossing_require_independently_selected_bridge(
    registration: dict[str, Any], checkpoint: dict[str, Any]
) -> None:
    bridge = _ascii_wire(_bridge_wire(registration))
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(checkpoint=checkpoint), checkpoint=checkpoint)
    _assert_translation_reason(rejected.value)
    assert rejected.value.historical_crossing_role == "reporting_only"
    advisory = rejected.value.advisory
    assert advisory is not None
    assert (advisory.current_wealth, advisory.historical_maximum, advisory.first_crossing) == (
        Fraction(9, 4),
        Fraction(9, 4),
        5,
    )
    accepted = _validate(
        registration, _context(bridge, checkpoint), bridge_bytes=bridge, checkpoint=checkpoint
    )
    assert accepted.self_digest == registration["self_digest"]
    assert accepted.authorization_effect == "none"


def test_candidate_bridge_with_no_verifier_pin_is_inapplicable(
    registration: dict[str, Any],
) -> None:
    bridge = _ascii_wire(_bridge_wire(registration))
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(), bridge_bytes=bridge)
    _assert_translation_reason(rejected.value)
    assert rejected.value.advisory is None


@pytest.mark.parametrize(
    "field",
    [
        "registration_digest",
        "statistical_identity_digest",
        "model_identity_digest",
        "endpoint_definition_digest",
        "endpoint_protocol_digest",
        "method_version_digest",
        "decision_adapter_digest",
        "allocation_receipt_digest",
        "estimand_digest",
        "population_frame_digest",
        "frozen_probability_distribution_digest",
        "sampling_design_digest",
        "reducer_digest",
        "within_draw_protocol_digest",
        "full_filtration_contract_digest",
    ],
)
def test_bridge_requires_every_exact_binding(registration: dict[str, Any], field: str) -> None:
    value = _bridge_wire(registration)
    assert value["binding"][field] != _OTHER
    value["binding"][field] = _OTHER
    bridge = _ascii_wire(value)
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(bridge), bridge_bytes=bridge)
    _assert_translation_reason(rejected.value)


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("endpoint_id", "another-endpoint"),
        ("direction", "FAIL"),
        ("registered_margin", {"representation": "rational", "numerator": "1", "denominator": "3"}),
        ("effective_alpha", {"representation": "rational", "numerator": "1", "denominator": "3"}),
        ("model_identity_tier", "immutable_local_artifact"),
        ("estimand_kind", "sequence_average"),
    ],
)
def test_bridge_cannot_rebind_role_margin_or_target(
    registration: dict[str, Any], field: str, changed: object
) -> None:
    value = _bridge_wire(registration)
    value["binding"][field] = changed
    bridge = _ascii_wire(value)
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(bridge), bridge_bytes=bridge)
    _assert_translation_reason(rejected.value)


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("admission_subject_digest", _OTHER),
        ("bridge_id", "prebatch-marginal-mean/v1"),
        ("valid_from_utc", "2026-11-11T00:00:00Z"),
        ("valid_until_utc", "2026-11-11T00:00:00Z"),
        ("valid_until_utc", _EVALUATED),
    ],
)
def test_bridge_requires_the_reviewed_subject_contract_and_validity(
    registration: dict[str, Any], field: str, changed: str
) -> None:
    value = _bridge_wire(registration)
    value[field] = changed
    bridge = _ascii_wire(value)
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(bridge), bridge_bytes=bridge)
    _assert_translation_reason(rejected.value)


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("model_identity_tier", "mutable_alias"),
        ("model_identity_tier", "provider_resolved_nonimmutable_version"),
        ("estimand_kind", "sequence_average"),
    ],
)
def test_matching_unqualified_claims_still_cannot_supply_bridge(
    registration: dict[str, Any], field: str, changed: str
) -> None:
    value = _bridge_wire(registration)
    value["binding"][field] = changed
    bridge = _ascii_wire(value)
    with pytest.raises(FixtureEstimandTranslationUnsatisfied) as rejected:
        _validate(registration, _context(bridge, **{field: changed}), bridge_bytes=bridge)
    _assert_translation_reason(rejected.value)


def test_bridge_provenance_and_canonical_bytes_keep_distinct_error(
    registration: dict[str, Any],
) -> None:
    proper = _ascii_wire(_bridge_wire(registration))
    for pin, supplied in ((proper + b"\n", proper), (proper + b"\n", proper + b"\n")):
        with pytest.raises(ValueError) as rejected:
            _validate(registration, _context(pin), bridge_bytes=supplied)
        assert not isinstance(rejected.value, FixtureEstimandTranslationUnsatisfied)


def test_unpinned_checkpoint_cannot_supply_reportable_arithmetic(
    registration: dict[str, Any], checkpoint: dict[str, Any]
) -> None:
    with pytest.raises(ValueError) as rejected:
        _validate(registration, _context(), checkpoint=checkpoint)
    assert not isinstance(rejected.value, FixtureEstimandTranslationUnsatisfied)


def test_selected_checkpoint_from_another_registration_cannot_supply_advisory(
    registration: dict[str, Any], checkpoint: dict[str, Any]
) -> None:
    registration["signer_id"] = "another-fixture-signer"
    registration["self_digest"] = v1_root_digest(registration["contract_id"], registration)
    with pytest.raises(ValueError, match="checkpoint differs from the exact registration"):
        _validate(registration, _context(checkpoint=checkpoint), checkpoint=checkpoint)


@pytest.mark.parametrize("issued_at", ["2026-11-09T00:00:00Z", "2026-11-13T00:00:00Z"])
def test_pinned_checkpoint_outside_the_verifier_time_cannot_supply_advisory(
    registration: dict[str, Any], checkpoint: dict[str, Any], issued_at: str
) -> None:
    checkpoint["issued_at_utc"] = issued_at
    checkpoint["self_digest"] = v1_root_digest(checkpoint["contract_id"], checkpoint)
    with pytest.raises(
        ValueError, match="checkpoint issuance falls outside the selected evaluation"
    ):
        _validate(registration, _context(checkpoint=checkpoint), checkpoint=checkpoint)


def test_wire_exact_method_stable_adapter_and_replay_have_separate_results(
    registration: dict[str, Any],
) -> None:
    del registration["scope"]["population_frame_digest"]
    with pytest.raises(ValidationError):
        _validate(registration, _context())

    reporting = _read(_FIXTURE / "registry.json")
    endpoint = reporting["endpoints"][0]
    with pytest.raises(FixtureMethodAssumptionsUnsatisfied) as unbound:
        _validate(reporting, _context(), endpoint_protocol_digest=_OTHER)
    assert unbound.value.reason_code == "METHOD_ASSUMPTIONS_UNSATISFIED"
    assert (
        validate_fixture_method(
            reporting,
            endpoint_id=endpoint["endpoint_id"],
            method_id=_B1,
            role="reporting_only",
            endpoint_protocol_digest=endpoint["endpoint_protocol_digest"],
        ).self_digest
        == reporting["self_digest"]
    )
    with pytest.raises(FixtureMethodDecisionAdapterUnadmitted) as adapter:
        _validate(reporting, _context(), method_id=_B1, role="reporting_only")
    assert adapter.value.reason_code == "METHOD_DECISION_ADAPTER_UNADMITTED"
    assert adapter.value.authorization_effect == "none"

    replay = replay_binary_history(
        None,
        mean=Fraction(1, 2),
        alpha=Fraction(1, 4),
        registered_positions=((1, 1), (2, 1), (3, 0)),
        moments=(3, 2, 2),
    )
    assert replay.reason_code == "REPLAY_STATE_INSUFFICIENT"
    assert replay.first_crossing is replay.historical_maximum is replay.current_wealth is None


def _standalone_pass_path(
    values: tuple[Fraction, ...], margin: Fraction, *, batch_size: int = 1
) -> tuple[Fraction, ...]:
    """Recompute from earlier batches without using the fixture runner."""
    path = []
    wealth = Fraction(1)
    for start in range(0, len(values), batch_size):
        deviations = tuple(previous - margin for previous in values[:start])
        slope = sum(deviations) / (margin * (1 - margin) + sum(x**2 for x in deviations))
        bet = max(-Fraction(1, 2) / (1 - margin), min(Fraction(0), slope))
        for observation in values[start : start + batch_size]:
            wealth *= 1 + bet * (observation - margin)
            path.append(wealth)
    return tuple(path)


def test_frozen_bnd007_separates_exact_arithmetic_from_the_sampling_law() -> None:
    frozen = _read(_DESIGN / "bnd-007-frozen.json")
    source = frozen["input"]
    expected = frozen["expected"]
    values = tuple(map(Fraction, source["observations"]))
    deterministic_means = tuple(map(Fraction, source["oracle_conditional_means"]))
    iid_means = (Fraction(1, 2),) * len(values)
    path = _standalone_pass_path(values, Fraction(source["c"]))
    threshold = 1 / Fraction(source["alpha_pass"])
    maximum = max(path)

    assert deterministic_means == values and len(set(deterministic_means)) == 2
    assert (
        sum(deterministic_means) / len(values)
        == sum(iid_means) / len(values)
        == Fraction(expected["oracle_average_mean"])
    )
    assert len(set(iid_means)) == 1
    assert Fraction(1, 2) ** len(values) == Fraction(1, 262144)
    strict_crossing = next(i for i, wealth in enumerate(path, start=1) if wealth > threshold)
    assert strict_crossing == expected["pass_crossed_at_prefix"] == 9
    assert path[strict_crossing - 1] == maximum == Fraction(expected["historical_max_pass_wealth"])
    assert path[-1] == Fraction(expected["current_head_pass_wealth"]) < threshold
    equality_threshold = Fraction(expected["historical_max_pass_wealth"])
    assert (
        next((i for i, wealth in enumerate(path, start=1) if wealth > equality_threshold), None)
        is None
    )
    assert (expected["authorization_decision"], expected["reason"]) == (
        "REVIEW",
        "ESTIMAND_TRANSLATION_UNSATISFIED",
    )


def test_frozen_bnd007_retention_keeps_the_launched_post_crossing_cell() -> None:
    frozen = _read(_DESIGN / "bnd-007-frozen.json")
    source = frozen["input"]
    expected = frozen["expected"]
    case = source["close_on_consumer_disposition_probe"]
    values = tuple(map(Fraction, case["observations"]))
    path = _standalone_pass_path(
        values, Fraction(source["c"]), batch_size=case["registered_batch_size"]
    )
    threshold = 1 / Fraction(source["alpha_pass"])
    crossing = next(i for i, wealth in enumerate(path, start=1) if wealth > threshold)
    assert crossing == case["expected_crossing_prefix"] == 11
    assert (
        path[crossing - 1]
        == Fraction(expected["retention_probe_crossing_wealth"])
        == Fraction(6561, 256)
    )
    retained = case["retained_position"]
    assert retained == len(values) == 12 and retained > crossing
    assert values[retained - 1] == 1
    assert path[retained - 1] == Fraction(
        expected["retention_probe_counterfactual_wealth_if_illegally_consumed"]
    )
    assert path[retained - 1] == Fraction(6561, 512) < threshold
    close = case["decisive_close_receipt"]
    assert close["launched_position_ids"] == list(range(1, retained + 1))
    assert close["next_batch_launch_allowed"] is False
    assert close["authorization_readiness_state"] == "PENDING_LAUNCHED_EVIDENCE_DRAIN"
    assert expected["retention_probe_post_temporal_release_decision"] == "BLOCKED"
