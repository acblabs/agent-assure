from __future__ import annotations

import hashlib
import json
from fractions import Fraction
from itertools import product
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.canonical.v1 import require_v1_root_self_digest
from agent_assure.schema.v1_evidence import EvidenceConsumerDrainCompletion
from agent_assure.schema.v1_statistics import (
    DirectionalReplayState,
    StatisticalBundleCloseReceipt,
    StatisticalCheckpoint,
    StatisticalRegistration,
)
from agent_assure.statistics.v1_fixture_replay import (
    CloseDrainValidation,
    FixtureCompilerRegistry,
    FixtureCompilerRegistryPin,
    FixtureLaunchInventoryPin,
    FixtureMethodAssumptionsUnsatisfied,
    _verify_directional_history,
    replay_binary_history,
    validate_fixture_close_and_drain,
    validate_fixture_method,
)

_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "v1" / "stat-01"
_COMPILER_REGISTRY_PIN_FILE_SHA256 = (
    "sha256:303565e769f8fdcf29e53942527cb1420668288a1de6c4e7446cae0728afe976"
)
_LAUNCH_INVENTORY_PIN_FILE_SHA256 = (
    "sha256:3548eb68e2c5bbda20227c1cbd9a032f00925ae3f3d2008c5cb281da10beea43"
)
_REPLAY_CASES: list[dict[str, Any]] = json.loads((_FIXTURES / "replay-cases.json").read_bytes())
_D1 = "bounded-mean-directional-e/v1"
_B1 = "uniform-beta-binomial/v1"
_ENDPOINT = "fixture-endpoint"
_REPORTING_ENDPOINT = "reporting-endpoint"
_PROTOCOL = "sha256:b43129e094eea1a6dea7fa46d7fbe5bfbd7068d7cc6da7dd9ab8cfa9aadfef65"
_REPORTING_PROTOCOL = "sha256:37afbbc6785ab85189c80b86174caf9b3daac34f59e520440ccd951d0fa54ea2"
_HISTORY = ((1, 1), (2, 1), (3, 0))
_OTHER_DIGEST = "sha256:" + hashlib.sha256(b"other synthetic evidence").hexdigest()
_MEAN = Fraction(1, 4)
_ALPHA = Fraction(1, 4)


@pytest.mark.parametrize("case", _REPLAY_CASES, ids=[case["name"] for case in _REPLAY_CASES])
def test_exact_historical_replay_matches_independent_literal_fixture(case: dict[str, Any]) -> None:
    ledger = tuple(tuple(row) for row in case["history"])
    result = replay_binary_history(
        ledger,
        mean=Fraction(case["mean"]),
        alpha=Fraction(case["alpha"]),
        registered_positions=ledger,
        moments=tuple(case["moments"]),
    )
    assert result.reason_code is None
    assert type(result.current_wealth) is Fraction
    assert type(result.historical_maximum) is Fraction
    assert result.current_wealth == Fraction(case["current_wealth"])
    assert result.historical_maximum == Fraction(case["historical_maximum"])
    assert result.first_crossing == case["first_crossing"]
    assert result.authorization_effect == "none"


def test_replay_agrees_with_independent_predictive_odds_reference() -> None:
    mean = Fraction(2, 5)
    alpha = Fraction(3, 5)
    for size in range(6):
        for values in product((0, 1), repeat=size):
            # A uniform beta prior supplies predictive counts of one per outcome.
            counts = [1, 1]
            wealths = [Fraction(1)]
            for value in values:
                predictive_probability = Fraction(counts[value], sum(counts))
                candidate_probability = mean if value == 1 else 1 - mean
                wealths.append(wealths[-1] * predictive_probability / candidate_probability)
                counts[value] += 1
            threshold = 1 / alpha
            first_crossing = next(
                (prefix for prefix, wealth in enumerate(wealths) if wealth > threshold), None
            )
            ledger = tuple(enumerate(values, start=1))
            result = replay_binary_history(
                ledger, mean=mean, alpha=alpha, registered_positions=ledger
            )
            assert result.current_wealth == wealths[-1]
            assert result.historical_maximum == max(wealths)
            assert result.first_crossing == first_crossing


def test_replay_observation_limit_is_inclusive() -> None:
    ledger = tuple((position, 1) for position in range(1, 65))

    result = replay_binary_history(
        ledger, mean=Fraction(1, 2), alpha=Fraction(1, 2), registered_positions=ledger
    )

    assert result.current_wealth == result.historical_maximum == Fraction(2**64, 65)
    assert result.first_crossing == 4


@pytest.mark.parametrize(
    ("positions", "moments"),
    [
        pytest.param(None, None, id="missing-ledger"),
        pytest.param(None, (3, 2, 2), id="moments-only"),
        pytest.param((), None, id="empty-prefix"),
        pytest.param(((1, 1),), None, id="proper-prefix"),
        pytest.param(((1, 1), (2, 1)), None, id="crossing-seen-but-replay-incomplete"),
    ],
)
def test_incomplete_restart_has_no_historical_or_current_result(
    positions: tuple[tuple[int, int], ...] | None, moments: tuple[int, int, int] | None
) -> None:
    result = replay_binary_history(
        positions, mean=_MEAN, alpha=_ALPHA, registered_positions=_HISTORY, moments=moments
    )
    assert result.reason_code == "REPLAY_STATE_INSUFFICIENT"
    assert result.current_wealth is None
    assert result.historical_maximum is None
    assert result.first_crossing is None
    assert result.authorization_effect == "none"


@pytest.mark.parametrize(
    ("positions", "registered"),
    [
        pytest.param(((1, 0),), _HISTORY, id="changed-prefix-value"),
        pytest.param(((2, 1), (3, 0)), _HISTORY, id="proper-suffix"),
        pytest.param(((1, 1), (3, 0)), _HISTORY, id="missing-middle"),
        pytest.param(((2, 1), (1, 1), (3, 0)), _HISTORY, id="reordered"),
        pytest.param(((1, 1), (1, 1), (3, 0)), _HISTORY, id="duplicate"),
        pytest.param(((1, 1), (2, 1), (3, 0), (4, 1)), _HISTORY, id="unexpected-suffix"),
        pytest.param(((1, 2),), _HISTORY, id="nonbinary"),
        pytest.param(((1, True),), _HISTORY, id="binary-boolean"),
        pytest.param(((True, 1),), _HISTORY, id="position-boolean"),
        pytest.param(((1.0, 1),), _HISTORY, id="floating-position"),
        pytest.param(((1,),), _HISTORY, id="truncated-record"),
        pytest.param(None, ((1, 1), (3, 0)), id="noncontiguous-registered-ledger"),
        pytest.param(None, ((1, False),), id="boolean-in-registered-ledger"),
        pytest.param(None, tuple((i, 1) for i in range(1, 66)), id="registered-over-limit"),
        pytest.param(tuple((i, 1) for i in range(1, 66)), _HISTORY, id="observed-over-limit"),
    ],
)
def test_replay_rejects_contradictory_or_malformed_positions(
    positions: Any, registered: Any
) -> None:
    with pytest.raises(ValueError):
        replay_binary_history(positions, mean=_MEAN, alpha=_ALPHA, registered_positions=registered)


@pytest.mark.parametrize(
    ("positions", "message"),
    [
        pytest.param(
            iter(_HISTORY),
            "binary history requires a bounded ordered sequence",
            id="iterator-not-a-bounded-sequence",
        ),
        pytest.param(
            ({1: None, 0: None},),
            "each binary history row must contain a position and a value",
            id="mapping-not-a-position-value-pair",
        ),
        pytest.param(
            ((1, 0, 0),),
            "each binary history row must contain a position and a value",
            id="overwide-position-value-pair",
        ),
        pytest.param(
            ((1, 1.0),),
            "binary history positions must be ordered exact integers",
            id="floating-binary-value",
        ),
    ],
)
def test_replay_requires_exact_binary_history_inputs(positions: Any, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        replay_binary_history(positions, mean=_MEAN, alpha=_ALPHA, registered_positions=_HISTORY)


def test_replay_bounds_materialized_history_despite_declared_length() -> None:
    class UnderreportedHistory(tuple[tuple[int, int], ...]):
        def __len__(self) -> int:
            return 64

    registered = UnderreportedHistory((index, 1) for index in range(1, 66))
    with pytest.raises(ValueError, match="binary history exceeds the selected position limit"):
        replay_binary_history(None, mean=_MEAN, alpha=_ALPHA, registered_positions=registered)


@pytest.mark.parametrize(
    "moments",
    [
        pytest.param((4, 2, 2), id="wrong-count"),
        pytest.param((3, 1, 2), id="wrong-sum"),
        pytest.param((3, 2, 3), id="wrong-sum-of-squares"),
        pytest.param((3, 2), id="missing-moment"),
        pytest.param((3, 2, False), id="boolean-moment"),
        pytest.param((3.0, 2, 2), id="floating-count"),
        pytest.param((3, -2, 2), id="negative-sum"),
        pytest.param([3, 2, 2], id="mutable-moment-vector"),
    ],
)
def test_replay_rejects_supplied_moments_that_disagree_with_full_history(moments: Any) -> None:
    with pytest.raises(ValueError, match="binary moments differ"):
        replay_binary_history(
            _HISTORY, mean=_MEAN, alpha=_ALPHA, registered_positions=_HISTORY, moments=moments
        )


@pytest.mark.parametrize("argument", ["mean", "alpha"])
@pytest.mark.parametrize(
    "invalid",
    [
        pytest.param(Fraction(0), id="zero"),
        pytest.param(Fraction(1), id="one"),
        pytest.param(Fraction(-1, 4), id="negative"),
        pytest.param(Fraction(5, 4), id="greater-than-one"),
        pytest.param(Fraction(1, 1025), id="denominator-over-limit"),
        pytest.param(Fraction(1025, 1026), id="numerator-over-limit"),
        pytest.param(0.25, id="float"),
        pytest.param("1/4", id="string"),
        pytest.param(True, id="bool"),
    ],
)
def test_replay_enforces_exact_bounded_rational_arguments(argument: str, invalid: Any) -> None:
    options: dict[str, Any] = {"mean": _MEAN, "alpha": _ALPHA}
    options[argument] = invalid
    with pytest.raises(ValueError):
        replay_binary_history(_HISTORY, registered_positions=_HISTORY, **options)


def _registration() -> dict[str, Any]:
    value: dict[str, Any] = json.loads((_FIXTURES / "registry.json").read_bytes())
    return value


def _refresh_ascii_fixture_digest(value: dict[str, Any]) -> None:
    # All registry tokens are ASCII strings, booleans, null and safe integers.
    projection = {key: item for key, item in value.items() if key != "self_digest"}
    encoded = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode("ascii")
    value["self_digest"] = (
        "sha256:"
        + hashlib.sha256(b"agent-assure:statistical-registration/v1\0" + encoded).hexdigest()
    )


@pytest.mark.parametrize(
    ("endpoint_id", "protocol", "method_id", "role"),
    [
        (_ENDPOINT, _PROTOCOL, _D1, "PASS"),
        (_ENDPOINT, _PROTOCOL, _D1, "FAIL"),
        (_ENDPOINT, _PROTOCOL, _B1, "reporting_only"),
        (_REPORTING_ENDPOINT, _REPORTING_PROTOCOL, _B1, "reporting_only"),
    ],
)
def test_registry_binds_requested_method_to_exact_endpoint_protocol_and_role(
    endpoint_id: str, protocol: str, method_id: str, role: str
) -> None:
    fixture = _registration()
    validated = validate_fixture_method(
        MappingProxyType(fixture),
        endpoint_id=endpoint_id,
        method_id=method_id,
        role=role,
        endpoint_protocol_digest=protocol,
    )
    assert type(validated) is StatisticalRegistration
    assert validated.model_dump(mode="json") == fixture
    assert validated.protocol.sampling_design_id == "iid-superpopulation-draw/v1"
    assert (
        validated.protocol.full_filtration_contract_digest
        == fixture["protocol"]["full_filtration_contract_digest"]
    )
    assert validated.authorization_effect == "none"


@pytest.mark.parametrize(
    ("endpoint_id", "protocol", "method_id", "role"),
    [
        pytest.param("other-endpoint", _PROTOCOL, _D1, "PASS", id="missing-endpoint"),
        pytest.param(_ENDPOINT, _REPORTING_PROTOCOL, _B1, "reporting_only", id="wrong-protocol"),
        pytest.param(_ENDPOINT, _PROTOCOL, "another-method/v1", "PASS", id="unknown-method"),
        pytest.param(_ENDPOINT, _PROTOCOL, _D1, "reporting_only", id="decision-as-reporting"),
        pytest.param(_ENDPOINT, _PROTOCOL, _B1, "PASS", id="reporting-as-pass"),
        pytest.param(_ENDPOINT, _PROTOCOL, _B1, "FAIL", id="reporting-as-veto"),
        pytest.param(_ENDPOINT, _PROTOCOL, _D1, "pass", id="wrong-case-role"),
        pytest.param(_REPORTING_ENDPOINT, _REPORTING_PROTOCOL, _D1, "PASS", id="no-pass"),
        pytest.param(_REPORTING_ENDPOINT, _REPORTING_PROTOCOL, _D1, "FAIL", id="no-fail-veto"),
    ],
)
def test_registry_rejects_unregistered_method_endpoint_role_or_protocol(
    endpoint_id: str, protocol: str, method_id: str, role: str
) -> None:
    with pytest.raises(FixtureMethodAssumptionsUnsatisfied) as rejection:
        validate_fixture_method(
            _registration(),
            endpoint_id=endpoint_id,
            method_id=method_id,
            role=role,
            endpoint_protocol_digest=protocol,
        )
    assert rejection.value.reason_code == "METHOD_ASSUMPTIONS_UNSATISFIED"
    assert rejection.value.authorization_effect == "none"


@pytest.mark.parametrize(
    "invalid", ["other-endpoint", "protocol", "frozen-identity", "extra-field"]
)
def test_registry_validates_entire_protected_registration(invalid: str) -> None:
    fixture = _registration()
    if invalid == "other-endpoint":
        fixture["endpoints"][1]["reporting"]["use"] = "eligible_for_decision"
    elif invalid == "protocol":
        del fixture["protocol"]["full_filtration_contract_digest"]
    elif invalid == "frozen-identity":
        fixture["lifecycle_ledger_subject_digest"] = _PROTOCOL
    else:
        fixture["extra"] = "unexpected"
    _refresh_ascii_fixture_digest(fixture)

    with pytest.raises(ValidationError):
        validate_fixture_method(
            fixture,
            endpoint_id=_ENDPOINT,
            method_id=_D1,
            role="PASS",
            endpoint_protocol_digest=_PROTOCOL,
        )


@pytest.mark.parametrize("count", [16, 17], ids=["inclusive", "one-over"])
def test_fixture_registry_endpoint_limit(count: int) -> None:
    fixture = _registration()
    reporting = fixture["endpoints"][1]
    for index in range(count - 2):
        fixture["endpoints"].append({**reporting, "endpoint_id": f"reporting-extra-{index}"})
    _refresh_ascii_fixture_digest(fixture)
    # Even the 17-endpoint variant satisfies the broader protected wire model.
    assert len(StatisticalRegistration.model_validate(fixture).endpoints) == count
    requested = dict(
        endpoint_id=_ENDPOINT, method_id=_D1, role="PASS", endpoint_protocol_digest=_PROTOCOL
    )
    if count == 16:
        assert len(validate_fixture_method(fixture, **requested).endpoints) == 16
    else:
        with pytest.raises(ValueError):
            validate_fixture_method(fixture, **requested)


def _stat_close_fixtures() -> tuple[dict[str, Any], ...]:

    fixture_dir = _FIXTURES / "close-drain"
    files = {
        "registration": "dbb5512c62f642efbbdac2f14ea6dbbfcab05991e92fd24b5c4f1b5218e3d858",
        "checkpoint": "8a407a86aed2fa48d72b55a8b7ef5b96f32135a2c65093c9c14b9c61d1bdcdcb",
        "close": "14824bc9d0d08e9395f5afd2d3d8850eb55abababff8e53082fd08da23ba17fe",
        "drain": "d1a7051cbec7b4cde494515d92829437204d06af6366ef38ffddbdd41090e74d",
    }
    values = []
    for name, sha in files.items():
        raw = (fixture_dir / f"{name}.json").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
        values.append(json.loads(raw))
    values.append(json.loads((fixture_dir / "negative.json").read_bytes()))
    return tuple(values)


def _stat_fixture_compiler_registry_bytes() -> bytes:
    return (_FIXTURES / "close-drain" / "compiler-registry.json").read_bytes()


def _stat_fixture_compiler_registry_pin() -> FixtureCompilerRegistryPin:
    # The verifier's pinned locator is selected independently of candidate artifacts.
    raw = (_FIXTURES / "close-drain" / "compiler-registry-pin.json").read_bytes()
    assert _stat_file_sha256(raw) == _COMPILER_REGISTRY_PIN_FILE_SHA256
    return FixtureCompilerRegistryPin.model_validate_json(raw)


def _stat_fixture_launch_inventory_pin() -> FixtureLaunchInventoryPin:
    raw = (_FIXTURES / "close-drain" / "launch-inventory-pin.json").read_bytes()
    assert _stat_file_sha256(raw) == _LAUNCH_INVENTORY_PIN_FILE_SHA256
    return FixtureLaunchInventoryPin.model_validate_json(raw)


def _test_compiler_registry_pin_for(raw: bytes) -> FixtureCompilerRegistryPin:
    # Independently authorized synthetic bytes for a specific validator control.
    return FixtureCompilerRegistryPin.model_validate(
        _stat_fixture_compiler_registry_pin().model_dump()
        | {"registry_file_sha256": _stat_file_sha256(raw)}
    )


def _validate_stat_fixture_close_and_drain(
    registration: dict[str, Any],
    checkpoint: dict[str, Any],
    close: dict[str, Any] | bytes,
    drain: dict[str, Any] | None = None,
) -> CloseDrainValidation:
    pin = _stat_fixture_compiler_registry_pin()
    if drain is not None and isinstance(close, dict):
        close = _stat_close_ascii_bytes(close)
    return validate_fixture_close_and_drain(
        registration,
        checkpoint,
        close,
        drain,
        compiler_registry_bytes=_stat_fixture_compiler_registry_bytes(),
        compiler_registry_pin=pin,
        launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
    )


def _stat_close_ascii_bytes(value: object) -> bytes:

    # These independently authored values contain ASCII and no float tokens.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _stat_file_sha256(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _stat_close_digest(domain: str, value: object) -> str:

    return (
        "sha256:"
        + hashlib.sha256(
            f"agent-assure:{domain}".encode("ascii") + b"\x00" + _stat_close_ascii_bytes(value)
        ).hexdigest()
    )


def _stat_close_commit(record: dict[str, Any]) -> None:
    payload = {key: value for key, value in record.items() if key != "self_digest"}
    record["self_digest"] = _stat_close_digest(record["contract_id"], payload)


def _stat_close_recommit_drain(drain: dict[str, Any]) -> None:
    rows = drain["latest_dispositions"]
    digests = {}
    for row in rows:
        _stat_close_commit(row)
        key = (
            _stat_close_digest("evidence-launched-position/v1", row["launched"]),
            row["consumer"]["consumer_instance_id"],
        )
        digests[key] = row["self_digest"]
    for cell in drain["matrix"]:
        key = (cell["launched_position_digest"], cell["consumer_instance_id"])
        cell["latest_disposition_digest"] = digests[key]
    for field, digest_field, domain in (
        (
            "latest_dispositions",
            "latest_disposition_set_digest",
            "evidence-latest-disposition-set/v1",
        ),
        (
            "terminal_result_registry",
            "terminal_result_set_digest",
            "evidence-terminal-result-set/v1",
        ),
        ("matrix", "terminal_matrix_digest", "evidence-terminal-matrix/v1"),
    ):
        values = sorted(drain[field], key=_stat_close_ascii_bytes)
        drain[field] = values
        drain[digest_field] = _stat_close_digest(domain, values)
    _stat_close_commit(drain)


def _stat_close_rebind_reference(
    drain: dict[str, Any], *, artifact_digest: str, file_digest: str
) -> None:
    reference = drain["statistical_close_receipt"]
    reference.update(artifact_digest=artifact_digest, exact_file_sha256=file_digest)
    for row in drain["latest_dispositions"]:
        if row["context"]["context_kind"] == "statistical":
            row["context"]["close_receipt"] = reference
    _stat_close_recommit_drain(drain)


def _stat_close_tail_row(drain: dict[str, Any], negative: dict[str, Any]) -> dict[str, Any]:
    return next(
        row
        for row in drain["latest_dispositions"]
        if row["launched"]["position"] == negative["missing_tail_position"]
        and row["consumer"]["consumer_type"]["consumer_kind"] == negative["tail_consumer_kind"]
    )


def test_stat_close_reports_pending_drain_and_keeps_post_prefix_launch() -> None:

    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    result = _validate_stat_fixture_close_and_drain(registration, checkpoint, close)
    assert result.drain_completion is None
    assert result.registration_decision_prefix == 5
    assert result.launched_position_count == 6
    assert result.authorization_effect == "none"


def test_stat_close_validates_full_drain_with_a_veto_after_decision_prefix() -> None:

    registration, checkpoint, close, drain, negative = _stat_close_fixtures()
    assert close["conclusion"] == "PASS"
    assert _stat_close_tail_row(drain, negative)["authorization_effect"] == "veto"
    assert len(drain["matrix"]) == 12
    original_close = (_FIXTURES / "close-drain" / "close.json").read_bytes()
    result = _validate_stat_fixture_close_and_drain(registration, checkpoint, original_close, drain)
    assert result.drain_completion == "terminal_complete_with_veto"
    assert result.registration_decision_prefix == 5
    assert result.launched_position_count == 6
    assert result.authorization_effect == "none"


@pytest.mark.parametrize("crossing_prefix", [None, 4])
def test_stat_drain_requires_the_checkpoint_endpoint_crossing(
    crossing_prefix: int | None,
) -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    row = next(
        row
        for row in drain["latest_dispositions"]
        if row["context"]["context_kind"] == "statistical"
        and row["launched"]["position"] > close["registration_decision_prefix"]
    )
    row["context"]["endpoint_first_crossing_prefix"] = crossing_prefix
    _stat_close_recommit_drain(drain)
    EvidenceConsumerDrainCompletion.model_validate_json(_stat_close_ascii_bytes(drain))

    with pytest.raises(ValueError, match="drain endpoint crossing differs"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


def test_stat_close_rejects_a_launch_in_the_next_batch() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    close["launched_positions"].append(7)
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate_json(_stat_close_ascii_bytes(close))

    with pytest.raises(ValueError, match="close includes a launch after the final batch"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_drain_requires_the_registered_batch_for_a_post_prefix_launch() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    tail = next(position for position in drain["launched_positions"] if position["position"] == 6)
    old_digest = _stat_close_digest("evidence-launched-position/v1", tail)
    tail["batch_round"] = 1
    new_digest = _stat_close_digest("evidence-launched-position/v1", tail)
    for row in drain["latest_dispositions"]:
        if row["launched"]["position"] == tail["position"]:
            row["launched"] = tail
            row["terminal_result"]["launched_position_digest"] = new_digest
    for result in drain["terminal_result_registry"]:
        if result["launched_position_digest"] == old_digest:
            result["launched_position_digest"] = new_digest
    for cell in drain["matrix"]:
        if cell["launched_position_digest"] == old_digest:
            cell["launched_position_digest"] = new_digest
    drain["launched_positions"].sort(key=_stat_close_ascii_bytes)
    position_set = _stat_close_digest(
        "evidence-launched-position-set/v1", drain["launched_positions"]
    )
    drain["launched_position_set_digest"] = position_set
    close["launched_position_set_digest"] = position_set
    _stat_close_commit(close)
    _stat_close_rebind_reference(
        drain,
        artifact_digest=close["self_digest"],
        file_digest="sha256:" + hashlib.sha256(_stat_close_ascii_bytes(close)).hexdigest(),
    )
    EvidenceConsumerDrainCompletion.model_validate_json(_stat_close_ascii_bytes(drain))

    with pytest.raises(ValueError, match="drain post-prefix launch differs from the final batch"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


def _omit_stat_drain_tail(drain: dict[str, Any]) -> None:
    tail = next(row for row in drain["launched_positions"] if row["position"] == 6)
    tail_digest = _stat_close_digest("evidence-launched-position/v1", tail)
    drain["launched_positions"].remove(tail)
    drain["latest_dispositions"] = [
        row for row in drain["latest_dispositions"] if row["launched"]["position"] != 6
    ]
    drain["matrix"] = [
        cell for cell in drain["matrix"] if cell["launched_position_digest"] != tail_digest
    ]
    drain["terminal_result_registry"] = [
        row
        for row in drain["terminal_result_registry"]
        if row["launched_position_digest"] != tail_digest
    ]
    drain.update(
        launched_position_set_digest=_stat_close_digest(
            "evidence-launched-position-set/v1", drain["launched_positions"]
        ),
        launched_position_count=5,
        closed_position_count=5,
        matrix_cell_count=10,
        completion="terminal_complete",
        authorization_effect="none",
    )
    drain["resources"]["drain_tail_position_count"] = 0
    for row in drain["consumer_counts"]:
        row["launched_position_count"] = 5
        row["terminal_position_count"] = 5
        remaining = [
            cell
            for cell in drain["latest_dispositions"]
            if cell["consumer"]["consumer_instance_id"] == row["consumer_instance_id"]
        ]
        row["consumed_position_count"] = sum(
            cell["disposition"] in {"consumed", "consumed_through_endpoint_prefix"}
            for cell in remaining
        )
        row["excluded_position_count"] = 0


def test_stat_drain_cannot_omit_a_tail_from_an_intact_close() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    _omit_stat_drain_tail(drain)
    _stat_close_recommit_drain(drain)
    assert EvidenceConsumerDrainCompletion.model_validate(drain).completion == "terminal_complete"

    with pytest.raises(ValueError, match="drain must include the exact launched positions"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


def test_stat_close_and_drain_cannot_agree_to_omit_a_launched_tail() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    _omit_stat_drain_tail(drain)
    close["launched_positions"].remove(6)
    close["launched_position_set_digest"] = drain["launched_position_set_digest"]
    _stat_close_commit(close)
    _stat_close_rebind_reference(
        drain,
        artifact_digest=close["self_digest"],
        file_digest=_stat_file_sha256(_stat_close_ascii_bytes(close)),
    )
    StatisticalBundleCloseReceipt.model_validate(close)
    assert EvidenceConsumerDrainCompletion.model_validate(drain).completion == "terminal_complete"

    with pytest.raises(
        ValueError, match="close differs from the trusted launched-position inventory"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)
    with pytest.raises(
        ValueError, match="close differs from the trusted launched-position inventory"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


@pytest.mark.parametrize("changed", ["positions", "digest"])
def test_stat_close_requires_the_full_launched_set_commitment(changed: str) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    if changed == "positions":
        close["launched_positions"].remove(6)
    else:
        close["launched_position_set_digest"] = _OTHER_DIGEST
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(
        ValueError, match="close differs from the trusted launched-position inventory"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_requires_launch_inventory_for_its_exact_registration() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    launch_inventory = _stat_fixture_launch_inventory_pin().model_dump()
    launch_inventory["registration_digest"] = _OTHER_DIGEST
    with pytest.raises(ValueError, match="launch inventory pin differs from the registration"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=_stat_fixture_compiler_registry_bytes(),
            compiler_registry_pin=_stat_fixture_compiler_registry_pin(),
            launch_inventory_pin=FixtureLaunchInventoryPin.model_validate(launch_inventory),
        )


def _replace_fixture_checkpoint(close: dict[str, Any], checkpoint: dict[str, Any]) -> None:
    _stat_close_commit(checkpoint)
    close["final_checkpoint_digest"] = checkpoint["self_digest"]
    close["atomic_close_publication_intent"]["final_checkpoint_digest"] = checkpoint["self_digest"]
    _stat_close_commit(close)
    StatisticalCheckpoint.model_validate(checkpoint)
    StatisticalBundleCloseReceipt.model_validate(close)


def test_stat_close_rejects_a_wrong_declared_bet_even_with_correct_wealth() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    state = checkpoint["endpoints"][0]["d1"]["pass_state"]
    # The original zero outcomes and margin require the second batch's bet to be -1.
    # Change only its declaration and retain the correct bounds and crossing.
    state["batch_bets"][1]["bet"]["denominator"] = "3"
    _replace_fixture_checkpoint(close, checkpoint)

    with pytest.raises(ValueError, match="D1 declared bet differs from exact replay"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_directional_replay_does_not_cross_at_exact_wealth_equality() -> None:
    _, checkpoint, _, _, _ = _stat_close_fixtures()
    state = checkpoint["endpoints"][0]["d1"]["pass_state"]
    state["first_crossing"] = None

    # The first batch has unit wealth. The two remaining factors of 3/2
    # take it to exactly 9/4, the threshold at alpha 4/9.
    _verify_directional_history(
        DirectionalReplayState.model_validate(state), margin=Fraction(1, 2), alpha=Fraction(4, 9)
    )


@pytest.mark.parametrize(
    ("numerator", "denominator", "valid"),
    [("1", "1", False), ("3", "2", True), ("2", "1", False)],
    ids=["too-low", "exact", "too-high"],
)
def test_stat_directional_replay_checks_historical_wealth_separately(
    numerator: str, denominator: str, valid: bool
) -> None:
    _, checkpoint, _, _, _ = _stat_close_fixtures()
    state = checkpoint["endpoints"][0]["d1"]["pass_state"]
    state["first_crossing"] = None
    state["consumed_values"][-1]["numerator"] = "1"
    # After the first batch the two factors are 3/2 and 1/2. The current
    # wealth is 3/4, and the historical maximum is 3/2 before the decline.
    for bound in ("lower", "upper"):
        state["current_wealth"][bound].update(numerator="3", denominator="4")
        state["historical_maximum"][bound].update(numerator=numerator, denominator=denominator)
    validated = DirectionalReplayState.model_validate(state)

    if valid:
        _verify_directional_history(validated, margin=Fraction(1, 2), alpha=Fraction(9, 20))
    else:
        with pytest.raises(ValueError, match="D1 historical maximum differs from exact replay"):
            _verify_directional_history(validated, margin=Fraction(1, 2), alpha=Fraction(9, 20))


@pytest.mark.parametrize("start", [0, 3], ids=["all-values", "crossing-batch-values"])
def test_stat_close_rejects_a_crossing_contradicted_by_ordered_outcomes(start: int) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    state = checkpoint["endpoints"][0]["d1"]["pass_state"]
    for value in state["consumed_values"][start:]:
        value["numerator"] = "1"
    _replace_fixture_checkpoint(close, checkpoint)

    with pytest.raises(
        ValueError, match="D1 (declared bet|current wealth) differs from exact replay"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


@pytest.mark.parametrize(
    ("lower", "denominator", "crossing_supported"),
    [("1", "1", False), ("20", "9", False), ("223", "100", True)],
    ids=["straddles", "touches", "strictly-above"],
)
def test_stat_close_requires_strict_lower_witness_for_a_crossing(
    lower: str, denominator: str, crossing_supported: bool
) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    summary = checkpoint["endpoints"][0]["d1"]["pass_state"]["historical_maximum"]
    summary.update(
        assurance="certified_enclosure",
        lower={"numerator": lower, "denominator": denominator, "representation": "rational"},
        enclosure_certificate_digest=_OTHER_DIGEST,
    )
    _replace_fixture_checkpoint(close, checkpoint)

    if crossing_supported:
        assert (
            _validate_stat_fixture_close_and_drain(
                registration, checkpoint, close
            ).authorization_effect
            == "none"
        )
    else:
        with pytest.raises(ValueError, match="D1 historical lower bound must strictly exceed"):
            _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_directional_replay_keeps_a_fail_crossing_despite_incomplete_report() -> None:
    _, checkpoint, _, _, _ = _stat_close_fixtures()
    state = checkpoint["endpoints"][0]["d1"]["pass_state"]
    state["direction"] = "FAIL"
    state["batch_bets"][1]["bet"]["numerator"] = "1"
    for value in state["consumed_values"]:
        value["numerator"] = "1"
    # With margin 1/2 the mirrored history has a zero first batch and two
    # factors of 3/2, so FAIL first exceeds 20/9 at position five.
    _verify_directional_history(
        DirectionalReplayState.model_validate(state), margin=Fraction(1, 2), alpha=Fraction(9, 20)
    )

    state["first_crossing"] = None
    state["current_wealth"]["work_status"] = "NUMERIC_RESOLUTION_INSUFFICIENT"
    state["historical_maximum"]["work_status"] = "NUMERIC_RESOLUTION_INSUFFICIENT"
    with pytest.raises(ValueError, match="D1 first crossing differs from exact replay"):
        _verify_directional_history(
            DirectionalReplayState.model_validate(state),
            margin=Fraction(1, 2),
            alpha=Fraction(9, 20),
        )


def test_stat_close_requires_the_entire_registered_consumer_set() -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    close["consumer_instances"] = [
        row
        for row in close["consumer_instances"]
        if row["consumer_kind"] != negative["tail_consumer_kind"]
    ]
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close consumer registry differs from the registered"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_requires_the_independently_pinned_registry_bytes() -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    context = json.loads(_stat_fixture_compiler_registry_bytes())
    context["consumer_instances"] = [
        row
        for row in context["consumer_instances"]
        if row["consumer_type"]["consumer_kind"] != negative["tail_consumer_kind"]
    ]
    FixtureCompilerRegistry.model_validate(context)

    with pytest.raises(ValueError, match="compiler registry file differs from the trusted SHA-256"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=_stat_close_ascii_bytes(context),
            compiler_registry_pin=_stat_fixture_compiler_registry_pin(),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


def test_stat_close_rejects_duplicate_consumers_in_the_pinned_registry() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    context = json.loads(_stat_fixture_compiler_registry_bytes())
    context["consumer_instances"].append(context["consumer_instances"][0])
    raw = _stat_close_ascii_bytes(context)

    with pytest.raises(ValueError, match="compiler registry repeats a consumer identity"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=raw,
            compiler_registry_pin=_test_compiler_registry_pin_for(raw),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


@pytest.mark.parametrize(
    "raw",
    [bytearray(b"{}"), b"", b" " * (64 * 1024 + 1)],
    ids=["mutable-buffer", "empty", "above-limit"],
)
def test_stat_close_requires_bounded_exact_registry_bytes(raw: Any) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    with pytest.raises(ValueError, match="compiler registry requires bounded nonempty bytes"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=raw,
            compiler_registry_pin=_test_compiler_registry_pin_for(raw),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


def test_stat_close_accepts_registry_at_the_byte_limit() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    raw = _stat_fixture_compiler_registry_bytes().ljust(64 * 1024, b" ")
    result = validate_fixture_close_and_drain(
        registration,
        checkpoint,
        close,
        compiler_registry_bytes=raw,
        compiler_registry_pin=_test_compiler_registry_pin_for(raw),
        launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
    )
    assert result.registration_decision_prefix == 5
    assert result.authorization_effect == "none"


@pytest.mark.parametrize("field", ["registration_digest", "compiler_registry_digest"])
def test_stat_close_requires_the_manifest_pin_for_the_selected_registration(field: str) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    pin = FixtureCompilerRegistryPin.model_validate(
        _stat_fixture_compiler_registry_pin().model_dump() | {field: _OTHER_DIGEST}
    )
    with pytest.raises(ValueError, match="compiler registry pin differs from the registration"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=_stat_fixture_compiler_registry_bytes(),
            compiler_registry_pin=pin,
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


@pytest.mark.parametrize("field", ["registration_digest", "compiler_registry_digest"])
def test_stat_close_requires_registry_context_for_the_selected_registration(field: str) -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    context = json.loads(_stat_fixture_compiler_registry_bytes())
    context[field] = negative["substituted_digest"]
    raw = _stat_close_ascii_bytes(context)

    with pytest.raises(ValueError, match="compiler registry context differs from the registration"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            compiler_registry_bytes=raw,
            compiler_registry_pin=_test_compiler_registry_pin_for(raw),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


@pytest.mark.parametrize(
    "field",
    [
        "compiler_derivation_digest",
        "consumer_contract_digest",
        "nullable_projection_contract_digest",
    ],
)
def test_stat_close_requires_registered_consumer_provenance(field: str) -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    close["consumer_instances"][0][field] = negative["substituted_digest"]
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close consumer registry differs from the registered"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_checks_the_protected_self_digest() -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    close["self_digest"] = negative["substituted_digest"]
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="fixture self digest differs"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_cannot_change_the_declared_compiler_registry_digest() -> None:
    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    close["compiler_consumer_registry_digest"] = negative["substituted_digest"]
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close changes the registered .*registry"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


@pytest.mark.parametrize(
    ("section", "field", "replacement"),
    [
        ("protocol", "quarantine_protocol_digest", _OTHER_DIGEST),
        ("schedule", "maximum_in_flight", 1),
        ("work_profile", "maximum_wall_seconds", 13),
    ],
)
def test_stat_close_requires_registered_checkpoint_controls(
    section: str, field: str, replacement: object
) -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    assert checkpoint[section][field] != replacement
    checkpoint[section][field] = replacement
    _stat_close_commit(checkpoint)
    StatisticalCheckpoint.model_validate(checkpoint)
    close["final_checkpoint_digest"] = checkpoint["self_digest"]
    close["atomic_close_publication_intent"]["final_checkpoint_digest"] = checkpoint["self_digest"]
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close changes the registered .*protocol, schedule"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_requires_the_registered_horizon() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    close["horizon"] = registration["schedule"]["horizon"] + 1
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close changes the registered lifecycle"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_requires_the_registered_lifecycle_predecessor() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    close["predecessor_ledger_entry_digest"] = _OTHER_DIGEST
    intent = close["atomic_close_publication_intent"]
    intent["expected_lifecycle_ledger_entry_digest"] = _OTHER_DIGEST
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close changes the registered lifecycle"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_requires_checkpoint_lifecycle_to_match_registration() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    checkpoint["registration_lifecycle"] = "closed"
    _stat_close_commit(checkpoint)
    StatisticalCheckpoint.model_validate(checkpoint)
    close["final_checkpoint_digest"] = checkpoint["self_digest"]
    close["atomic_close_publication_intent"]["final_checkpoint_digest"] = checkpoint["self_digest"]
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close changes the registered lifecycle"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


def test_stat_close_rejects_a_different_crossing_certificate() -> None:
    registration, checkpoint, close, _, _ = _stat_close_fixtures()
    close["endpoint_vector"][0]["pass_crossing"]["crossing_certificate_digest"] = _OTHER_DIGEST
    _stat_close_commit(close)
    StatisticalBundleCloseReceipt.model_validate(close)

    with pytest.raises(ValueError, match="close endpoint state or crossing differs"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


@pytest.mark.parametrize("field", ["source_identity", "source_evidence_digest"])
def test_stat_drain_requires_the_checkpoint_source_binding(field: str) -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    cluster = checkpoint["ordered_clusters"][0]
    if field == "source_identity":
        cluster[field]["event_id"] = "fixture-mismatched-event"
    else:
        cluster[field] = _OTHER_DIGEST
    _stat_close_commit(checkpoint)
    StatisticalCheckpoint.model_validate(checkpoint)

    close["final_checkpoint_digest"] = checkpoint["self_digest"]
    close["atomic_close_publication_intent"]["final_checkpoint_digest"] = checkpoint["self_digest"]
    _stat_close_commit(close)
    _stat_close_rebind_reference(
        drain,
        artifact_digest=close["self_digest"],
        file_digest="sha256:" + hashlib.sha256(_stat_close_ascii_bytes(close)).hexdigest(),
    )

    with pytest.raises(ValueError, match="drain substitutes a consumed position identity or batch"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


def test_stat_drain_requires_the_original_close_bytes() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    with pytest.raises(ValueError, match="drain validation requires the original close"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            close,
            drain,
            compiler_registry_bytes=_stat_fixture_compiler_registry_bytes(),
            compiler_registry_pin=_stat_fixture_compiler_registry_pin(),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


def test_stat_drain_rejects_noncanonical_close_bytes_with_identical_fields() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    original = (_FIXTURES / "close-drain" / "close.json").read_bytes()
    noncanonical = original + b"\n"
    assert json.loads(noncanonical) == close
    with pytest.raises(
        ValueError, match="statistical close fixture original bytes must be canonical"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, noncanonical, drain)


def test_stat_close_rejects_original_bytes_over_the_fixture_limit() -> None:
    registration, checkpoint, _, _, _ = _stat_close_fixtures()
    with pytest.raises(
        ValueError, match="statistical close fixture exceeds maximum supported size"
    ):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, b" " * (1024 * 1024 + 1))


def test_stat_drain_requires_the_exact_compiler_receipt_metadata() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    context = json.loads(_stat_fixture_compiler_registry_bytes())
    context["consumer_instances"][0]["compiler_receipt"]["signer_key_id"] = "fixture-other-key"
    raw = _stat_close_ascii_bytes(context)

    with pytest.raises(ValueError, match="drain consumer registry differs from the registered"):
        validate_fixture_close_and_drain(
            registration,
            checkpoint,
            _stat_close_ascii_bytes(close),
            drain,
            compiler_registry_bytes=raw,
            compiler_registry_pin=_test_compiler_registry_pin_for(raw),
            launch_inventory_pin=_stat_fixture_launch_inventory_pin(),
        )


def test_stat_drain_requires_the_exact_registration() -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    drain["registration_digest"] = _OTHER_DIGEST
    position_digests = {}
    for position in drain["launched_positions"]:
        old_digest = _stat_close_digest("evidence-launched-position/v1", position)
        position["registration_digest"] = _OTHER_DIGEST
        position_digests[old_digest] = _stat_close_digest("evidence-launched-position/v1", position)
    for row in drain["latest_dispositions"]:
        row["launched"]["registration_digest"] = _OTHER_DIGEST
        result = row["terminal_result"]
        result["launched_position_digest"] = position_digests[result["launched_position_digest"]]
    for row in [*drain["terminal_result_registry"], *drain["matrix"]]:
        row["launched_position_digest"] = position_digests[row["launched_position_digest"]]

    # Keep the launched set, close reference and embedded digests coherent so
    # the registered identity is the only cross-artifact check that can reject.
    drain["launched_positions"].sort(key=_stat_close_ascii_bytes)
    launched_set = _stat_close_digest(
        "evidence-launched-position-set/v1", drain["launched_positions"]
    )
    drain["launched_position_set_digest"] = launched_set
    close["launched_position_set_digest"] = launched_set
    _stat_close_commit(close)
    _stat_close_rebind_reference(
        drain,
        artifact_digest=close["self_digest"],
        file_digest=_stat_file_sha256(_stat_close_ascii_bytes(close)),
    )
    StatisticalBundleCloseReceipt.model_validate_json(_stat_close_ascii_bytes(close))
    EvidenceConsumerDrainCompletion.model_validate_json(_stat_close_ascii_bytes(drain))

    with pytest.raises(ValueError, match="drain must reference the exact close"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


@pytest.mark.parametrize("binding", ["claim-manifest", "close-signer"])
def test_stat_drain_requires_registered_subject_and_close_signer(binding: str) -> None:
    registration, checkpoint, close, drain, _ = _stat_close_fixtures()
    if binding == "claim-manifest":
        drain["required_claim_manifest_digest"] = _OTHER_DIGEST
        for row in drain["latest_dispositions"]:
            row["required_claim_manifest_digest"] = _OTHER_DIGEST
    else:
        reference = drain["statistical_close_receipt"]
        reference["signer_person_id"] = "fixture-other-signer"
        for row in drain["latest_dispositions"]:
            if row["context"]["context_kind"] == "statistical":
                row["context"]["close_receipt"] = reference
    _stat_close_recommit_drain(drain)
    EvidenceConsumerDrainCompletion.model_validate_json(_stat_close_ascii_bytes(drain))

    with pytest.raises(ValueError, match="drain must reference the exact close"):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


def test_stat_close_accepts_complete_drain_with_no_terminal_veto() -> None:

    registration, checkpoint, close, drain, negative = _stat_close_fixtures()
    row = _stat_close_tail_row(drain, negative)
    row.update(disposition="consumed", authorization_effect="none")
    row["dimensions"]["conclusion"] = "supported"
    terminal = row["terminal_result"]
    terminal["dimensions"]["conclusion"] = "supported"
    for result in drain["terminal_result_registry"]:
        if result["result"]["artifact_digest"] == terminal["result"]["artifact_digest"]:
            result["dimensions"]["conclusion"] = "supported"
    for count in drain["consumer_counts"]:
        if count["consumer_instance_id"] == row["consumer"]["consumer_instance_id"]:
            count["consumed_position_count"] += 1
    drain["consumer_counts"].sort(key=_stat_close_ascii_bytes)
    drain.update(completion="terminal_complete", authorization_effect="none")
    _stat_close_recommit_drain(drain)
    result = _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)
    assert result.drain_completion == "terminal_complete"
    assert result.authorization_effect == "none"


@pytest.mark.parametrize("reference", ["registration_digest", "final_checkpoint_digest"])
def test_stat_close_cannot_rebind_recommitted_prior_record(reference: str) -> None:

    registration, checkpoint, close, _, negative = _stat_close_fixtures()
    close[reference] = negative["substituted_digest"]
    if reference == "final_checkpoint_digest":
        close["atomic_close_publication_intent"][reference] = close[reference]
    _stat_close_commit(close)
    require_v1_root_self_digest(close["contract_id"], close)
    with pytest.raises(ValueError):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close)


@pytest.mark.parametrize(
    ("replace", "expected_error"),
    [
        ("semantic", "drain must reference the exact close"),
        ("file", "drain must reference the exact close"),
        ("compiler-projection", "close consumer registry differs"),
        ("launch-tail", "drain must include the exact launched positions"),
        ("launch-digest", "drain must include the exact launched positions"),
    ],
)
def test_stat_drain_requires_exact_close_and_compiler_binding(
    replace: str, expected_error: str
) -> None:

    registration, checkpoint, close, drain, negative = _stat_close_fixtures()
    if replace == "compiler-projection":
        close["consumer_instances"][0]["claim_id"] = negative["substituted_claim_id"]
    elif replace == "launch-tail":
        close["launched_positions"].remove(negative["missing_tail_position"])
    elif replace == "launch-digest":
        close["launched_position_set_digest"] = _OTHER_DIGEST
    _stat_close_commit(close)
    require_v1_root_self_digest(close["contract_id"], close)
    digest = "sha256:" + hashlib.sha256(_stat_close_ascii_bytes(close)).hexdigest()
    _stat_close_rebind_reference(
        drain,
        artifact_digest=negative["substituted_digest"]
        if replace == "semantic"
        else close["self_digest"],
        file_digest=negative["substituted_digest"] if replace == "file" else digest,
    )
    require_v1_root_self_digest(drain["contract_id"], drain)
    StatisticalBundleCloseReceipt.model_validate(close)
    EvidenceConsumerDrainCompletion.model_validate(drain)
    with pytest.raises(ValueError, match=expected_error):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


@pytest.mark.parametrize("invalid", ["missing", "pending", "hide-veto"])
def test_stat_drain_cannot_ignore_post_prefix_terminal_cell(invalid: str) -> None:

    registration, checkpoint, close, drain, negative = _stat_close_fixtures()
    row = _stat_close_tail_row(drain, negative)
    if invalid == "missing":
        drain["matrix"] = [
            item
            for item in drain["matrix"]
            if item["latest_disposition_digest"] != row["self_digest"]
        ]
    elif invalid == "pending":
        row.update(disposition="pending", terminal_result=None, authorization_effect="pending")
        row["dimensions"].update(execution_status="pending", conclusion="not_evaluated")
    else:
        drain.update(completion="terminal_complete", authorization_effect="none")
    _stat_close_recommit_drain(drain)
    with pytest.raises(ValueError):
        _validate_stat_fixture_close_and_drain(registration, checkpoint, close, drain)


@pytest.mark.parametrize(
    ("record_index", "field", "limit"),
    [
        (1, "ordered_clusters", 64),
        (2, "launched_positions", 64),
        (2, "consumer_instances", 8),
        (3, "consumer_registry", 8),
        (3, "matrix", 512),
    ],
)
def test_stat_close_and_drain_apply_fixture_bounds_before_validation(
    record_index: int, field: str, limit: int
) -> None:
    *chain, _ = _stat_close_fixtures()
    chain[record_index][field] = [None] * (limit + 1)
    with pytest.raises(ValueError, match=f"{field} exceeds the selected fixture limit"):
        _validate_stat_fixture_close_and_drain(*chain)
