"""Field-level evidence for implemented v1 values, not complete-set acceptance."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from typing import Annotated, Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import Field, ValidationError

from agent_assure.canonical import v1 as canonical_v1
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema import v1_authorization as matching_wire
from agent_assure.schema import v1_product as product_wire
from agent_assure.schema import v1_release as release_wire
from agent_assure.schema import v1_rollback as rollback_wire
from agent_assure.schema import v1_statistics as statistical_wire
from agent_assure.schema.v1_base import (
    MAX_V1_WIRE_COLLECTION,
    MAX_V1_WIRE_DEPTH,
    MAX_V1_WIRE_TEXT_BYTES,
    V1_SCHEMA_CONTRACT_IDS,
    V1_WRITER_SCHEMA_VERSION,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1Tuple,
    V1UtcTime,
    require_bounded_wire_value,
)
from agent_assure.schema.v1_identity import (
    MAX_RUNTIME_SIGNED_CLAIM_BYTES,
    MODEL_IDENTITY_MAX_CHAIN,
    MODEL_IDENTITY_MAX_CLAIMS,
    RUNTIME_SIGNATURE_SUBJECT_PROFILES,
    ModelIdentity,
    RuntimeDsseEnvelope,
    RuntimeSignedClaim,
    SignatureEnvelope,
    SourceEventIdentity,
)


def test_model_identity_root_digest_profile_rejects_a_stale_claim() -> None:
    contract = "model-identity/v1"
    value = _model_identity_payload()
    projection = canonical_v1.model_identity_projection_bytes(value)
    independently_projected = json.dumps(
        {key: item for key, item in value.items() if key != "self_digest"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    assert projection == independently_projected
    expected = (
        "sha256:"
        + hashlib.sha256(b"agent-assure:model-identity/v1\0" + independently_projected).hexdigest()
    )
    assert canonical_v1.v1_root_projection_bytes(contract, value) == projection
    assert canonical_v1.v1_root_digest(contract, value) == expected
    value["self_digest"] = expected
    canonical_v1.require_v1_root_self_digest(contract, value)

    changed = copy.deepcopy(value)
    changed["limitations"].append("Additional scoped limitation.")
    with pytest.raises(ValueError, match="self-digest"):
        canonical_v1.require_v1_root_self_digest(contract, changed)
    with pytest.raises(ValueError, match="mismatched exact identity"):
        canonical_v1.v1_root_digest("signature-envelope/v1", value)


def test_signature_envelope_root_digest_binds_actual_signature_bytes() -> None:
    contract = "signature-envelope/v1"
    value = _envelope()
    projection = canonical_v1.signature_envelope_projection_bytes(value)
    independently_projected = json.dumps(
        {key: item for key, item in value.items() if key != "self_digest"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    assert projection == independently_projected
    expected = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:signature-envelope/v1\0" + independently_projected
        ).hexdigest()
    )
    assert canonical_v1.v1_root_digest(contract, value) == expected
    value["self_digest"] = expected
    canonical_v1.require_v1_root_self_digest(contract, value)

    changed = copy.deepcopy(value)
    changed["dsse"]["signatures"][0]["sig"] = base64.b64encode(b"\xfc" * 64).decode("ascii")
    with pytest.raises(ValueError, match="self-digest"):
        canonical_v1.require_v1_root_self_digest(contract, changed)


def test_v1_root_digest_rejects_unknown_or_incomplete_profiles() -> None:
    with pytest.raises(ValueError, match="no reviewed digest profile"):
        canonical_v1.v1_root_digest("unknown-contract/v1", {"contract_id": "unknown-contract/v1"})
    with pytest.raises(ValueError, match="missing or mismatched exact identity"):
        canonical_v1.v1_root_digest("dispatch-context/v1", {"contract_id": "dispatch-context/v1"})
    with pytest.raises(ValueError, match="plain JSON object"):
        canonical_v1.v1_root_digest("model-identity/v1", object())


def test_source_identity_has_a_domain_digest_without_an_embedded_claim() -> None:
    expected = "sha256:d38140e28d79a62dd78a4081cd494a87a8bed422b50b2770b5c2deaa6a70b7b3"
    assert canonical_v1.v1_root_digest("source-event-identity/v1", IDENTITY) == expected
    with pytest.raises(ValueError, match="source identity has no root self-digest claim"):
        canonical_v1.require_v1_root_self_digest("source-event-identity/v1", IDENTITY)


COMPONENTS = ("run_id", "producer_id", "producer_epoch", "event_id")
IDENTITY = {
    "identity_contract_id": "source-event-identity/v1",
    "run_id": "run",
    "producer_id": "producer",
    "producer_epoch": "epoch",
    "event_id": "event",
}
IDENTITY_SCHEMA = SourceEventIdentity.model_json_schema()


def _assert_rejected_by_model_and_schema(value: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        SourceEventIdentity.model_validate(value)
    assert not Draft202012Validator(IDENTITY_SCHEMA).is_valid(value)


def test_source_identity_schema_exposes_only_the_exact_required_value_fields() -> None:
    Draft202012Validator.check_schema(IDENTITY_SCHEMA)
    assert IDENTITY_SCHEMA["type"] == "object"
    assert IDENTITY_SCHEMA["additionalProperties"] is False
    assert set(IDENTITY_SCHEMA["properties"]) == set(IDENTITY)
    assert set(IDENTITY_SCHEMA["required"]) == set(IDENTITY)
    discriminator = IDENTITY_SCHEMA["properties"]["identity_contract_id"]
    assert discriminator["const"] == "source-event-identity/v1"
    assert "default" not in discriminator
    for field in COMPONENTS:
        declaration = IDENTITY_SCHEMA["properties"][field]
        assert declaration["type"] == "string"
        assert declaration["minLength"] == 1
        assert declaration["maxLength"] == 512


@pytest.mark.parametrize("field", tuple(IDENTITY))
def test_source_identity_never_supplies_a_missing_component(field: str) -> None:
    value = {key: item for key, item in IDENTITY.items() if key != field}
    _assert_rejected_by_model_and_schema(value)


@pytest.mark.parametrize("invalid", [None, True, 1, "source-event-identity/v2", ""])
def test_source_identity_requires_the_exact_discriminator(invalid: Any) -> None:
    _assert_rejected_by_model_and_schema({**IDENTITY, "identity_contract_id": invalid})


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("invalid", [None, False, True, 0, 1.5, b"id", ["id"], {"id": "value"}])
def test_source_identity_components_are_strict_strings(field: str, invalid: Any) -> None:
    _assert_rejected_by_model_and_schema({**IDENTITY, field: invalid})


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("text", ["", "x" * 513, "\U0001f9ea" * 513])
def test_source_identity_rejects_empty_or_oversized_components(field: str, text: str) -> None:
    _assert_rejected_by_model_and_schema({**IDENTITY, field: text})


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("text", ["x", "x" * 512, "\U0001f9ea" * 512])
def test_source_identity_bounds_count_characters_without_byte_truncation(
    field: str, text: str
) -> None:
    value = {**IDENTITY, field: text}
    parsed = SourceEventIdentity.model_validate(value)
    assert parsed.model_dump(mode="json") == value
    assert Draft202012Validator(IDENTITY_SCHEMA).is_valid(value)
    assert json.loads(parsed.model_dump_json()) == value


@pytest.mark.parametrize("field", ["artifact_kind", "schema_version", "self_digest", "signature"])
def test_source_identity_rejects_artifact_envelope_fields(field: str) -> None:
    _assert_rejected_by_model_and_schema({**IDENTITY, field: "not-part-of-this-identity"})


def test_source_identity_is_immutable_after_validation() -> None:
    parsed = SourceEventIdentity.model_validate(IDENTITY)
    with pytest.raises(ValidationError) as rejected:
        parsed.run_id = "replacement"
    assert rejected.value.errors()[0]["type"] == "frozen_instance"
    assert parsed.model_dump(mode="json") == IDENTITY


def test_source_identity_revalidates_constructed_instances_and_rejects_invalid_unicode() -> None:
    forged = SourceEventIdentity.model_construct(**{**IDENTITY, "run_id": "x" * 513})
    with pytest.raises(ValidationError):
        SourceEventIdentity.model_validate(forged)
    with pytest.raises(ValidationError):
        SourceEventIdentity.model_validate({**IDENTITY, "run_id": "\ud800"})


def test_source_identity_preserves_case_whitespace_and_non_normalized_unicode() -> None:
    value = {
        "identity_contract_id": "source-event-identity/v1",
        "run_id": " \tRun:|/ ",
        "producer_id": "\u00e9",
        "producer_epoch": "e\u0301",
        "event_id": "  ",
    }
    parsed = SourceEventIdentity.model_validate(value)
    assert parsed.producer_id != parsed.producer_epoch
    assert parsed.model_dump(mode="json") == value
    assert json.loads(parsed.model_dump_json()) == value
    assert Draft202012Validator(IDENTITY_SCHEMA).is_valid(value)
    assert parsed != SourceEventIdentity.model_validate(
        {**value, "run_id": value["run_id"].lower()},
    )


def test_source_identity_keeps_delimiter_collisions_distinct() -> None:
    first = SourceEventIdentity.model_validate({**IDENTITY, "run_id": "a:b", "producer_id": "c"})
    second = SourceEventIdentity.model_validate({**IDENTITY, "run_id": "a", "producer_id": "b:c"})
    assert ":".join([first.run_id, first.producer_id]) == ":".join(
        [second.run_id, second.producer_id],
    )
    assert first != second
    assert first.model_dump(mode="json") != second.model_dump(mode="json")


def test_source_identity_parses_json_without_normalizing_or_defaulting_fields() -> None:
    value = {**IDENTITY, "run_id": "e\u0301", "event_id": "\U0001f9ea" * 512}
    parsed = SourceEventIdentity.model_validate_json(json.dumps(value))
    assert parsed.model_dump(mode="json") == value
    missing = {key: item for key, item in value.items() if key != "identity_contract_id"}
    with pytest.raises(ValidationError):
        SourceEventIdentity.model_validate_json(json.dumps(missing))


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("invalid", [None, True, 1, "", "x" * 513])
def test_source_identity_json_input_retains_strict_component_bounds(
    field: str, invalid: Any
) -> None:
    value = {**IDENTITY, field: invalid}
    with pytest.raises(ValidationError):
        SourceEventIdentity.model_validate_json(json.dumps(value))
    assert not Draft202012Validator(IDENTITY_SCHEMA).is_valid(value)


class _CountValue(V1ClosedValue):
    count: V1Count


class _SequenceValue(V1ClosedValue):
    values: V1Tuple[V1Identifier]


class _TimeValue(V1ClosedValue):
    at_utc: V1UtcTime


class _DigestValue(V1ClosedValue):
    digest: V1Digest


@pytest.mark.parametrize(
    "value",
    [True, False, -1, 1.0, "1", 1 << 53, pytest.param(1 << 100_000, id="huge-integer")],
)
def test_v1_counts_reject_coercions_and_unsafe_integers(value: Any) -> None:
    with pytest.raises(ValidationError):
        _CountValue.model_validate({"count": value})


@pytest.mark.parametrize("value", [0, 1, (1 << 53) - 1])
def test_v1_counts_keep_exact_safe_integer_values(value: int) -> None:
    assert _CountValue.model_validate({"count": value}).count == value


def test_v1_wire_arrays_are_copied_without_reordering_or_mutable_aliases() -> None:
    original = ["b", "a"]
    parsed = _SequenceValue.model_validate({"values": original})
    original.append("c")
    assert parsed.values == ("b", "a")
    assert parsed.model_dump(mode="json") == {"values": ["b", "a"]}
    with pytest.raises(ValidationError):
        parsed.values = ("changed",)


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-10T00:00:00+00:00",
        "2026-11-10T00:00:00.1Z",
        "2026-02-30T00:00:00Z",
        "2026-11-10T00:00:00Z\n",
        "2026-11-10t00:00:00z",
    ],
)
def test_v1_utc_times_reject_invalid_or_nonprofile_spellings(value: str) -> None:
    with pytest.raises(ValidationError):
        _TimeValue.model_validate({"at_utc": value})


@pytest.mark.parametrize("value", ["2026-11-10T00:00:00Z", "2026-11-10T00:00:00.123456Z"])
def test_v1_utc_times_retain_the_exact_valid_spelling(value: str) -> None:
    assert _TimeValue.model_validate({"at_utc": value}).at_utc == value


def test_v1_utc_resource_pattern_rejects_a_trailing_newline_without_format_checker() -> None:
    schema = _TimeValue.model_json_schema()
    assert not Draft202012Validator(schema).is_valid({"at_utc": "2026-11-10T00:00:00Z\n"})


@pytest.mark.parametrize("value", ["sha256:" + "a" * 64, "sha256:" + "0" * 64])
def test_v1_digest_values_are_exact_bounded_strings(value: str) -> None:
    assert _DigestValue.model_validate({"digest": value}).digest == value


@pytest.mark.parametrize(
    "value",
    ["sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha256:" + "a" * 64 + "\n"],
)
def test_v1_digest_values_reject_noncanonical_forms(value: str) -> None:
    with pytest.raises(ValidationError):
        _DigestValue.model_validate({"digest": value})


def test_v1_wire_budget_rejects_cycles_and_depth_before_model_allocation() -> None:
    cycle: list[Any] = []
    cycle.append(cycle)
    with pytest.raises(ValueError, match="cycle"):
        require_bounded_wire_value(cycle)
    nested: object = None
    for _ in range(MAX_V1_WIRE_DEPTH + 1):
        nested = [nested]
    with pytest.raises(ValueError, match="depth"):
        require_bounded_wire_value(nested)


def test_v1_wire_budget_rejects_collection_and_text_overflow() -> None:
    with pytest.raises(ValueError, match="collection"):
        require_bounded_wire_value([None] * (MAX_V1_WIRE_COLLECTION + 1))
    with pytest.raises(ValueError, match="string"):
        require_bounded_wire_value("x" * (MAX_V1_WIRE_TEXT_BYTES + 1))
    with pytest.raises(ValueError, match="aggregate"):
        require_bounded_wire_value(["x" * (MAX_V1_WIRE_TEXT_BYTES // 2 + 1)] * 2)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 1.5, b"x", "\ud800"])
def test_v1_wire_budget_rejects_nonjson_or_invalid_scalar_values(value: Any) -> None:
    with pytest.raises(ValueError):
        require_bounded_wire_value({"value": value})


def test_v1_wire_budget_rejects_custom_objects_without_calling_their_methods() -> None:
    class Hostile:
        def __getattribute__(self, name: str) -> Any:
            raise AssertionError("caller-defined attribute access must never run")

    class HostileDict(dict[str, object]):
        def items(self) -> Any:
            raise AssertionError("caller-defined iteration must never run")

    for value in (Hostile(), HostileDict({"a": 1})):
        with pytest.raises(ValueError):
            require_bounded_wire_value(value)


def _projection_cases() -> list[tuple[type[Any], dict[str, Any]]]:
    approval = ["approval", {**IDENTITY, "event_id": "a"}]
    action = ["action", {**IDENTITY, "event_id": "x"}]
    graph = {
        "contract_id": "matching-graph/v1",
        "graph_role": "must",
        "accepted_facts_digest": "sha256:" + "0" * 64,
        "fixed_pair_universe_digest": "sha256:" + "1" * 64,
        "approval_vertex_keys": [approval],
        "action_vertex_keys": [action],
        "edges": [[approval, action]],
    }
    history = {
        "contract_id": "matching-history-projection/v1",
        "completion_domain_id": "strict-precedence-only/v1",
        "accepted_facts_digest": graph["accepted_facts_digest"],
        "fixed_pair_universe_digest": graph["fixed_pair_universe_digest"],
        "ordered_vertex_keys": [approval, action],
    }
    history_bytes = json.dumps(history, sort_keys=True, separators=(",", ":")).encode("ascii")
    history_digest = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-witness/v1\x00" + history_bytes,
        ).hexdigest()
    )
    universe = {
        "contract_id": "complete-pair-universe/v1",
        "approval_use_semantics": "allocation_feasibility",
        "edge_uncertainty_contract_id": "strict-precedence-only/v1",
        "vertex_identity_contract_id": "source-event-identity/v1",
        "approval_vertex_keys": [approval],
        "action_vertex_keys": [action],
        "fixed_non_order_eligible_pairs": [[approval, action]],
        "omitted_pairs_semantics": "fixed_ineligible",
        "fixed_pair_universe_complete": True,
    }
    candidates = {
        "contract_id": "matching-witness-candidate-set/v1",
        "completion_domain_id": history["completion_domain_id"],
        "accepted_facts_digest": history["accepted_facts_digest"],
        "fixed_pair_universe_digest": history["fixed_pair_universe_digest"],
        "candidates": [
            {
                "witness_class": "passing",
                "history_projection": history,
                "history_digest": history_digest,
            },
        ],
    }
    return [
        (matching_wire.CompletePairUniverseProjection, universe),
        (matching_wire.MatchingGraphProjection, graph),
        (matching_wire.MatchingHistoryProjection, history),
        (matching_wire.MatchingWitnessCandidateSetProjection, candidates),
    ]


def test_matching_candidate_set_rejects_opposing_classes_for_one_history() -> None:
    candidates = copy.deepcopy(_projection_cases()[-1][1])
    opposing = copy.deepcopy(candidates["candidates"][0])
    opposing["witness_class"] = "failing"
    candidates["candidates"].insert(0, opposing)
    with pytest.raises(ValidationError, match="conflicting bytes or witness classes"):
        matching_wire.MatchingWitnessCandidateSetProjection.model_validate(candidates)


@pytest.mark.parametrize("cycle_role", ["must", "may"])
def test_middle_certificate_rejects_opposing_direct_and_fallback_history_classes(
    cycle_role: str,
) -> None:
    """The certificate checks class consistency without claiming history admissibility."""
    projection_cases = _projection_cases()
    graph = projection_cases[1][1]
    approval = graph["approval_vertex_keys"][0]
    action = graph["action_vertex_keys"][0]
    passing = copy.deepcopy(projection_cases[-1][1]["candidates"][0])
    failing = copy.deepcopy(passing)
    failing["witness_class"] = "failing"
    failing_history = failing["history_projection"]
    failing_history["ordered_vertex_keys"] = [action, approval]
    failing["history_digest"] = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-witness/v1\x00" + canonical_bytes(failing_history)
        ).hexdigest()
    )
    required = failing if cycle_role == "must" else passing
    opposing = copy.deepcopy(passing if cycle_role == "must" else failing)
    opposing["witness_class"] = required["witness_class"]

    def middle_with_candidates(rows: list[dict[str, Any]]) -> dict[str, Any]:
        candidate_set = copy.deepcopy(projection_cases[-1][1])
        candidate_set["candidates"] = sorted(
            rows,
            key=lambda row: (
                row["witness_class"].encode("ascii"),
                bytes.fromhex(row["history_digest"].removeprefix("sha256:")),
                canonical_bytes(row["history_projection"]),
            ),
        )
        candidate_set_digest = (
            "sha256:"
            + hashlib.sha256(
                b"agent-assure:matching-witness-candidate-set/v1\x00"
                + canonical_bytes(candidate_set)
            ).hexdigest()
        )
        return {
            "kind": "unresolved-middle",
            "must_deficiency": {
                "graph_role": "must",
                "graph_digest": graph["fixed_pair_universe_digest"],
                "actions": [action],
                "neighbors": [],
                "deficiency": 1,
            },
            "may_matching": {
                "graph_role": "may",
                "graph_digest": graph["accepted_facts_digest"],
                "matching": [[approval, action]],
            },
            "unresolved_pairs": [[approval, action]],
            "failing_witness": failing,
            "passing_witness": passing,
            "cycles": [{"graph_role": cycle_role, "vertices": [action, approval, action]}],
            "fallback_candidates": candidate_set,
            "fallback_candidate_set_digest": candidate_set_digest,
            "method_completeness": "complete",
            "reason_code": None,
        }

    matching_wire.MiddleCaseCertificate.model_validate(middle_with_candidates([required]))
    with pytest.raises(
        ValidationError, match="matching history has conflicting bytes or witness classes"
    ):
        matching_wire.MiddleCaseCertificate.model_validate(
            middle_with_candidates([required, opposing])
        )


@pytest.mark.parametrize(("model", "payload"), _projection_cases())
def test_matching_projection_schemas_are_closed_required_and_roundtrip_plain_json(
    model: type[Any], payload: dict[str, Any]
) -> None:
    schema = model.model_json_schema()
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == set(payload)
    assert set(schema["required"]) == set(payload)
    assert "default" not in schema["properties"]["contract_id"]
    parsed = model.model_validate(payload)
    assert validator.is_valid(payload)
    assert parsed.model_dump(mode="json") == payload
    assert model.model_validate_json(json.dumps(payload)).model_dump(mode="json") == payload
    assert model.model_validate(parsed.model_dump(mode="json")) == parsed
    for missing in payload:
        invalid = {key: value for key, value in payload.items() if key != missing}
        with pytest.raises(ValidationError):
            model.model_validate(invalid)
        assert not validator.is_valid(invalid)
    for extra in ("artifact_kind", "schema_version", "self_digest", "completion_oracle_conclusion"):
        invalid = {**payload, extra: "not-in-projection"}
        with pytest.raises(ValidationError):
            model.model_validate(invalid)
        assert not validator.is_valid(invalid)


def test_matching_models_freeze_every_array_and_nested_identity() -> None:
    model, payload = _projection_cases()[1]
    parsed = model.model_validate(payload)
    assert type(parsed.edges) is tuple
    assert type(parsed.edges[0]) is tuple
    assert type(parsed.edges[0][0]) is tuple
    with pytest.raises(ValidationError):
        parsed.graph_role = "may"
    with pytest.raises(ValidationError):
        parsed.edges[0][0][1].run_id = "changed"
    payload["approval_vertex_keys"][0][1]["run_id"] = "caller-mutated"
    assert parsed.approval_vertex_keys[0][1].run_id == IDENTITY["run_id"]
    with pytest.raises(ValidationError):
        model.model_validate(parsed.model_dump(mode="python"))


@pytest.mark.parametrize("invalid", [False, 0, 1, "true", None])
def test_matching_pair_completeness_requires_actual_boolean_true(invalid: Any) -> None:
    model, payload = _projection_cases()[0]
    value = {**payload, "fixed_pair_universe_complete": invalid}
    with pytest.raises(ValidationError):
        model.model_validate(value)
    assert not Draft202012Validator(model.model_json_schema()).is_valid(value)


@pytest.mark.parametrize("field", ["approval_vertex_keys", "action_vertex_keys"])
def test_matching_vertex_bounds_are_structural_and_enforced(field: str) -> None:
    model, payload = _projection_cases()[1]
    kind = "approval" if field == "approval_vertex_keys" else "action"
    value = copy.deepcopy(payload)
    value["edges"] = []
    value[field] = [[kind, {**IDENTITY, "event_id": f"v{index:03d}"}] for index in range(128)]
    assert model.model_validate(value).model_dump(mode="json") == value
    validator = Draft202012Validator(model.model_json_schema())
    assert validator.is_valid(value)
    value[field].append([kind, {**IDENTITY, "event_id": "v128"}])
    with pytest.raises(ValidationError):
        model.model_validate(value)
    assert not validator.is_valid(value)


@pytest.mark.parametrize("invalid", ["sha256:" + "A" * 64, "sha256:" + "0" * 63, "0" * 64])
def test_matching_digests_require_exact_lowercase_prefixed_shape(invalid: str) -> None:
    model, payload = _projection_cases()[1]
    value = {**payload, "accepted_facts_digest": invalid}
    with pytest.raises(ValidationError):
        model.model_validate(value)
    assert not Draft202012Validator(model.model_json_schema()).is_valid(value)


class _BoundedSequenceValue(V1ClosedValue):
    values: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=2)]


def test_tuple_before_validator_preserves_collection_limits_in_generated_schema() -> None:
    schema = _BoundedSequenceValue.model_json_schema()
    row = schema["properties"]["values"]
    assert row["minItems"] == 1
    assert row["maxItems"] == 2
    assert "minLength" not in row and "maxLength" not in row
    validator = Draft202012Validator(schema)
    for values in ([], ["a", "b", "c"]):
        with pytest.raises(ValidationError):
            _BoundedSequenceValue.model_validate({"values": values})
        assert not validator.is_valid({"values": values})
    assert validator.is_valid({"values": ["a", "b"]})


@pytest.mark.parametrize(("numerator", "denominator"), [("0", "1"), ("-1", "2"), ("1", "3")])
def test_rational_wire_preserves_exact_reduced_text(numerator: str, denominator: str) -> None:
    value = {"representation": "rational", "numerator": numerator, "denominator": denominator}
    parsed = V1ExactRational.model_validate(value)
    assert parsed.model_dump(mode="json") == value
    assert Draft202012Validator(V1ExactRational.model_json_schema()).is_valid(value)


@pytest.mark.parametrize(
    ("numerator", "denominator"),
    [
        ("0", "2"),
        ("2", "4"),
        ("-0", "1"),
        ("+1", "2"),
        ("01", "2"),
        ("1", "0"),
        ("1", "-2"),
        ("1", "02"),
        ("1\n", "2"),
        (True, "2"),
        (1, "2"),
    ],
)
def test_rational_wire_rejects_noncanonical_or_unreduced_values(
    numerator: Any, denominator: Any
) -> None:
    with pytest.raises(ValidationError):
        V1ExactRational.model_validate(
            {"representation": "rational", "numerator": numerator, "denominator": denominator},
        )


def test_rational_wire_bounds_strings_before_any_integer_arithmetic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_assure.schema import v1_base

    def forbidden(*_: object) -> int:
        raise AssertionError("oversized rational reached gcd")

    monkeypatch.setattr(v1_base, "gcd", forbidden)
    validator = Draft202012Validator(V1ExactRational.model_json_schema())
    for field in ("numerator", "denominator"):
        value = {"representation": "rational", "numerator": "1", "denominator": "2"}
        value[field] = "9" * 1025
        with pytest.raises(ValidationError):
            V1ExactRational.model_validate(value)
        assert not validator.is_valid(value)


_MODEL_DIGEST = "sha256:" + "a" * 64
_MODEL_OTHER_DIGEST = "sha256:" + "b" * 64
_MODEL_COMPONENT_NAMES = (
    "inference_configuration",
    "routing_revision",
    "system_policy_revision",
    "transformations",
    "tokenizer",
    "runtime",
    "tool_contract",
    "cache",
    "carryover_isolation",
    "execution_isolation",
)


def _model_identity_claim(kind: str, disposition: str = "eligible") -> dict[str, Any]:
    return {
        "claim_id": "claim-" + kind,
        "claim_kind": kind,
        "statistical_method_contract_id": {
            "stable_b1": "uniform-beta-binomial/v1",
            "stable_d1": "bounded-mean-directional-e/v1",
        }.get(
            kind,
        ),
        "disposition": disposition,
        "policy_digest": _MODEL_DIGEST,
        "supporting_record_digests": [_MODEL_DIGEST],
        "reason_codes": (
            [] if disposition == "eligible" else ["PROVIDER_IDENTITY_NOT_RELEASE_BEARING"]
        ),
        "limitations": (
            [] if disposition == "eligible" else ["Identity remains nonauthorizing data."]
        ),
    }


def _model_identity_payload(
    identity_class: str = "provider_attested_immutable_revision",
) -> dict[str, Any]:
    component = {
        "availability": "available",
        "reference_contract_id": "synthetic-identity-component/v1",
        "subject_digest": _MODEL_DIGEST,
        "source_evidence_digest": _MODEL_DIGEST,
    }
    envelope = {name: copy.deepcopy(component) for name in _MODEL_COMPONENT_NAMES}
    window = {"started_at_utc": "2026-11-10T12:00:00Z", "ended_at_utc": "2026-11-10T12:01:00Z"}
    if identity_class == "immutable_local_artifact":
        revision: dict[str, Any] = {
            "revision_kind": "local_artifact",
            "availability": "available",
            "artifact_digest": _MODEL_DIGEST,
        }
    elif identity_class == "provider_attested_immutable_revision":
        revision = {
            "revision_kind": "provider_serving_revision",
            "availability": "available",
            "serving_revision": "actual-serving-revision",
        }
    else:
        revision = {
            "revision_kind": "unavailable",
            "availability": "unavailable",
            "reason_code": "PROVIDER_SERVING_REVISION_UNAVAILABLE",
            "explanation": "Only a nonimmutable reported version or alias is observed.",
        }
    attestation: dict[str, Any] = {
        "availability": "available",
        "authority_kind": (
            "local_artifact_authority"
            if identity_class == "immutable_local_artifact"
            else "provider_serving_authority"
        ),
        "authority_id": "synthetic-authority-not-verified",
        "authority_admission_digest": _MODEL_DIGEST,
        "trust_snapshot_digest": _MODEL_DIGEST,
        "attestation_subject_digest": _MODEL_DIGEST,
        "signature_envelope_digest": _MODEL_DIGEST,
        "valid_from_utc": "2026-11-10T11:59:00Z",
        "valid_until_utc": "2026-11-10T12:02:00Z",
        "coverage": {
            "provider_id": "provider",
            "model_name": "model",
            "revision": copy.deepcopy(revision),
            "execution_envelope": copy.deepcopy(envelope),
            "execution_window": copy.deepcopy(window),
        },
        "chain_references": [
            {
                "subject_digest": _MODEL_DIGEST,
                "issuer_id": "synthetic-issuer",
                "signer_key_id": "synthetic-key",
                "authority_profile_digest": _MODEL_DIGEST,
                "trust_snapshot_digest": _MODEL_DIGEST,
                "signature_envelope_digest": _MODEL_DIGEST,
            },
        ],
    }
    tier3 = identity_class in {"provider_resolved_nonimmutable_version", "mutable_alias"}
    if tier3:
        attestation = {
            "availability": "unavailable",
            "reason_code": "PROVIDER_SERVING_ATTESTATION_UNAVAILABLE",
            "explanation": "Wrapper signatures do not attest hidden provider state.",
        }
    return {
        "contract_id": "model-identity/v1",
        "artifact_kind": "model-identity",
        "schema_version": "1.0.0rc1",
        "self_digest": _MODEL_DIGEST,
        "scope": {
            "candidate_subject_digest": _MODEL_DIGEST,
            "run_id": "run",
            "tenant_id": "tenant",
            "purpose_id": "identity-observation",
        },
        "provider_id": "provider",
        "model_name": "model",
        "identity_class": identity_class,
        "revision": revision,
        "reported_version": {
            "availability": "available",
            "reported_version": "reported-name-or-version",
            "source_evidence_digest": _MODEL_DIGEST,
        },
        "execution_envelope": envelope,
        "execution_window": window,
        "issued_at_utc": "2026-11-10T11:59:00Z",
        "expires_at_utc": "2026-11-10T12:03:00Z",
        "trust_snapshot_digest": _MODEL_DIGEST,
        "attestation": attestation,
        "observation_signature_references": [_MODEL_DIGEST],
        "consistency_evidence_references": [_MODEL_DIGEST],
        "claim_assessments": [
            _model_identity_claim("stable_b1", "advisory_only" if tier3 else "eligible"),
            _model_identity_claim("stable_d1", "advisory_only" if tier3 else "eligible"),
            _model_identity_claim("deterministic_temporal"),
        ],
        "limitations": [
            "Synthetic identity assertion; no independent trust verification supplied.",
        ],
        "authorization_effect": "none",
    }


@pytest.mark.parametrize(
    "identity_class",
    [
        "immutable_local_artifact",
        "provider_attested_immutable_revision",
        "provider_resolved_nonimmutable_version",
        "mutable_alias",
    ],
)
def test_model_identity_has_exact_four_classes_and_roundtrips_typed_data(
    identity_class: str,
) -> None:
    value = _model_identity_payload(identity_class)
    parsed = ModelIdentity.model_validate(value)
    assert parsed.model_dump(mode="json") == value
    assert ModelIdentity.model_validate_json(json.dumps(value)).model_dump(mode="json") == value
    schema = ModelIdentity.model_json_schema()
    Draft202012Validator.check_schema(schema)
    assert Draft202012Validator(schema).is_valid(value)
    assert parsed.authorization_effect == "none"


def test_model_identity_cannot_bind_its_own_future_candidate_manifest() -> None:
    value = _model_identity_payload()
    assert "candidate_subject_digest" in value["scope"]
    value["scope"]["candidate_manifest_digest"] = value["scope"].pop("candidate_subject_digest")
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


def test_model_identity_projection_uses_exact_domain_and_only_root_exclusion() -> None:
    from agent_assure.canonical.v1 import model_identity_digest, model_identity_projection_bytes

    value = _model_identity_payload()
    expected = {key: item for key, item in value.items() if key != "self_digest"}
    projection = model_identity_projection_bytes(value)
    assert projection == canonical_bytes(expected)
    assert model_identity_digest(value) == (
        "sha256:" + hashlib.sha256(b"agent-assure:model-identity/v1\x00" + projection).hexdigest()
    )
    changed = copy.deepcopy(value)
    changed["self_digest"] = _MODEL_OTHER_DIGEST
    assert model_identity_digest(changed) == model_identity_digest(value)
    changed["execution_envelope"]["runtime"]["subject_digest"] = _MODEL_OTHER_DIGEST
    changed["attestation"]["coverage"]["execution_envelope"]["runtime"]["subject_digest"] = (
        _MODEL_OTHER_DIGEST
    )
    assert model_identity_digest(changed) != model_identity_digest(value)


def test_canonical_entrypoints_reject_nested_constructed_values_before_serialization() -> None:
    from agent_assure.canonical.v1 import model_identity_projection_bytes

    value = _model_identity_payload()
    parsed = ModelIdentity.model_validate(value)
    value["scope"] = parsed.scope
    with pytest.raises(ValueError, match="plain JSON"):
        model_identity_projection_bytes(value)


def test_model_identity_root_and_every_nested_object_are_closed_without_defaults() -> None:
    schema = ModelIdentity.model_json_schema()
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(schema["properties"])
    assert schema["properties"]["contract_id"]["const"] == "model-identity/v1"
    assert schema["properties"]["artifact_kind"]["const"] == "model-identity"
    assert schema["properties"]["schema_version"]["const"] == "1.0.0rc1"
    for definition in [schema, *schema["$defs"].values()]:
        if definition.get("type") == "object":
            assert definition["additionalProperties"] is False
            assert set(definition["required"]) == set(definition["properties"])
            assert all("default" not in field for field in definition["properties"].values())


@pytest.mark.parametrize("field", tuple(_model_identity_payload()))
def test_model_identity_never_defaults_a_missing_root_field(field: str) -> None:
    value = _model_identity_payload()
    del value[field]
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)
    assert not Draft202012Validator(ModelIdentity.model_json_schema()).is_valid(value)


@pytest.mark.parametrize(
    "invalid",
    ["tier_2", "provider_wrapper_verified", "unknown", True, 2, None],
)
def test_model_identity_does_not_admit_new_classes(invalid: Any) -> None:
    value = _model_identity_payload()
    value["identity_class"] = invalid
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize(
    "identity_class",
    ["provider_resolved_nonimmutable_version", "mutable_alias"],
)
@pytest.mark.parametrize("kind", ["stable_b1", "stable_d1"])
def test_model_identity_tier3_cannot_promote_stable_claims_even_with_wrapper_and_consistency_refs(
    identity_class: str, kind: str
) -> None:
    value = _model_identity_payload(identity_class)
    value["claim_assessments"] = [_model_identity_claim(kind)]
    value["observation_signature_references"] = [_MODEL_DIGEST, _MODEL_OTHER_DIGEST]
    value["consistency_evidence_references"] = [_MODEL_DIGEST, _MODEL_OTHER_DIGEST]
    with pytest.raises(ValidationError, match="not release-bearing"):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize(
    "identity_class",
    ["provider_resolved_nonimmutable_version", "mutable_alias"],
)
def test_tier3_keeps_unknown_revision_and_attestation_with_separate_temporal_eligibility(
    identity_class: str,
) -> None:
    parsed = ModelIdentity.model_validate(_model_identity_payload(identity_class))
    assert parsed.revision.availability == "unavailable"
    assert parsed.attestation.availability == "unavailable"
    assert parsed.claim_assessments[2].claim_kind == "deterministic_temporal"
    assert parsed.claim_assessments[2].disposition == "eligible"
    for claim in parsed.claim_assessments[:2]:
        assert claim.disposition == "advisory_only"
        assert "PROVIDER_IDENTITY_NOT_RELEASE_BEARING" in claim.reason_codes


@pytest.mark.parametrize("field", ["revision", "attestation"])
def test_model_identity_tier3_cannot_copy_an_immutable_provider_branch(field: str) -> None:
    value = _model_identity_payload("mutable_alias")
    value[field] = _model_identity_payload()[field]
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize("component", _MODEL_COMPONENT_NAMES)
def test_model_identity_attestation_cannot_cover_only_weights_name_or_partial_envelope(
    component: str,
) -> None:
    value = _model_identity_payload()
    value["attestation"]["coverage"]["execution_envelope"][component] = {
        "availability": "unavailable",
        "reason_code": "UNAVAILABLE",
        "explanation": "Claim-relevant component unavailable.",
    }
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize("mutation", ["provider", "revision", "envelope", "window", "trust"])
def test_model_identity_attestation_must_bind_the_exact_typed_root_subject(mutation: str) -> None:
    value = _model_identity_payload()
    coverage = value["attestation"]["coverage"]
    if mutation == "provider":
        coverage["provider_id"] = "different"
    elif mutation == "revision":
        coverage["revision"]["serving_revision"] = "different"
    elif mutation == "envelope":
        coverage["execution_envelope"]["runtime"]["subject_digest"] = _MODEL_OTHER_DIGEST
    elif mutation == "window":
        coverage["execution_window"]["ended_at_utc"] = "2026-11-10T12:00:59Z"
    else:
        value["trust_snapshot_digest"] = _MODEL_OTHER_DIGEST
    with pytest.raises(ValidationError, match="coverage differs"):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_revision",
        "missing_attestation",
        "null_revision",
        "null_attestation",
        "extra",
        "false_classification",
    ],
)
def test_model_identity_no_missing_null_or_freeform_substitution(mutation: str) -> None:
    value = _model_identity_payload("mutable_alias")
    if mutation.startswith("missing_"):
        del value[mutation.removeprefix("missing_")]
    elif mutation.startswith("null_"):
        value[mutation.removeprefix("null_")] = None
    elif mutation == "extra":
        value["execution_envelope"]["runtime"]["arbitrary"] = {"anything": "allowed"}
    else:
        value["stationarity_proven"] = True
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


def test_model_identity_collections_copy_input_without_mutable_aliases() -> None:
    value = _model_identity_payload()
    parsed = ModelIdentity.model_validate(value)
    value["limitations"].append("later mutation")
    value["claim_assessments"][0]["limitations"].append("later mutation")
    value["attestation"]["chain_references"][0]["issuer_id"] = "later mutation"
    assert len(parsed.limitations) == 1
    assert parsed.claim_assessments[0].limitations == ()
    assert parsed.attestation.chain_references[0].issuer_id == "synthetic-issuer"
    with pytest.raises(ValidationError):
        parsed.model_name = "replacement"
    with pytest.raises(ValidationError):
        parsed.execution_window.ended_at_utc = "2026-11-10T12:00:30Z"


def test_model_identity_chain_and_claim_bounds_fail_before_unbounded_data() -> None:
    value = _model_identity_payload()
    value["attestation"]["chain_references"] *= MODEL_IDENTITY_MAX_CHAIN + 1
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)
    value = _model_identity_payload()
    value["claim_assessments"] *= MODEL_IDENTITY_MAX_CLAIMS + 1
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate_claim",
        "duplicate_chain",
        "unsorted_refs",
        "method_substitution",
        "missing_tier3_reason",
        "expired_window",
        "reversed_window",
    ],
)
def test_model_identity_crossfield_negatives(mutation: str) -> None:
    value = _model_identity_payload()
    if mutation == "duplicate_claim":
        value["claim_assessments"].append(copy.deepcopy(value["claim_assessments"][0]))
    elif mutation == "duplicate_chain":
        value["attestation"]["chain_references"] *= 2
    elif mutation == "unsorted_refs":
        value["observation_signature_references"] = [_MODEL_OTHER_DIGEST, _MODEL_DIGEST]
    elif mutation == "method_substitution":
        value["claim_assessments"][0]["statistical_method_contract_id"] = "unadmitted-method/v1"
    elif mutation == "missing_tier3_reason":
        value = _model_identity_payload("mutable_alias")
        value["claim_assessments"][0]["reason_codes"] = ["UNRELATED"]
    elif mutation == "expired_window":
        value["attestation"]["valid_until_utc"] = "2026-11-10T12:00:30Z"
    else:
        value["execution_window"]["ended_at_utc"] = "2026-11-10T11:59:00Z"
    with pytest.raises(ValidationError):
        ModelIdentity.model_validate(value)


_D = "sha256:" + "1" * 64
_OTHER = "sha256:" + "2" * 64
_TIME = "2026-11-10T20:00:00Z"


def _signed_claim() -> dict[str, object]:
    subject = "release-candidate-manifest/v1"
    domain, payload_type, projection_id = RUNTIME_SIGNATURE_SUBJECT_PROFILES[subject]
    return {
        "claim_format": "agent-assure-runtime-signed-claim/v1",
        "signature_profile": "signature-envelope/v1",
        "algorithm": "Ed25519",
        "authority_domain": "candidate",
        "subject_contract_id": subject,
        "subject_digest": _D,
        "subject_schema_digest": _D,
        "subject_projection_id": projection_id,
        "subject_projection_digest": _D,
        "signature_domain": domain + ":candidate",
        "payload_type": payload_type,
        "signature_policy_digest": _D,
        "scope_id": "scope:release",
        "scope_digest": _D,
        "tenant_id": "tenant:fixture",
        "candidate_digest": _D,
        "candidate_applicability_policy_digest": _D,
        "environment_id": "environment:fixture",
        "replay": {
            "replay_domain": "release:fixture",
            "replay_policy_digest": _D,
            "applicability": "required",
            "sequence": 0,
            "nonce": None,
            "nonapplicability_evidence_digest": None,
        },
        "time": {
            "trusted_decision_time": _TIME,
            "trusted_time_receipt_digest": _D,
            "event_time_requirement": "required",
            "authenticated_event_time": _TIME,
            "event_time_evidence_digest": _D,
            "event_time_policy_digest": _D,
            "event_time_nonapplicability_evidence_digest": None,
        },
        "signers": [
            {
                "signer_id": "signer:fixture",
                "issuer_id": "issuer:fixture",
                "key_id": "key:fixture",
                "key_snapshot_digest": _D,
                "trust_snapshot_digest": _D,
                "authority_policy_digest": _D,
                "role": "release_engineer",
                "scope_id": "scope:release",
                "scope_digest": _D,
                "tenant_id": "tenant:fixture",
                "key_valid_from": "2026-11-10T19:00:00Z",
                "key_valid_until": "2026-11-10T21:00:00Z",
                "revocation_state": "not_revoked",
                "revocation_evidence_digest": _D,
                "revocation_evaluated_at": _TIME,
                "revocation_effective_at": None,
            },
        ],
    }


def _envelope(claim: dict[str, object] | None = None) -> dict[str, object]:
    claim = _signed_claim() if claim is None else claim
    body = canonical_bytes(claim)
    return {
        "contract_id": "signature-envelope/v1",
        "artifact_kind": "signature-envelope",
        "schema_version": "1.0.0rc1",
        "self_digest": _D,
        "claim": claim,
        "payload_digest": "sha256:" + hashlib.sha256(body).hexdigest(),
        "dsse": {
            "payload": base64.b64encode(body).decode("ascii"),
            "payloadType": claim["payload_type"],
            "signatures": [
                {"keyid": "key:fixture", "sig": base64.b64encode(b"\xfb" * 64).decode("ascii")},
            ],
        },
    }


def test_signature_claim_instances_are_revalidated_against_algorithm_downgrades() -> None:
    claim = _signed_claim()
    claim["algorithm"] = "HMAC"
    value = _envelope(claim)
    value["claim"] = RuntimeSignedClaim.model_construct(**claim)
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_signature_projection_preserves_claim_transport_and_exact_domain() -> None:
    from agent_assure.canonical.v1 import (
        signature_envelope_digest,
        signature_envelope_projection_bytes,
    )

    value = _envelope()
    expected = {key: item for key, item in value.items() if key != "self_digest"}
    projection = signature_envelope_projection_bytes(value)
    assert projection == canonical_bytes(expected)
    assert signature_envelope_digest(value) == (
        "sha256:"
        + hashlib.sha256(b"agent-assure:signature-envelope/v1\x00" + projection).hexdigest()
    )
    changed = copy.deepcopy(value)
    changed["self_digest"] = _OTHER
    assert signature_envelope_digest(changed) == signature_envelope_digest(value)
    claim = _signed_claim()
    claim["subject_digest"] = _OTHER
    assert signature_envelope_digest(_envelope(claim)) != signature_envelope_digest(value)


def test_dummy_signature_structure_never_claims_crypto_eligibility() -> None:
    value = SignatureEnvelope.model_validate(_envelope())
    assert not hasattr(value, "verified")
    assert not hasattr(value, "authorized")
    assert isinstance(value.claim.signers, tuple)
    assert isinstance(value.dsse.signatures, tuple)
    with pytest.raises(ValidationError):
        value.claim.signers[0].role = "another_role"


@pytest.mark.parametrize("field", ["contract_id", "artifact_kind", "schema_version", "self_digest"])
def test_missing_root_identity_is_never_supplied(field: str) -> None:
    value = _envelope()
    del value[field]
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


@pytest.mark.parametrize("algorithm", ["HMAC-SHA256", "OpenSSH-SSHSIG", "Sigstore", "unknown"])
def test_runtime_profile_cannot_downgrade_algorithm(algorithm: str) -> None:
    claim = _signed_claim()
    claim["algorithm"] = algorithm
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))


@pytest.mark.parametrize(
    "field",
    [
        "signature_profile",
        "subject_schema_digest",
        "signature_policy_digest",
        "replay",
        "time",
        "candidate_digest",
    ],
)
def test_signed_context_presence_is_explicit_even_for_nullable_candidate(field: str) -> None:
    claim = _signed_claim()
    del claim[field]
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))


@pytest.mark.parametrize(
    "field",
    [
        "subject_digest",
        "subject_projection_digest",
        "signature_policy_digest",
        "candidate_applicability_policy_digest",
    ],
)
def test_rewriting_signed_digest_context_without_payload_change_is_rejected(field: str) -> None:
    value = _envelope()
    value["claim"][field] = _OTHER
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_type_confusion_and_untrusted_discovery_fields_are_rejected() -> None:
    claim = _signed_claim()
    claim["payload_type"] = "application/json"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))
    value = _envelope()
    value["claim"]["signers"][0]["key_discovery_url"] = "https://candidate.invalid/key"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_key_hint_cannot_select_a_different_unsigned_authority() -> None:
    value = _envelope()
    value["dsse"]["signatures"][0]["keyid"] = "key:other"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_missing_event_time_and_replay_nonapplicability_cannot_authorize_by_omission() -> None:
    claim = _signed_claim()
    claim["time"]["authenticated_event_time"] = None
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))
    claim = _signed_claim()
    claim["replay"].update(applicability="not_applicable", sequence=None)
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))


def test_revoked_context_needs_effective_time_but_does_not_become_verified() -> None:
    claim = _signed_claim()
    claim["signers"][0]["revocation_state"] = "revoked"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))
    claim["signers"][0]["revocation_effective_at"] = _TIME
    value = SignatureEnvelope.model_validate(_envelope(claim))
    assert value.claim.signers[0].revocation_state == "revoked"
    assert not hasattr(value, "verified")


def test_standard_and_urlsafe_transport_are_preserved_with_separate_container_identity() -> None:
    standard = _envelope()
    alternate = copy.deepcopy(standard)
    alternate["dsse"]["payload"] = base64.urlsafe_b64encode(
        canonical_bytes(alternate["claim"]),
    ).decode(
        "ascii",
    )
    alternate["dsse"]["signatures"][0]["sig"] = base64.urlsafe_b64encode(b"\xfb" * 64).decode(
        "ascii",
    )
    left = SignatureEnvelope.model_validate(standard)
    right = SignatureEnvelope.model_validate(alternate)
    assert left.payload_digest == right.payload_digest
    assert left.dsse.signatures[0].sig != right.dsse.signatures[0].sig
    assert right.dsse.signatures[0].sig == alternate["dsse"]["signatures"][0]["sig"]
    assert canonical_bytes(
        left.model_dump(mode="json", by_alias=True, exclude={"self_digest"}),
    ) != canonical_bytes(right.model_dump(mode="json", by_alias=True, exclude={"self_digest"}))


@pytest.mark.parametrize(
    "bad_sig",
    ["A" * 85 + "B==", "+-" + "A" * 84 + "==", "A" * 86, "!" * 88, "A" * 1000],
)
def test_noncanonical_padding_malformed_and_oversized_signature_are_rejected(bad_sig: str) -> None:
    value = _envelope()
    value["dsse"]["signatures"][0]["sig"] = bad_sig
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_duplicate_signature_key_cannot_fake_a_threshold() -> None:
    value = _envelope()
    value["dsse"]["signatures"] *= 2
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)


def test_subject_map_is_closed_complete_and_immutable() -> None:
    assert set(RUNTIME_SIGNATURE_SUBJECT_PROFILES) == set(V1_SCHEMA_CONTRACT_IDS)
    assert len(set(profile[0] for profile in RUNTIME_SIGNATURE_SUBJECT_PROFILES.values())) == 42
    assert len(set(profile[1] for profile in RUNTIME_SIGNATURE_SUBJECT_PROFILES.values())) == 42
    with pytest.raises(TypeError):
        RUNTIME_SIGNATURE_SUBJECT_PROFILES["unknown/v1"] = ("a", "b", "c")


def test_payload_digest_and_unknown_subject_are_not_opaque_success_strings() -> None:
    value = _envelope()
    value["payload_digest"] = _OTHER
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(value)
    claim = _signed_claim()
    claim["subject_contract_id"] = "candidate-owned-new-contract/v1"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))


@pytest.mark.parametrize(
    "bad_text",
    ["!" * 88, "+-" + "A" * 84 + "==", "A" * 85 + "B==", "A" * 86, "A" * 88, "A" * 86 + "==\n"],
)
def test_exported_schema_rejects_bad_signature_alphabet_padding_length_and_newline(
    bad_text: str,
) -> None:
    from jsonschema import Draft202012Validator

    value = _envelope()
    value["dsse"]["signatures"][0]["sig"] = bad_text
    assert list(
        Draft202012Validator(SignatureEnvelope.model_json_schema(by_alias=True)).iter_errors(value),
    )


@pytest.mark.parametrize("bad_text", ["!AAA", "+-AA", "QR==", "QQ=", "QQ==\n", "QQ== "])
def test_exported_schema_rejects_bad_payload_syntax_without_claiming_crypto_checks(
    bad_text: str,
) -> None:
    from jsonschema import Draft202012Validator

    value = _envelope()
    value["dsse"]["payload"] = bad_text
    assert list(
        Draft202012Validator(SignatureEnvelope.model_json_schema(by_alias=True)).iter_errors(value),
    )


def test_exported_schema_and_runtime_agree_on_decoded_payload_limit() -> None:
    value = _envelope()
    schema = SignatureEnvelope.model_json_schema(by_alias=True)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    maximum = MAX_RUNTIME_SIGNED_CLAIM_BYTES
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        at_limit = encode(b"\xff" * maximum).decode("ascii")
        cases = (
            (encode(b"\xff" * (maximum - 2)).decode("ascii"), None),
            (encode(b"\xff" * (maximum - 1)).decode("ascii"), None),
            (at_limit, None),
            (at_limit[:-2] + "9=", "pattern"),
            (encode(b"\xff" * (maximum + 1)).decode("ascii"), "pattern"),
            (encode(b"\xff" * (maximum + 2)).decode("ascii"), "maxLength"),
        )
        for payload, keyword in cases:
            value["dsse"]["payload"] = payload
            errors = [
                (tuple(error.absolute_path), error.validator)
                for error in validator.iter_errors(value)
            ]
            if keyword is None:
                assert errors == []
                assert RuntimeDsseEnvelope.model_validate(value["dsse"]).payload == payload
            else:
                assert errors == [(("dsse", "payload"), keyword)]
                with pytest.raises(ValidationError) as exc:
                    RuntimeDsseEnvelope.model_validate(value["dsse"])
                assert exc.value.errors()[0]["loc"] == ("payload",)


@pytest.mark.parametrize(
    "purpose",
    [
        "observation",
        "approval",
        "candidate",
        "qualification",
        "pilot",
        "channel",
        "aggregate_approval",
        "release_head",
    ],
)
def test_authority_purpose_is_bound_in_claim_and_signature_domain(purpose: str) -> None:
    claim = _signed_claim()
    claim["authority_domain"] = purpose
    claim["signature_domain"] = (
        RUNTIME_SIGNATURE_SUBJECT_PROFILES[claim["subject_contract_id"]][0] + ":" + purpose
    )
    value = SignatureEnvelope.model_validate(_envelope(claim))
    assert value.claim.authority_domain == purpose
    wrong = _envelope(claim)
    wrong["claim"]["authority_domain"] = "approval" if purpose != "approval" else "observation"
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(wrong)


def test_validity_uses_instants_and_revocation_nullability_is_explicit() -> None:
    claim = _signed_claim()
    signer = claim["signers"][0]
    signer["key_valid_from"] = "2026-11-10T20:00:00Z"
    signer["key_valid_until"] = "2026-11-10T20:00:00.000001Z"
    SignatureEnvelope.model_validate(_envelope(claim))
    signer["key_valid_from"], signer["key_valid_until"] = (
        signer["key_valid_until"],
        signer["key_valid_from"],
    )
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))
    claim = _signed_claim()
    claim["signers"][0]["revocation_effective_at"] = _TIME
    with pytest.raises(ValidationError):
        SignatureEnvelope.model_validate(_envelope(claim))


_RELEASE_DIGEST = "sha256:" + "1" * 64
_RELEASE_OTHER_DIGEST = "sha256:" + "2" * 64
_RELEASE_ROOTS = (
    release_wire.ReleaseCandidateManifest,
    release_wire.CandidateInstallVerification,
    release_wire.CandidateEquivalenceTransfer,
    release_wire.QualificationBundle,
    release_wire.PilotReadiness,
    release_wire.PilotBundle,
    release_wire.ProfileLifecycleTransition,
    release_wire.ChannelArtifactManifest,
    release_wire.ChannelPublicationReceipt,
    release_wire.PreviewPublication,
    release_wire.AssuranceRegistryDescriptor,
    release_wire.AssuranceReleaseHead,
    release_wire.AssuranceHeadCommitProof,
)


def _release_candidate() -> dict[str, Any]:
    return {
        "candidate_manifest_digest": _RELEASE_DIGEST,
        "subject": {
            "candidate_id": "candidate-1",
            "package_version": "1.0.0rc1",
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "tenant_id": "tenant",
            "release_family_id": "family",
        },
    }


def _release_authority(person: str = "verifier") -> dict[str, Any]:
    return {
        "person_id": person,
        "key_id": person + "-key",
        "role": "release-verifier",
        "competence_scope": "release-family",
        "scope_digest": _RELEASE_DIGEST,
        "trust_snapshot_digest": _RELEASE_DIGEST,
        "authority_receipt_digest": _RELEASE_DIGEST,
        "signature_envelope_digest": _RELEASE_DIGEST,
    }


def _release_external(role: str) -> dict[str, Any]:
    return {
        "role": role,
        "reference_contract_id": role + "/v1",
        "reference_digest": _RELEASE_DIGEST,
        "subject_digest": _RELEASE_DIGEST,
        "scope_digest": _RELEASE_DIGEST,
        "authority": _release_authority(),
    }


def _release_inventory(rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if rows is None:
        rows = [
            {
                "path": "package-1.0.0rc1-py3-none-any.whl",
                "kind": "wheel",
                "size": 1,
                "sha256": _RELEASE_DIGEST,
            },
            {
                "path": "package-1.0.0rc1.tar.gz",
                "kind": "sdist",
                "size": 2,
                "sha256": _RELEASE_DIGEST,
            },
        ]
    return {
        "entries": copy.deepcopy(rows),
        "count": len(rows),
        "set_digest": "sha256:"
        + hashlib.sha256(
            b"agent-assure:channel-artifact-inventory/v1\0" + canonical_bytes(rows)
        ).hexdigest(),
    }


def _release_pypi_target() -> dict[str, Any]:
    return {
        "channel": "pypi",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "normalized_index_origin": "https://pypi.org",
        "project": "package",
        "exact_version": "1.0.0rc1",
        "trusted_publisher_subject": {
            "repository_node_id": "repository",
            "workflow_path": ".github/workflows/release.yml",
            "environment_identity": "pypi",
            "oidc_subject": "release-subject",
        },
    }


def _release_capability() -> dict[str, Any]:
    return {
        "capability_receipt_digest": _RELEASE_DIGEST,
        "execution_subject": {
            "repository_node_id": "repository",
            "workflow_path": ".github/workflows/verify.yml",
            "workflow_definition_digest": _RELEASE_DIGEST,
            "job_id": "verify",
            "trigger_event": "workflow_dispatch",
            "event_ref": "refs/tags/v1.0.0rc1",
            "environment_identity": "verify",
            "verifier_principal_id": "verifier",
            "policy_trust_snapshot_digest": _RELEASE_DIGEST,
        },
        "authorized_signer": _release_authority(),
        "validity": {
            "issued_at_utc": "2026-11-10T10:00:00Z",
            "expires_at_utc": "2026-11-10T14:00:00Z",
        },
        "read_capabilities": ["pypi_read", "receipt_signing"],
        "publisher_credentials_access": False,
        "publisher_environment_access": False,
        "publisher_secret_access": False,
        "publish_or_upload_capability": False,
    }


def _release_readback() -> dict[str, Any]:
    inventory = _release_inventory()
    return {
        "candidate": _release_candidate(),
        "target": _release_pypi_target(),
        "target_manifest_digest": _RELEASE_DIGEST,
        "target_manifest_created_at_utc": "2026-11-10T11:00:00Z",
        "expected_inventory": inventory,
        "observed_inventory": copy.deepcopy(inventory),
        "inventory_equal": True,
        "remote_objects": [
            {
                "path": row["path"],
                "immutable_remote_object_id": row["path"],
                "readback_evidence_digest": _RELEASE_DIGEST,
            }
            for row in inventory["entries"]
        ],
        "publisher_person_id": "publisher",
        "verifier": _release_authority(),
        "verifier_capability": _release_capability(),
        "readback_started_at_utc": "2026-11-10T12:00:00Z",
        "readback_completed_at_utc": "2026-11-10T13:00:00Z",
        "trusted_clock_proof": _release_external("clock_provenance"),
        "terminal_state": "COMPLETE_VISIBLE_VERIFIED",
        "outcome": "complete",
        "reasons": [],
    }


def _release_schema_graph(contract_id: str) -> dict[str, Any]:
    schema_ref = {
        "kind": "external",
        "dependency_kind": "schema",
        "instance_id": contract_id,
        "digest": _RELEASE_DIGEST,
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }
    dependency = {"kind": "external", "target": schema_ref, "binding_role": "schema"}
    return {
        "subject": {
            "contract_id": contract_id,
            "instance_id": "instance",
            "scope_digest": _RELEASE_DIGEST,
            "lineage_positions": [],
            "dependencies": [dependency],
        },
        "nodes": [
            {
                "reference": schema_ref,
                "scope_digest": None,
                "lineage_positions": [],
                "dependencies": [],
            }
        ],
        "edges": [{"source": {"kind": "subject"}, "dependency": dependency}],
    }


def _release_channel_manifest() -> dict[str, Any]:
    contract_id = "channel-artifact-manifest/v1"
    return {
        "contract_id": contract_id,
        "artifact_kind": "channel-artifact-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate(),
        "target": _release_pypi_target(),
        "expected_inventory": _release_inventory(),
        "manifest_created_at_utc": "2026-11-10T11:00:00Z",
        "verifier_policy_digest": _RELEASE_DIGEST,
        "signature_bundle_content_paths": [],
    }


@pytest.mark.parametrize("model", _RELEASE_ROOTS)
def test_release_roots_have_required_literal_identity_and_no_open_root(model: type[Any]) -> None:
    schema = model.model_json_schema()
    Draft202012Validator.check_schema(schema)
    assert schema["additionalProperties"] is False
    assert {
        "contract_id",
        "artifact_kind",
        "schema_version",
        "self_digest",
        "instance_id",
        "scope_digest",
        "digest_graph",
    } <= set(schema["required"])
    assert schema["properties"]["contract_id"]["const"] in V1_SCHEMA_CONTRACT_IDS
    assert schema["properties"]["schema_version"]["const"] == "1.0.0rc1"
    assert "default" not in schema["properties"]["contract_id"]


def test_release_channel_manifest_parses_json_arrays_to_frozen_ordered_values() -> None:
    wire = _release_channel_manifest()
    value = release_wire.ChannelArtifactManifest.model_validate(wire)
    assert isinstance(value.expected_inventory.entries, tuple)
    first = value.expected_inventory.entries[0].path
    wire["expected_inventory"]["entries"][0]["path"] = "mutated.whl"
    assert value.expected_inventory.entries[0].path == first
    with pytest.raises(ValidationError):
        value.expected_inventory.entries[0].path = "mutated.whl"
    assert Draft202012Validator(value.model_json_schema()).is_valid(value.model_dump(mode="json"))


@pytest.mark.parametrize("field", ["contract_id", "artifact_kind", "schema_version", "self_digest"])
def test_release_channel_manifest_rejects_missing_wire_identity(field: str) -> None:
    wire = _release_channel_manifest()
    del wire[field]
    with pytest.raises(ValidationError):
        release_wire.ChannelArtifactManifest.model_validate(wire)
    assert not Draft202012Validator(
        release_wire.ChannelArtifactManifest.model_json_schema()
    ).is_valid(wire)


def test_release_graph_subject_must_equal_root_identity_and_pypi_inventory_is_exact() -> None:
    wire = _release_channel_manifest()
    wire["digest_graph"]["subject"]["instance_id"] = "other"
    with pytest.raises(ValidationError):
        release_wire.ChannelArtifactManifest.model_validate(wire)
    wire = _release_channel_manifest()
    extra = {"path": "sbom.json", "kind": "sbom", "size": 1, "sha256": _RELEASE_DIGEST}
    wire["expected_inventory"] = _release_inventory(wire["expected_inventory"]["entries"] + [extra])
    with pytest.raises(ValidationError):
        release_wire.ChannelArtifactManifest.model_validate(wire)


@pytest.mark.parametrize(
    "path", ["../a.whl", "/a.whl", "a//b.whl", "a\\b.whl", "a./b.whl", "a:b.whl"]
)
def test_release_inventory_rejects_escaping_or_aliasing_paths(path: str) -> None:
    row = {"path": path, "kind": "wheel", "size": 1, "sha256": _RELEASE_DIGEST}
    with pytest.raises(ValidationError):
        release_wire.ReleaseArtifactInventory.model_validate(_release_inventory([row]))


@pytest.mark.parametrize(
    "path",
    [
        "CON.txt",
        "CON .txt",
        "resources/NUL.tar.gz",
        "Com9.whl",
        "LPT\u00b9.log",
        "CONIN$.json",
        "subdir/CONOUT$.json",
    ],
)
def test_release_inventory_rejects_windows_reserved_components(path: str) -> None:
    row = {"path": path, "kind": "attestation", "size": 1, "sha256": _RELEASE_DIGEST}
    with pytest.raises(ValidationError, match="canonical bounded relative artifact path"):
        release_wire.ReleaseArtifactInventory.model_validate(_release_inventory([row]))


@pytest.mark.parametrize(
    "paths", [("A.json", "a.json"), ("pkg", "pkg/file.json"), ("Pkg", "pkg/file.json")]
)
def test_release_inventory_rejects_portable_case_and_file_parent_collisions(
    paths: tuple[str, str],
) -> None:
    rows = [
        {"path": path, "kind": "attestation", "size": 1, "sha256": _RELEASE_DIGEST}
        for path in paths
    ]
    with pytest.raises(ValidationError, match="portable case or parent"):
        release_wire.ReleaseArtifactInventory.model_validate(_release_inventory(rows))


def test_release_inventory_allows_distinct_files_under_one_directory() -> None:
    rows = [
        {"path": path, "kind": "attestation", "size": 1, "sha256": _RELEASE_DIGEST}
        for path in ("pkg/A.json", "pkg/b.json")
    ]
    release_wire.ReleaseArtifactInventory.model_validate(_release_inventory(rows))


def test_release_inventory_checks_count_digest_order_and_exact_array_bound() -> None:
    release_wire.ReleaseArtifactInventory.model_validate(_release_inventory([]))
    valid = _release_inventory()
    for key, wrong in (("count", 0), ("set_digest", _RELEASE_OTHER_DIGEST)):
        wire = copy.deepcopy(valid)
        wire[key] = wrong
        with pytest.raises(ValidationError):
            release_wire.ReleaseArtifactInventory.model_validate(wire)
    reversed_rows = list(reversed(valid["entries"]))
    with pytest.raises(ValidationError):
        release_wire.ReleaseArtifactInventory.model_validate(_release_inventory(reversed_rows))
    rows = [
        {"path": f"{index:04}.json", "kind": "attestation", "size": 1, "sha256": _RELEASE_DIGEST}
        for index in range(release_wire.MAX_RELEASE_ROWS + 1)
    ]
    wire = _release_inventory(rows)
    with pytest.raises(ValidationError):
        release_wire.ReleaseArtifactInventory.model_validate(wire)
    assert not Draft202012Validator(
        release_wire.ReleaseArtifactInventory.model_json_schema()
    ).is_valid(wire)


def _release_valid_pilot_scenario() -> dict[str, Any]:
    candidate = _release_candidate()
    return {
        "scenario_id": "valid-authorization",
        "scenario_kind": "valid_authorization",
        "candidate": candidate,
        "protocol_digest": _RELEASE_DIGEST,
        "model_identity": {
            "contract_id": "model-identity/v1",
            "instance_id": "model",
            "digest": _RELEASE_DIGEST,
            "scope_digest": _RELEASE_DIGEST,
            "candidate": candidate,
        },
        "identity_preflight": _release_external("identity_reachability"),
        "environment_digest": _RELEASE_DIGEST,
        "source_evidence_digest": _RELEASE_DIGEST,
        "commands": [
            {
                "command_role": "pilot_scenario",
                "argv": ["/owned/env/bin/agent-assure", "pilot"],
                "working_directory": "/owned/verification",
                "sanitized_environment_digest": _RELEASE_DIGEST,
                "exit_code": 0,
                "stdout_digest": _RELEASE_DIGEST,
                "stderr_digest": _RELEASE_DIGEST,
                "started_at_utc": "2026-11-10T12:00:00Z",
                "completed_at_utc": "2026-11-10T12:01:00Z",
            }
        ],
        "execution_status": "completed",
        "conclusion": "supported",
        "authorized": True,
        "authorization_artifact_digest": _RELEASE_DIGEST,
        "output_digest": _RELEASE_DIGEST,
        "output_equivalent_bypass": False,
        "inconclusive_obligation_rate": {
            "availability": "available",
            "numerator": 0,
            "denominator": 1,
            "metric_definition_digest": _RELEASE_DIGEST,
            "source_ledger_digest": _RELEASE_DIGEST,
        },
    }


def test_release_valid_pilot_scenario_rejects_violation_or_bypass_claims() -> None:
    valid = _release_valid_pilot_scenario()
    release_wire.PilotScenarioReceipt.model_validate(valid)
    for field, value in (("conclusion", "violated"), ("output_equivalent_bypass", True)):
        contradictory = copy.deepcopy(valid)
        contradictory[field] = value
        with pytest.raises(ValidationError, match="supported authorization without a bypass"):
            release_wire.PilotScenarioReceipt.model_validate(contradictory)

    violation = copy.deepcopy(valid)
    violation.update(
        scenario_kind="process_violation",
        authorized=False,
        authorization_artifact_digest=None,
        conclusion="violated",
        output_equivalent_bypass=True,
    )
    release_wire.PilotScenarioReceipt.model_validate(violation)


def test_release_readback_requires_complete_distinct_credential_free_exact_signer() -> None:
    release_wire.ChannelPublicationFacts.model_validate(_release_readback())
    for changed in ("publisher", "key", "credentials", "early", "missing_remote"):
        wire = _release_readback()
        if changed == "publisher":
            wire["publisher_person_id"] = wire["verifier"]["person_id"]
        elif changed == "key":
            wire["verifier_capability"]["authorized_signer"]["key_id"] = "different-key"
        elif changed == "credentials":
            wire["verifier_capability"]["publisher_secret_access"] = True
        elif changed == "early":
            wire["target_manifest_created_at_utc"] = "2026-11-10T12:00:00.000001Z"
        else:
            wire["remote_objects"] = []
        with pytest.raises(ValidationError):
            release_wire.ChannelPublicationFacts.model_validate(wire)


def test_release_partial_readback_is_explicit_and_never_claims_complete() -> None:
    wire = _release_readback()
    wire.update(
        observed_inventory=_release_inventory([]),
        inventory_equal=False,
        remote_objects=[],
        outcome="partial",
        terminal_state="PENDING",
        reasons=["remote files unavailable"],
    )
    release_wire.ChannelPublicationFacts.model_validate(wire)
    wire.update(outcome="complete", terminal_state="COMPLETE_VISIBLE_VERIFIED")
    with pytest.raises(ValidationError):
        release_wire.ChannelPublicationFacts.model_validate(wire)


@pytest.mark.parametrize("value", [True, 0, 1, "false", None])
def test_release_no_publisher_access_flags_are_exact_false_booleans(value: object) -> None:
    wire = _release_capability()
    wire["publish_or_upload_capability"] = value
    with pytest.raises(ValidationError):
        release_wire.ReleaseVerifierCapability.model_validate(wire)


def test_release_validity_compares_instants_and_reviewer_is_independent() -> None:
    with pytest.raises(ValidationError):
        release_wire.ReleaseValidity.model_validate(
            {
                "issued_at_utc": "2026-11-10T12:00:00Z",
                "expires_at_utc": "2026-11-10T12:00:00.000000Z",
            }
        )
    wire = {
        "reviewer": _release_authority(),
        "producer_person_ids": ["verifier"],
        "independence_receipt_digest": _RELEASE_DIGEST,
        "reviewed_subject_digest": _RELEASE_DIGEST,
        "review_result": "accepted",
    }
    with pytest.raises(ValidationError):
        release_wire.ReleaseIndependentReview.model_validate(wire)


def test_release_count_rate_distinguishes_unavailable_and_rejects_impossible_counts() -> None:
    available = {
        "availability": "available",
        "numerator": 1,
        "denominator": 2,
        "metric_definition_digest": _RELEASE_DIGEST,
        "source_ledger_digest": _RELEASE_DIGEST,
    }
    release_wire.PilotMeasuredRate.model_validate(available)
    for numerator, denominator in ((True, 2), (3, 2), (0, 0)):
        with pytest.raises(ValidationError):
            release_wire.PilotMeasuredRate.model_validate(
                {**available, "numerator": numerator, "denominator": denominator}
            )
    release_wire.PilotUnavailableRate.model_validate(
        {
            "availability": "unavailable",
            "reason": "no denominator",
            "source_ledger_digest": _RELEASE_DIGEST,
        }
    )


def test_release_install_locations_are_owned_outside_checkout() -> None:
    wire = {
        "path_flavour": "posix",
        "environment_path": "/owned/env",
        "source_checkout_path": "/source/checkout",
        "interpreter_path": "/owned/env/bin/python",
        "imported_module_path": "/owned/env/lib/site-packages/agent_assure",
        "console_script_path": "/owned/env/bin/agent-assure",
        "console_interpreter_path": "/owned/env/bin/python",
        "interpreter_version": "3.12.13",
        "platform_id": "linux-x86_64",
        "no_system_site_packages": True,
        "user_site_disabled": True,
        "pythonpath_cleared": True,
        "verifier_owned": True,
        "environment_creation_receipt_digest": _RELEASE_DIGEST,
    }
    release_wire.ReleaseInstallEnvironment.model_validate(wire)
    for field, value in (
        ("environment_path", "/source/checkout/env"),
        ("imported_module_path", "/source/checkout/src/agent_assure"),
        ("console_interpreter_path", "/usr/bin/python"),
        ("console_interpreter_path", "/owned/env/bin/other-python"),
    ):
        with pytest.raises(ValidationError):
            release_wire.ReleaseInstallEnvironment.model_validate({**wire, field: value})


def _release_candidate_manifest() -> dict[str, Any]:
    contract_id = "release-candidate-manifest/v1"
    policies = {name: _RELEASE_DIGEST for name in release_wire.ReleasePolicyBindings.model_fields}
    return {
        "contract_id": contract_id,
        "artifact_kind": "release-candidate-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate()["subject"],
        "working_tree_clean": True,
        "build_recipe_digest": _RELEASE_DIGEST,
        "build_toolchain_digest": _RELEASE_DIGEST,
        "build_environment_digest": _RELEASE_DIGEST,
        "staged_artifacts": _release_inventory(),
        "policies": policies,
        "schemas": [
            {
                "contract_id": contract,
                "resource_digest": _RELEASE_DIGEST,
                "projection_digest": _RELEASE_DIGEST,
                "compatibility_matrix_digest": policies["schema_matrix_digest"],
            }
            for contract in V1_SCHEMA_CONTRACT_IDS
        ],
        "optional_profiles": [],
        "ordered_promotion_intents": [],
        "input_attestations": [],
    }


def test_release_candidate_requires_all_42_ordered_schemas_and_one_matrix() -> None:
    wire = _release_candidate_manifest()
    release_wire.ReleaseCandidateManifest.model_validate(wire)

    missing = copy.deepcopy(wire)
    missing["schemas"].pop()
    with pytest.raises(ValidationError):
        release_wire.ReleaseCandidateManifest.model_validate(missing)

    reordered = copy.deepcopy(wire)
    reordered["schemas"][0], reordered["schemas"][1] = (
        reordered["schemas"][1],
        reordered["schemas"][0],
    )
    with pytest.raises(ValidationError, match="exact ordered 42-contract"):
        release_wire.ReleaseCandidateManifest.model_validate(reordered)

    split_matrix = copy.deepcopy(wire)
    split_matrix["schemas"][0]["compatibility_matrix_digest"] = _RELEASE_OTHER_DIGEST
    with pytest.raises(ValidationError, match="exact compatibility matrix"):
        release_wire.ReleaseCandidateManifest.model_validate(split_matrix)


def test_release_complete_readback_requires_receipt_signing_capability() -> None:
    wire = _release_readback()
    wire["verifier_capability"]["read_capabilities"] = ["pypi_read"]
    with pytest.raises(ValidationError, match="receipt signing"):
        release_wire.ChannelPublicationFacts.model_validate(wire)


def _release_github_readback() -> dict[str, Any]:
    wire = _release_readback()
    wire["target"] = {
        "channel": "github",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "repository_node_id": "repository",
        "tag": "v1.0.0rc1",
        "release_identity": "release-1",
    }
    kinds = (
        "capability_manifest",
        "dependency_lock",
        "provenance",
        "sbom",
        "signature_bundle",
    )
    rows = [
        {
            "path": f"github/{index:02}-{kind}.json",
            "kind": kind,
            "size": 1,
            "sha256": _RELEASE_DIGEST,
        }
        for index, kind in enumerate(kinds)
    ]
    rows.extend(
        [
            {
                "path": "github/package.tar.gz",
                "kind": "sdist",
                "size": 2,
                "sha256": _RELEASE_DIGEST,
            },
            {
                "path": "github/package.whl",
                "kind": "wheel",
                "size": 1,
                "sha256": _RELEASE_DIGEST,
            },
        ]
    )
    wire["expected_inventory"] = _release_inventory(rows)
    wire["observed_inventory"] = copy.deepcopy(wire["expected_inventory"])
    wire["remote_objects"] = [
        {
            "path": row["path"],
            "immutable_remote_object_id": row["path"],
            "readback_evidence_digest": _RELEASE_DIGEST,
        }
        for row in rows
    ]
    wire["verifier_capability"]["read_capabilities"] = [
        "github_releases_read",
        "receipt_signing",
    ]
    wire["terminal_state"] = "PUBLISHED_COMPLETE"
    return wire


def test_release_channel_byte_parity_allows_distinct_paths_but_rejects_changed_bytes() -> None:
    pypi = release_wire.ChannelPublicationFacts.model_validate(_release_readback())
    github = release_wire.ChannelPublicationFacts.model_validate(_release_github_readback())
    release_wire._shared_wheel_sdist((pypi, github))

    changed = _release_github_readback()
    rows = changed["expected_inventory"]["entries"]
    next(row for row in rows if row["kind"] == "wheel")["sha256"] = _RELEASE_OTHER_DIGEST
    changed["expected_inventory"] = _release_inventory(rows)
    changed["observed_inventory"] = copy.deepcopy(changed["expected_inventory"])
    incompatible = release_wire.ChannelPublicationFacts.model_validate(changed)
    with pytest.raises(ValueError, match="shared wheel/sdist bytes"):
        release_wire._shared_wheel_sdist((pypi, incompatible))


def _release_head_with_distinct_channel_paths() -> dict[str, Any]:
    pypi = _release_readback()
    github = _release_github_readback()
    private = _release_readback()
    private["target"] = {
        "channel": "private_candidate_store",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "service_id": "store",
        "repository_or_bucket_id": "bucket",
        "namespace": "candidate",
        "candidate_id": _release_candidate()["subject"]["candidate_id"],
    }
    private_rows = private["expected_inventory"]["entries"]
    for row in private_rows:
        row["path"] = "private/" + row["path"]
    private["expected_inventory"] = _release_inventory(private_rows)
    private["observed_inventory"] = copy.deepcopy(private["expected_inventory"])
    private["remote_objects"] = [
        {
            "path": row["path"],
            "immutable_remote_object_id": row["path"],
            "readback_evidence_digest": _RELEASE_DIGEST,
        }
        for row in private_rows
    ]
    private["verifier_capability"]["read_capabilities"] = [
        "private_candidate_store_read",
        "receipt_signing",
    ]
    private["terminal_state"] = "VERIFIED_INERT"

    def receipt(publication: dict[str, Any]) -> dict[str, Any]:
        return {
            "contract_id": "channel-publication-receipt/v1",
            "artifact_kind": "channel-publication-receipt",
            "schema_version": "1.0.0rc1",
            "instance_id": "instance",
            "scope_digest": _RELEASE_DIGEST,
            "self_digest": _RELEASE_OTHER_DIGEST,
            "digest_graph": _release_schema_graph("channel-publication-receipt/v1"),
            "publication": publication,
            "signer": _release_authority(),
        }

    def candidate_reference(contract_id: str) -> dict[str, Any]:
        return {
            "contract_id": contract_id,
            "instance_id": "instance",
            "digest": _RELEASE_DIGEST,
            "scope_digest": _RELEASE_DIGEST,
            "candidate": _release_candidate(),
        }

    staged_rows = _release_inventory()["entries"]
    for row in staged_rows:
        row["path"] = "staged/" + row["path"]
    return {
        "contract_id": "assurance-release-head/v1",
        "artifact_kind": "assurance-release-head",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph("assurance-release-head/v1"),
        "candidate": _release_candidate(),
        "registry_descriptor_digest": _RELEASE_DIGEST,
        "predecessor": {
            "binding_kind": "initialization",
            "initialization_policy": _release_external("registry_initialization"),
            "trust_anchor_digest": _RELEASE_DIGEST,
            "declared_initial_subject_digest": _RELEASE_DIGEST,
        },
        "head_index": 0,
        "exact_artifact_inventory": _release_inventory(staged_rows),
        "required_claim_manifest": candidate_reference("required-claim-manifest/v1"),
        "install_verification": candidate_reference("candidate-install-verification/v1"),
        "qualification": candidate_reference("qualification-bundle/v1"),
        "pilot": candidate_reference("pilot-bundle/v1"),
        "product_gate": candidate_reference("product-gate-record/v1"),
        "qualification_evidence_origin": "fresh_run",
        "equivalence_transfer": None,
        "release_approvals": [_release_external("release_approval")],
        "channel_receipts": [receipt(private), receipt(github), receipt(pypi)],
        "lifecycle_actions": [],
        "resolved_profiles": [],
        "resolved_profile_map_digest": release_wire.resolved_profile_map_digest(()),
        "signed_at_utc": "2026-11-10T14:30:00Z",
        "signer": _release_authority(),
    }


def test_release_head_binds_shared_bytes_independent_of_channel_paths_and_order() -> None:
    head = _release_head_with_distinct_channel_paths()
    release_wire.AssuranceReleaseHead.model_validate(head)
    reordered = copy.deepcopy(head)
    reordered["channel_receipts"].reverse()
    release_wire.AssuranceReleaseHead.model_validate(reordered)

    changed = copy.deepcopy(head)
    rows = changed["exact_artifact_inventory"]["entries"]
    next(row for row in rows if row["kind"] == "wheel")["sha256"] = _RELEASE_OTHER_DIGEST
    changed["exact_artifact_inventory"] = _release_inventory(rows)
    with pytest.raises(ValidationError, match="head wheel/sdist bytes"):
        release_wire.AssuranceReleaseHead.model_validate(changed)


def _release_install_verification() -> dict[str, Any]:
    contract_id = "candidate-install-verification/v1"
    environment_path = "/owned/env"
    interpreter_path = environment_path + "/bin/python"
    wheel_path = "/staged/package-1.0.0rc1-py3-none-any.whl"
    wheelhouse_path = "/wheelhouse"
    lock_path = "/locks/requirements.txt"
    commands = (
        ("environment_create", ["/usr/bin/python", "-m", "venv", "--clear", environment_path]),
        (
            "dependency_install",
            [
                interpreter_path,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--find-links",
                wheelhouse_path,
                "--require-hashes",
                "--no-deps",
                "--requirement",
                lock_path,
            ],
        ),
        (
            "wheel_install",
            [interpreter_path, "-m", "pip", "install", "--no-index", "--no-deps", wheel_path],
        ),
        ("pip_check", [interpreter_path, "-m", "pip", "check"]),
        ("metadata_probe", [interpreter_path, "-m", "importlib.metadata"]),
        ("cli_probe", [environment_path + "/bin/agent-assure", "--version"]),
    )
    return {
        "contract_id": contract_id,
        "artifact_kind": "candidate-install-verification",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate(),
        "install_source_wheel_sha256": _RELEASE_DIGEST,
        "install_source_wheel_path": wheel_path,
        "wheelhouse_path": wheelhouse_path,
        "dependency_lock_path": lock_path,
        "dependency_lock_digest": _RELEASE_DIGEST,
        "platform_wheelhouse_digest": _RELEASE_DIGEST,
        "environment": {
            "path_flavour": "posix",
            "environment_path": environment_path,
            "source_checkout_path": "/source/checkout",
            "interpreter_path": interpreter_path,
            "imported_module_path": environment_path + "/lib/site-packages/agent_assure",
            "console_script_path": environment_path + "/bin/agent-assure",
            "console_interpreter_path": interpreter_path,
            "interpreter_version": "3.12.13",
            "platform_id": "linux-x86_64",
            "no_system_site_packages": True,
            "user_site_disabled": True,
            "pythonpath_cleared": True,
            "verifier_owned": True,
            "environment_creation_receipt_digest": _RELEASE_DIGEST,
        },
        "installed_metadata_version": "1.0.0rc1",
        "cli_version": "1.0.0rc1",
        "release_entry_version": "1.0.0rc1",
        "installed_record_digest": _RELEASE_DIGEST,
        "direct_url_evidence_digest": _RELEASE_DIGEST,
        "installed_dependency_inventory_digest": _RELEASE_DIGEST,
        "commands": [
            {
                "command_role": role,
                "argv": argv,
                "working_directory": "/owned/verification",
                "sanitized_environment_digest": _RELEASE_DIGEST,
                "exit_code": 0,
                "stdout_digest": _RELEASE_DIGEST,
                "stderr_digest": _RELEASE_DIGEST,
                "started_at_utc": f"2026-11-10T11:{index:02d}:00Z",
                "completed_at_utc": f"2026-11-10T11:{index + 1:02d}:00Z",
            }
            for index, (role, argv) in enumerate(commands)
        ],
        "verifier": _release_authority(),
        "verifier_capability": _release_external("verifier_capability"),
        "outcome": "verified",
        "candidate_integrity_acceptance": True,
        "reasons": [],
    }


def test_release_install_requires_unique_ordered_stages_and_bound_lock() -> None:
    wire = _release_install_verification()
    release_wire.CandidateInstallVerification.model_validate(wire)

    duplicated = copy.deepcopy(wire)
    duplicated["commands"].append(copy.deepcopy(duplicated["commands"][3]))
    with pytest.raises(ValidationError, match="unique ordered command stages"):
        release_wire.CandidateInstallVerification.model_validate(duplicated)

    reordered = copy.deepcopy(wire)
    reordered["commands"][1], reordered["commands"][2] = (
        reordered["commands"][2],
        reordered["commands"][1],
    )
    with pytest.raises(ValidationError, match="unique ordered command stages"):
        release_wire.CandidateInstallVerification.model_validate(reordered)

    wrong_lock = copy.deepcopy(wire)
    wrong_lock["commands"][1]["argv"][-1] = "/locks/other.txt"
    with pytest.raises(ValidationError, match="bound lock"):
        release_wire.CandidateInstallVerification.model_validate(wrong_lock)


def test_release_verified_install_rejects_reversed_stage_time_and_other_console_python() -> None:
    wire = _release_install_verification()
    reversed_time = copy.deepcopy(wire)
    reversed_time["commands"][2]["started_at_utc"] = "2026-11-10T11:00:00Z"
    reversed_time["commands"][2]["completed_at_utc"] = "2026-11-10T11:01:00Z"
    with pytest.raises(ValidationError, match="command stages overlap or are reversed"):
        release_wire.CandidateInstallVerification.model_validate(reversed_time)

    other_console_python = copy.deepcopy(wire)
    other_console_python["environment"]["console_interpreter_path"] = "/owned/env/bin/other-python"
    with pytest.raises(ValidationError, match="console entry point interpreter differs"):
        release_wire.CandidateInstallVerification.model_validate(other_console_python)


@pytest.mark.parametrize(
    "working_directory",
    ["/source/checkout", "/source/checkout/tests", "relative/path", "/owned/../source"],
)
def test_release_install_commands_require_absolute_workdirs_outside_checkout(
    working_directory: str,
) -> None:
    wire = _release_install_verification()
    wire["commands"][4]["working_directory"] = working_directory
    with pytest.raises(ValidationError, match="working directory must be outside checkout"):
        release_wire.CandidateInstallVerification.model_validate(wire)


def _ascii_test_wire_bytes(value: object) -> bytes:
    # The fixture uses only ASCII keys/strings, safe integers, null and booleans.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _ascii_test_wire_digest(domain: str, value: object) -> str:
    prefix = f"agent-assure:{domain}".encode("ascii")
    return "sha256:" + hashlib.sha256(prefix + b"\x00" + _ascii_test_wire_bytes(value)).hexdigest()


def _commit_ascii_test_root(
    value: dict[str, Any], excluded: tuple[str, ...] = ("self_digest",)
) -> None:
    projection = {key: item for key, item in value.items() if key not in excluded}
    value["self_digest"] = _ascii_test_wire_digest(value["contract_id"], projection)


@pytest.mark.parametrize(
    ("case", "error", "projection_count"),
    [
        ("valid", None, 2),
        ("stale-claim", "v1 root self-digest differs", 1),
        ("stale-independent-pin", "independently expected projection digest", 1),
        (
            "typed-projection-mismatch",
            "typed v1 model changed the exact supplied raw projection",
            2,
        ),
    ],
)
def test_new_original_reader_reuses_its_validated_root_and_projection(
    monkeypatch: pytest.MonkeyPatch, case: str, error: str | None, projection_count: int
) -> None:
    value = _optional_product_gate_payload()["trusted_time_order_observation"]
    contract_id = value["contract_id"]
    expected_projection = value["self_digest"]
    if case in {"stale-claim", "stale-independent-pin"}:
        value["self_digest"] = "sha256:" + "b" * 64
        assert value["self_digest"] != expected_projection
        if case == "stale-independent-pin":
            expected_projection = value["self_digest"]
    raw = _ascii_test_wire_bytes(value)

    validate = product_wire.ProductGateTrustedTimeOrder.model_validate
    project = canonical_v1.raw_v1_root_projection_bytes
    validation_inputs: list[object] = []
    projection_inputs: list[object] = []

    def recorded_validate(wire: object) -> product_wire.ProductGateTrustedTimeOrder:
        validation_inputs.append(wire)
        return validate(wire)

    def recorded_projection(contract: str, wire: object) -> bytes:
        projection_inputs.append(wire)
        if case == "typed-projection-mismatch" and wire is not validation_inputs[0]:
            return b"substituted typed projection"
        return project(contract, wire)

    monkeypatch.setattr(
        product_wire.ProductGateTrustedTimeOrder,
        "model_validate",
        staticmethod(recorded_validate),
    )
    monkeypatch.setattr(canonical_v1, "raw_v1_root_projection_bytes", recorded_projection)

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract_id,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=expected_projection,
        )

    if error is None:
        result = inspect()
        assert result.canonical_original_bytes == raw
        assert result.projection_digest == expected_projection
        assert result.contract_id == contract_id
    else:
        with pytest.raises(ValueError, match=error):
            inspect()

    assert len(validation_inputs) == 1
    assert len(projection_inputs) == projection_count
    assert projection_inputs[0] is validation_inputs[0]
    if projection_count == 2:
        assert projection_inputs[1] is not projection_inputs[0]
        assert projection_inputs[1] == projection_inputs[0]


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("exact", None),
        ("stale-self-claim", "v1 root self-digest differs"),
        ("stale-independent-pin", "independently expected projection digest"),
    ],
)
def test_legacy_original_reader_reuses_the_measured_projection(
    monkeypatch: pytest.MonkeyPatch, case: str, error: str | None
) -> None:
    contract = "signature-envelope/v1"
    value = _envelope()
    projection = _ascii_test_wire_bytes(
        {key: item for key, item in value.items() if key != "self_digest"}
    )
    expected = (
        "sha256:" + hashlib.sha256(b"agent-assure:signature-envelope/v1\0" + projection).hexdigest()
    )
    value["self_digest"] = expected
    if case != "exact":
        value["self_digest"] = "sha256:" + "b" * 64
        assert value["self_digest"] != expected
        if case == "stale-independent-pin":
            expected = value["self_digest"]
    raw = _ascii_test_wire_bytes(value)
    observed: list[tuple[str, object]] = []
    project = canonical_v1.v1_root_projection_bytes

    def record(contract_id: str, wire: object) -> bytes:
        observed.append((contract_id, wire))
        return project(contract_id, wire)

    monkeypatch.setattr(canonical_v1, "v1_root_projection_bytes", record)

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=expected,
        )

    if error is None:
        result = inspect()
        assert result.canonical_original_bytes == raw
        assert result.projection_bytes == projection
        assert result.projection_digest == expected
    else:
        with pytest.raises(ValueError, match=error):
            inspect()
    assert observed == [(contract, value)]


def _two_by_two_evidence_drain(
    *,
    consumer_kind: str = "temporal",
    mask_veto: bool = False,
    launch_numbers: tuple[int, int] = (1, 2),
    statistical_first: bool = False,
) -> dict[str, Any]:
    def digest(label: str) -> str:
        return "sha256:" + hashlib.sha256(label.encode("ascii")).hexdigest()

    scope = digest("drain-scope")
    manifest = digest("drain-claim-manifest")
    registration = digest("drain-registration")
    observed = "2026-01-02T03:04:05Z"

    def owner(contract: str) -> dict[str, str]:
        return {
            "contract_id": contract,
            "schema_digest": digest(contract + "/schema"),
            "semantic_projection_domain": "agent-assure:" + contract,
            "contract_revision_digest": digest(contract + "/revision"),
            "first_writer_acceptance_digest": digest(contract + "/acceptance"),
            "authority_admission_digest": digest(contract + "/admission"),
            "trust_snapshot_digest": digest("drain-trust-fixture"),
        }

    def reference(contract: str, key: str, subject: str | None = None) -> dict[str, Any]:
        return {
            "owner_contract": owner(contract),
            "artifact_digest": digest(key + "/artifact"),
            "exact_file_sha256": digest(key + "/file"),
            "subject_digest": digest(key + "/subject") if subject is None else subject,
            "scope_digest": scope,
            "signature_envelope_digest": digest(key + "/envelope"),
            "signer_person_id": "fixture-reviewer",
            "signer_key_id": "fixture-key",
        }

    append_ledger = reference("fixture-append-ledger/v1", "append")
    close = reference("statistical-bundle-close-receipt/v1", "close")
    positions = [
        {
            "registration_digest": registration,
            "position": index,
            "cluster_id": f"cluster-{index}",
            "source_identity": {**IDENTITY, "event_id": f"retained-{index}"},
            "source_evidence_digest": digest(f"source-{index}"),
            "launch_receipt": reference("fixture-launched-position/v1", f"launch-{index}"),
            "batch_round": index,
            "launched_at_utc": observed,
        }
        for index in launch_numbers
    ]
    compiler = "fixture-consumer-compiler/v1"
    consumers = []
    for index in (1, 2):
        kind = "statistical" if statistical_first and index == 1 else consumer_kind
        projection = {
            "consumer_id": f"{kind}-{index}",
            "requirement_id": f"required-{index}",
            "claim_id": f"claim-{index}",
            "endpoint_id": "fixture-endpoint" if kind == "statistical" else None,
            "obligation_id": f"obligation-{index}",
        }
        instance = _ascii_test_wire_digest("evidence-consumer-instance/v1", projection)
        consumers.append(
            {
                "consumer_instance_id": instance,
                "projection": projection,
                "consumer_type": {
                    "consumer_kind": kind,
                    "owner_contract": owner(f"fixture-{kind}-consumer/v1"),
                    "endpoint_identity_policy": "explicit_nullable_identifier",
                    "obligation_identity_policy": "required_identifier",
                    "type_policy_digest": digest(f"{kind}-type-policy"),
                },
                "compiler_contract": owner(compiler),
                "compiler_receipt": reference(compiler, f"compiled-{index}", instance),
            }
        )

    rows, results, matrix = [], [], []
    veto_instance = consumers[-1]["consumer_instance_id"]
    for position in positions:
        position_digest = _ascii_test_wire_digest("evidence-launched-position/v1", position)
        for consumer in consumers:
            instance = consumer["consumer_instance_id"]
            veto = position["position"] == launch_numbers[-1] and instance == veto_instance
            declared_veto = veto and not mask_veto
            key = f"{position['position']}-{instance}"
            dimensions = {
                "execution_status": "completed",
                "conclusion": "violated" if veto else "supported",
                "applicability": "applicable",
                "exposure": "exposed",
            }
            result_contract = "evidence-consumer-terminal-result/v1"
            result = {
                "contract_id": result_contract,
                "result": reference(result_contract, key),
                "launched_position_digest": position_digest,
                "consumer_instance_id": instance,
                "source_identity": position["source_identity"],
                "source_evidence_digest": position["source_evidence_digest"],
                "dimensions": dimensions,
            }
            disposition: dict[str, Any] = {
                "contract_id": "evidence-consumer-disposition/v1",
                "artifact_kind": "evidence-consumer-disposition",
                "schema_version": "1.0.0rc1",
                "scope_digest": scope,
                "required_claim_manifest_digest": manifest,
                "launched": position,
                "consumer": consumer,
                "row_index": 0,
                "predecessor": None,
                "idempotency_key": digest(key + "/idempotency"),
                "append_ledger": append_ledger,
                "recorded_at_utc": observed,
                "dimensions": dimensions,
                "disposition": "terminal_violated" if declared_veto else "consumed",
                "reason": f"retained {consumer_kind} result",
                "context": {
                    "context_kind": consumer_kind,
                    "classification_policy": reference(
                        "fixture-classification-policy/v1", "policy"
                    ),
                },
                "terminal_result": result,
                "nonapplicability_proof": None,
                "authorization_effect": "veto" if declared_veto else "none",
            }
            if consumer["consumer_type"]["consumer_kind"] == "statistical":
                disposition.update(
                    disposition=(
                        "consumed_through_endpoint_prefix"
                        if position["position"] <= 1
                        else "excluded_after_registration_decisive_prefix"
                    ),
                    context={
                        "context_kind": "statistical",
                        "close_receipt": close,
                        "registration_decision_prefix": 1,
                        "endpoint_first_crossing_prefix": None,
                        "committed_imputation_result": None,
                        "imputation_retention_receipt": None,
                        "effective_statistical_result_digest": result["result"]["artifact_digest"],
                        "replaces_committed_imputation": False,
                    },
                )
            _commit_ascii_test_root(disposition)
            rows.append(disposition)
            results.append(result)
            matrix.append(
                {
                    "launched_position_digest": position_digest,
                    "consumer_instance_id": instance,
                    "latest_disposition_digest": disposition["self_digest"],
                    "terminal_result_digest": result["result"]["artifact_digest"],
                }
            )

    counts = [
        {
            "consumer_instance_id": consumer["consumer_instance_id"],
            "launched_position_count": 2,
            "terminal_position_count": 2,
            "consumed_position_count": (
                1
                if consumer["consumer_type"]["consumer_kind"] == "statistical"
                or (not mask_veto and consumer["consumer_instance_id"] == veto_instance)
                else 2
            ),
            "excluded_position_count": int(
                consumer["consumer_type"]["consumer_kind"] == "statistical"
            ),
        }
        for consumer in consumers
    ]
    record: dict[str, Any] = {
        "contract_id": "evidence-consumer-drain-completion/v1",
        "artifact_kind": "evidence-consumer-drain-completion",
        "schema_version": "1.0.0rc1",
        "scope_digest": scope,
        "required_claim_manifest_digest": manifest,
        "registration_digest": registration,
        "statistical_close_receipt": close,
        "append_ledger": append_ledger,
        "consumer_counts": sorted(counts, key=_ascii_test_wire_bytes),
        "launched_position_count": 2,
        "closed_position_count": 2,
        "matrix_cell_count": 4,
        "registration_decision_prefix": 1,
        "decision_prefix_position_count": 1,
        "resources": {
            "batch_round_count": 2,
            "actual_cost": {"representation": "rational", "numerator": "0", "denominator": "1"},
            "cost_unit": "fixture-credit",
            "wall_milliseconds": 2,
            "drain_tail_position_count": 1,
            "drain_tail_milliseconds": 1,
            "work_profile_digest": digest("work"),
            "cost_and_resource_ledger": reference("fixture-resource-ledger/v1", "cost"),
        },
        "completion": "terminal_complete" if mask_veto else "terminal_complete_with_veto",
        "authorization_effect": "none" if mask_veto else "veto",
        "normal_authorized": False,
        "completed_at_utc": observed,
        "signer_person_id": "fixture-reviewer",
        "signer_key_id": "fixture-key",
        "signer_authority_reference": reference("fixture-authority/v1", "authority"),
    }
    for field, values, domain, digest_field in (
        (
            "launched_positions",
            positions,
            "evidence-launched-position-set/v1",
            "launched_position_set_digest",
        ),
        (
            "consumer_registry",
            consumers,
            "evidence-consumer-registry/v1",
            "consumer_registry_digest",
        ),
        (
            "latest_dispositions",
            rows,
            "evidence-latest-disposition-set/v1",
            "latest_disposition_set_digest",
        ),
        (
            "terminal_result_registry",
            results,
            "evidence-terminal-result-set/v1",
            "terminal_result_set_digest",
        ),
        ("matrix", matrix, "evidence-terminal-matrix/v1", "terminal_matrix_digest"),
    ):
        record[field] = sorted(values, key=_ascii_test_wire_bytes)
        record[digest_field] = _ascii_test_wire_digest(domain, record[field])
    _commit_ascii_test_root(record)
    return record


def _inspect_drain_test_original(value: dict[str, Any]) -> canonical_v1.V1OriginalContentReadback:
    raw = _ascii_test_wire_bytes(value)
    return canonical_v1.inspect_v1_original_content(
        raw,
        expected_contract_id=value["contract_id"],
        expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
        expected_projection_digest=value["self_digest"],
    )


def test_evidence_drain_reads_exact_original_with_retained_veto() -> None:
    value = _two_by_two_evidence_drain()
    actual = _inspect_drain_test_original(value)
    assert actual.canonical_original_bytes == _ascii_test_wire_bytes(value)
    assert actual.projection_digest == value["self_digest"]


@pytest.mark.parametrize(
    ("launch_numbers", "prefix", "prefix_count", "rejected"),
    [
        ((1, 2), 1, 1, False),
        ((1, 2), 2, 2, False),
        ((1, 2), 3, 2, True),
        ((1, 3), 2, 1, True),
    ],
    ids=["retained-tail", "complete-prefix", "prefix-beyond-launched", "hole-in-prefix"],
)
def test_evidence_drain_original_requires_full_consumed_prefix(
    launch_numbers: tuple[int, int], prefix: int, prefix_count: int, rejected: bool
) -> None:
    value = _two_by_two_evidence_drain(launch_numbers=launch_numbers)
    value["registration_decision_prefix"] = prefix
    value["decision_prefix_position_count"] = prefix_count
    value["resources"]["drain_tail_position_count"] = len(launch_numbers) - prefix_count
    _commit_ascii_test_root(value)

    if rejected:
        with pytest.raises(
            ValidationError,
            match="launched set does not cover the full registration decision prefix",
        ):
            _inspect_drain_test_original(value)
    else:
        assert _inspect_drain_test_original(value).projection_digest == value["self_digest"]


@pytest.mark.parametrize("consumer_kind", ["temporal", "integrity"])
def test_evidence_originals_reject_masked_completed_consumer_veto(consumer_kind: str) -> None:
    control = _two_by_two_evidence_drain(consumer_kind=consumer_kind)
    veto = next(
        row for row in control["latest_dispositions"] if row["authorization_effect"] == "veto"
    )
    assert _inspect_drain_test_original(veto).projection_digest == veto["self_digest"]
    assert _inspect_drain_test_original(control).projection_digest == control["self_digest"]

    drain = _two_by_two_evidence_drain(consumer_kind=consumer_kind, mask_veto=True)
    hidden = next(
        row for row in drain["latest_dispositions"] if row["dimensions"]["conclusion"] == "violated"
    )
    assert hidden["terminal_result"] == veto["terminal_result"]
    assert drain["terminal_result_set_digest"] == control["terminal_result_set_digest"]
    assert drain["latest_disposition_set_digest"] != control["latest_disposition_set_digest"]
    assert drain["terminal_matrix_digest"] != control["terminal_matrix_digest"]
    message = "completed applicable temporal or integrity violation must declare a veto"
    for original in (hidden, drain):
        with pytest.raises(ValidationError, match=message):
            _inspect_drain_test_original(original)


@pytest.mark.parametrize("consumer_kind", ["structural", "advisory"])
def test_evidence_original_reader_preserves_other_consumer_dispositions(consumer_kind: str) -> None:
    drain = _two_by_two_evidence_drain(consumer_kind=consumer_kind, mask_veto=True)
    assert _inspect_drain_test_original(drain).projection_digest == drain["self_digest"]


@pytest.mark.parametrize("count_field", ["consumed_position_count", "excluded_position_count"])
def test_evidence_drain_checks_each_consumers_exact_tally(count_field: str) -> None:
    value = _two_by_two_evidence_drain(statistical_first=True)
    assert _inspect_drain_test_original(value).projection_digest == value["self_digest"]

    statistical = next(
        consumer
        for consumer in value["consumer_registry"]
        if consumer["consumer_type"]["consumer_kind"] == "statistical"
    )
    counts = next(
        row
        for row in value["consumer_counts"]
        if row["consumer_instance_id"] == statistical["consumer_instance_id"]
    )
    assert counts[count_field] == 1
    counts[count_field] = 0
    value["consumer_counts"].sort(key=_ascii_test_wire_bytes)
    _commit_ascii_test_root(value)
    with pytest.raises(
        ValidationError, match="consumer consumed/excluded counts differ from its own terminal rows"
    ):
        _inspect_drain_test_original(value)


def test_evidence_drain_rejects_stale_embedded_disposition_with_current_outer_digest() -> None:
    value = _two_by_two_evidence_drain()
    value["latest_dispositions"][0]["reason"] = "changed after disposition commitment"
    value["latest_dispositions"].sort(key=_ascii_test_wire_bytes)
    value["latest_disposition_set_digest"] = _ascii_test_wire_digest(
        "evidence-latest-disposition-set/v1", value["latest_dispositions"]
    )
    _commit_ascii_test_root(value)
    with pytest.raises(ValidationError, match="embedded disposition self-digest"):
        _inspect_drain_test_original(value)


def test_evidence_drain_rejects_recommitted_incomplete_cartesian_matrix() -> None:
    value = _two_by_two_evidence_drain()
    value["matrix"].pop()
    value["matrix_cell_count"] = len(value["matrix"])
    value["terminal_matrix_digest"] = _ascii_test_wire_digest(
        "evidence-terminal-matrix/v1", value["matrix"]
    )
    _commit_ascii_test_root(value)
    with pytest.raises(ValidationError, match="terminal matrix omits"):
        _inspect_drain_test_original(value)


def _late_statistical_imputation_rows() -> tuple[dict[str, Any], dict[str, Any]]:
    drain = _two_by_two_evidence_drain()
    prior = copy.deepcopy(
        next(row for row in drain["latest_dispositions"] if row["disposition"] == "consumed")
    )
    consumer = prior["consumer"]
    consumer["projection"]["endpoint_id"] = "fixture-imputation-endpoint"
    instance = _ascii_test_wire_digest("evidence-consumer-instance/v1", consumer["projection"])
    consumer["consumer_instance_id"] = instance
    consumer["compiler_receipt"]["subject_digest"] = instance
    consumer_type = consumer["consumer_type"]
    consumer_type.update(
        consumer_kind="statistical", endpoint_identity_policy="required_identifier"
    )
    owner_contract = "fixture-statistical-consumer/v1"
    consumer_type["owner_contract"].update(
        contract_id=owner_contract, semantic_projection_domain="agent-assure:" + owner_contract
    )
    imputed = prior["terminal_result"]
    imputed["consumer_instance_id"] = instance
    imputed_digest = imputed["result"]["artifact_digest"]
    prior.update(
        disposition="consumed_through_endpoint_prefix",
        reason="retained prior imputed endpoint result",
        context={
            "context_kind": "statistical",
            "close_receipt": drain["statistical_close_receipt"],
            "registration_decision_prefix": 2,
            "endpoint_first_crossing_prefix": None,
            "committed_imputation_result": None,
            "imputation_retention_receipt": None,
            "effective_statistical_result_digest": imputed_digest,
            "replaces_committed_imputation": False,
        },
    )
    _commit_ascii_test_root(prior)
    successor = copy.deepcopy(prior)

    def commit(label: str) -> str:
        return _ascii_test_wire_digest("fixture-statistical-imputation-test/v1", label)

    successor.update(
        row_index=1,
        predecessor={
            "disposition_digest": prior["self_digest"],
            "row_index": 0,
            "launched_position_digest": imputed["launched_position_digest"],
            "consumer_instance_id": instance,
            "source_evidence_digest": prior["launched"]["source_evidence_digest"],
            "execution_status": "completed",
            "terminal_result_digest": imputed_digest,
        },
        idempotency_key=commit("late-idempotency"),
        recorded_at_utc="2026-01-02T03:04:06Z",
        disposition="late_after_committed_imputation",
        reason="retained later observation without replacing imputation",
    )
    retention = copy.deepcopy(prior["append_ledger"])
    retention_contract = "fixture-imputation-retention/v1"
    retention["owner_contract"].update(
        contract_id=retention_contract,
        semantic_projection_domain="agent-assure:" + retention_contract,
    )
    retention.update(
        artifact_digest=commit("imputation-retention-artifact"),
        exact_file_sha256=commit("imputation-retention-file"),
        subject_digest=imputed_digest,
        signature_envelope_digest=commit("imputation-retention-envelope"),
    )
    successor["context"].update(
        committed_imputation_result=copy.deepcopy(imputed),
        imputation_retention_receipt=retention,
    )
    successor["terminal_result"]["result"].update(
        artifact_digest=commit("late-artifact"),
        exact_file_sha256=commit("late-file"),
        subject_digest=commit("late-subject"),
        signature_envelope_digest=commit("late-envelope"),
    )
    return prior, successor


@pytest.mark.parametrize("mismatched_source", [None, "source_identity", "source_evidence_digest"])
def test_original_reader_binds_prior_imputation_to_same_launch_source(
    mismatched_source: str | None,
) -> None:
    prior, late = _late_statistical_imputation_rows()
    assert _inspect_drain_test_original(prior).projection_digest == prior["self_digest"]

    imputed = late["context"]["committed_imputation_result"]
    assert (
        imputed["result"]["artifact_digest"] != late["terminal_result"]["result"]["artifact_digest"]
    )
    if mismatched_source == "source_identity":
        imputed["source_identity"]["event_id"] = "different-source-event"
    elif mismatched_source == "source_evidence_digest":
        imputed["source_evidence_digest"] = _ascii_test_wire_digest(
            "fixture-statistical-imputation-test/v1", "different-source-evidence"
        )
    _commit_ascii_test_root(late)
    if mismatched_source is None:
        assert _inspect_drain_test_original(late).projection_digest == late["self_digest"]
    else:
        with pytest.raises(
            ValidationError,
            match="late result must preserve the exact prior imputed endpoint evidence",
        ):
            _inspect_drain_test_original(late)


def _rollback_consumption_receipt() -> dict[str, Any]:
    digest = "sha256:" + "a" * 64
    observed = "2026-01-02T03:04:05Z"
    scope = {
        "tenant_id": "tenant",
        "deployment_id": "deployment",
        "deployment_scope_digest": digest,
        "source_candidate_manifest_digest": digest,
        "target_candidate_manifest_digest": "sha256:" + "b" * 64,
    }
    common = {
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "scope": scope,
        "capsule_digest": digest,
        "nonce": "c" * 64,
    }
    command = {
        "scope": scope,
        "capsule_digest": digest,
        "nonce": common["nonce"],
        "operation": "rollback",
        "command_id": "command",
        "idempotency_key": digest,
        "exact_command_digest": digest,
    }
    issued = {
        **common,
        "contract_id": "rollback-nonce-state/v1",
        "artifact_kind": "rollback-nonce-state",
        "store_descriptor_digest": digest,
        "store_version": "issued",
        "expected_store_version": None,
        "predecessor_state_digest": None,
        "state": "ISSUED",
        "committed_command": None,
        "transaction_intent_digest": digest,
        "committed_at_utc": observed,
        "commit_tick": 1,
        "sole_authorizer_id": "authorizer",
    }
    _commit_ascii_test_root(issued)
    consumed = dict(
        issued,
        store_version="consumed",
        expected_store_version=issued["store_version"],
        predecessor_state_digest=issued["self_digest"],
        state="CONSUMED",
        committed_command=command,
        commit_tick=2,
    )
    _commit_ascii_test_root(consumed)
    receipt = {
        **common,
        "contract_id": "rollback-consumption-receipt/v1",
        "artifact_kind": "rollback-consumption-receipt",
        "expected_issued_state": issued,
        "winning_consumed_state": consumed,
        "exact_committed_command": command,
        "winning_cas_commit_evidence_digest": digest,
        "verifier_id": "verifier",
        "verifier_trust_snapshot_digest": digest,
        "outage_predicate_contract_digest": digest,
        "outage_evaluation_receipt_digest": digest,
        "observed_at_utc": observed,
        "request_id": "request",
        "request_disposition": "winning_commit",
        "new_rollback_authorization": True,
        "normal_authorized": False,
    }
    _commit_ascii_test_root(receipt)
    return receipt


def _rollback_capsule_fixture() -> dict[str, Any]:
    """Synthetic closed wire example; no signature or deployment is effected."""
    digest = "sha256:" + "a" * 64
    scope = copy.deepcopy(_rollback_consumption_receipt()["scope"])

    def policy(kind: str) -> dict[str, Any]:
        return {
            "policy_kind": kind,
            "contract_id": "synthetic-policy/v1",
            "schema_digest": digest,
            "policy_digest": digest,
            "admission_receipt_digest": digest,
            "trusted_policy_index_digest": digest,
            "trust_snapshot_digest": digest,
            "scope_digest": scope["deployment_scope_digest"],
        }

    def signer(person: str, key: str, role: str) -> dict[str, Any]:
        return {
            "person_id": person,
            "key_id": key,
            "role": role,
            "assignment_digest": digest,
            "competence_receipt_digest": digest,
            "authority_admission_digest": digest,
            "trusted_roster_digest": digest,
            "trusted_key_snapshot_digest": digest,
        }

    capsule: dict[str, Any] = {
        "contract_id": "exceptional-deployment-authorization/v1",
        "artifact_kind": "exceptional-deployment-authorization",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "scope": scope,
        "subtype": "last-known-good-rollback/v1",
        "capsule_id": "synthetic-capsule",
        "capsule_version": 1,
        **{
            field: digest
            for field in (
                "prior_normal_authorization_digest",
                "prior_statistical_decision_digest",
                "registration_projection_digest",
                "alpha_allocation_record_digest",
                "prior_successful_ordinary_release_receipt_digest",
                "issuance_registry_availability_receipt_digest",
                "last_verified_assurance_head_digest",
                "last_verified_head_commit_proof_digest",
                "trusted_registry_descriptor_digest",
                "superseded_unused_capsule_set_digest",
            )
        },
        "last_verified_at_utc": "2026-01-02T03:00:00Z",
        "outage_predicate": policy("outage_predicate"),
        "freshness_policy": policy("capsule_freshness"),
        "nonce_generation_policy": policy("nonce_generation"),
        "supersession_policy": policy("supersession"),
        "monitoring_automatic_stop_policy": policy("monitoring_stop"),
        "reconciliation_policy": policy("reconciliation"),
        "signature_authority_policy": policy("signature_authority"),
        "nonce": "c" * 64,
        "nonce_store": {
            "store_id": "synthetic-store",
            "descriptor_digest": digest,
            "backend_contract_digest": digest,
            "version_contract_digest": digest,
            "trusted_store_policy": policy("nonce_store"),
            "failure_domain_id": "independent-store-domain",
            "assurance_registry_failure_domain_id": "registry-domain",
            "failure_domain_separation_evidence_digest": digest,
            "sole_authorizer_id": "synthetic-authorizer",
            "command_outbox_contract_digest": digest,
        },
        "issued_at_utc": "2026-01-02T03:00:10Z",
        "expires_at_utc": "2026-01-02T03:01:10Z",
        "maximum_age_seconds": 60,
        "maximum_age_basis": "capsule_issuance",
        "reconciliation_deadline_utc": "2026-01-02T03:02:00Z",
        "signers": [
            signer("policy-person", "policy-key", "release_policy_owner"),
            signer("security-person", "security-key", "independent_security"),
        ],
        "permitted_operation": "rollback_only",
        "normal_authorized": False,
        "grants_new_statistical_pass": False,
        "permits_evidence_substitution": False,
        "permits_protected_ref_rewind": False,
    }
    _commit_ascii_test_root(capsule)
    return capsule


def test_rollback_capsule_preserves_exact_typed_context_without_granting_normal_authority() -> None:
    capsule = _rollback_capsule_fixture()
    value = rollback_wire.ExceptionalDeploymentAuthorization.model_validate(capsule)
    assert value.model_dump(mode="json") == capsule
    assert not value.normal_authorized
    other_age_basis = dict(capsule, maximum_age_basis="last_verified_head", maximum_age_seconds=70)
    _commit_ascii_test_root(other_age_basis)
    assert (
        rollback_wire.ExceptionalDeploymentAuthorization.model_validate(
            other_age_basis
        ).maximum_age_seconds
        == 70
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("same-domain", "cannot share registry failure domain"),
        ("store-policy", "different policy kind"),
        ("time-reversed", "trusted-time sequence"),
        ("age", "maximum age"),
        ("scope", "exact deployment scope differs"),
        ("role", "both distinct assigned authority roles"),
        ("person", "reuse one person or credential"),
        ("key", "reuse one person or credential"),
        ("roster", "different roster snapshots"),
        ("normal-auth", "literal false"),
    ],
)
def test_rollback_capsule_mutations_cannot_claim_a_different_authority(
    change: str, message: str
) -> None:
    capsule = _rollback_capsule_fixture()
    if change == "same-domain":
        capsule["nonce_store"]["failure_domain_id"] = capsule["nonce_store"][
            "assurance_registry_failure_domain_id"
        ]
    elif change == "store-policy":
        capsule["nonce_store"]["trusted_store_policy"]["policy_kind"] = "outage_predicate"
    elif change == "time-reversed":
        capsule["expires_at_utc"] = capsule["issued_at_utc"]
    elif change == "age":
        capsule["maximum_age_seconds"] -= 1
    elif change == "scope":
        capsule["outage_predicate"]["scope_digest"] = "sha256:" + "d" * 64
    elif change == "role":
        capsule["signers"][1]["role"] = capsule["signers"][0]["role"]
    elif change == "person":
        capsule["signers"][1]["person_id"] = capsule["signers"][0]["person_id"]
    elif change == "key":
        capsule["signers"][1]["key_id"] = capsule["signers"][0]["key_id"]
    elif change == "roster":
        capsule["signers"][1]["trusted_roster_digest"] = "sha256:" + "d" * 64
    else:
        capsule["normal_authorized"] = True
    _commit_ascii_test_root(capsule)
    with pytest.raises(ValidationError, match=message):
        rollback_wire.ExceptionalDeploymentAuthorization.model_validate(capsule)


def test_rollback_detached_signature_context_requires_exact_distinct_assignments() -> None:
    capsule = rollback_wire.ExceptionalDeploymentAuthorization.model_validate(
        _rollback_capsule_fixture()
    )
    context = {
        "capsule_digest": capsule.self_digest,
        "assigned_signers": [row.model_dump(mode="json") for row in capsule.signers],
        "signatures": [
            {
                "signer_person_id": row.person_id,
                "signer_key_id": row.key_id,
                "signature_envelope_digest": "sha256:" + digit * 64,
            }
            for row, digit in zip(capsule.signers, ("a", "b"), strict=True)
        ],
    }
    parsed = rollback_wire.RollbackCapsuleSignatureSet.model_validate(context)
    parsed.assert_capsule(capsule)
    wrong_capsule = dict(context, capsule_digest="sha256:" + "d" * 64)
    with pytest.raises(ValueError, match="changes the exact capsule"):
        rollback_wire.RollbackCapsuleSignatureSet.model_validate(wrong_capsule).assert_capsule(
            capsule
        )
    duplicate = copy.deepcopy(context)
    duplicate["signatures"][1]["signature_envelope_digest"] = duplicate["signatures"][0][
        "signature_envelope_digest"
    ]
    with pytest.raises(ValidationError, match="exact two distinct"):
        rollback_wire.RollbackCapsuleSignatureSet.model_validate(duplicate)
    duplicate_role = copy.deepcopy(context)
    duplicate_role["assigned_signers"][1]["role"] = duplicate_role["assigned_signers"][0]["role"]
    with pytest.raises(ValidationError, match="both assigned rollback roles"):
        rollback_wire.RollbackCapsuleSignatureSet.model_validate(duplicate_role)


@pytest.mark.parametrize("disposition", ["winning_commit", "idempotent_replay", "concurrent_loser"])
def test_rollback_receipt_binds_winner_for_every_request_disposition(disposition: str) -> None:
    receipt = _rollback_consumption_receipt()
    receipt["request_disposition"] = disposition
    receipt["new_rollback_authorization"] = disposition == "winning_commit"
    _commit_ascii_test_root(receipt)

    value = rollback_wire.RollbackConsumptionReceipt.model_validate(receipt)
    assert value.model_dump(mode="json") == receipt
    canonical_v1.require_v1_root_self_digest(value.contract_id, receipt)


@pytest.mark.parametrize("state_field", ["expected_issued_state", "winning_consumed_state"])
def test_rollback_receipt_rejects_recommitted_outer_with_stale_state(state_field: str) -> None:
    receipt = _rollback_consumption_receipt()
    receipt[state_field]["transaction_intent_digest"] = "sha256:" + "d" * 64
    _commit_ascii_test_root(receipt)

    with pytest.raises(ValidationError, match="embedded rollback nonce-state self-digest"):
        rollback_wire.RollbackConsumptionReceipt.model_validate(receipt)
    with pytest.raises(ValueError, match="embedded rollback nonce-state self-digest"):
        canonical_v1.require_v1_root_self_digest(receipt["contract_id"], receipt)


def _product_exact_ratio(numerator: int, denominator: int) -> dict[str, str]:
    return {
        "representation": "rational",
        "numerator": str(numerator),
        "denominator": str(denominator),
    }


def _product_satisfied_criterion_payload() -> dict[str, Any]:
    digest = "sha256:" + "a" * 64
    return {
        "criterion_id": "minimum-qualified-demand",
        "metric_definition_digest": digest,
        "numerator": 1,
        "denominator": 2,
        "exact_value": _product_exact_ratio(1, 2),
        "result_assurance": "exact",
        "certified_enclosure": None,
        "arithmetic_profile_digest": digest,
        "result": "SATISFIED",
        "reasons": [],
        "source_ledger_digest": digest,
    }


@pytest.mark.parametrize(
    ("comparison", "threshold", "interval", "expected"),
    [
        ("at_least", (1, 2), None, True),
        ("at_most", (1, 2), None, True),
        ("strictly_greater", (1, 2), None, False),
        ("strictly_less", (1, 2), None, False),
        ("equal", (1, 2), None, True),
        ("strictly_greater", (10**80 - 1, 2 * 10**80), None, True),
        ("strictly_less", (10**80 + 1, 2 * 10**80), None, True),
        ("at_least", (1, 2), ((1, 2), (2, 3)), True),
        ("at_most", (1, 2), ((1, 3), (1, 2)), True),
        ("strictly_greater", (1, 2), ((1, 2), (2, 3)), False),
        ("strictly_less", (1, 2), ((1, 3), (1, 2)), False),
        ("at_least", (1, 2), ((1, 3), (2, 3)), False),
        ("equal", (1, 2), ((1, 3), (2, 3)), False),
        ("equal", (1, 2), ((1, 2), (1, 2)), True),
        ("equal", (1, 3), ((1, 2), (2, 3)), False),
    ],
)
def test_product_hard_threshold_requires_exact_or_enclosed_support(
    comparison: str,
    threshold: tuple[int, int],
    interval: tuple[tuple[int, int], tuple[int, int]] | None,
    expected: bool,
) -> None:
    raw_result = _product_satisfied_criterion_payload()
    digest = raw_result["metric_definition_digest"]
    if interval is not None:
        raw_result.update(
            exact_value=None,
            result_assurance="certified_enclosure",
            certified_enclosure={
                "lower": _product_exact_ratio(*interval[0]),
                "upper": _product_exact_ratio(*interval[1]),
                "certificate_digest": digest,
                "method_id": "fixture-enclosure",
                "method_version": "v1",
                "arithmetic_profile_digest": digest,
                "precision_bits": 64,
                "rounding_policy_id": "outward-fixture",
                "source_subject_digest": digest,
            },
        )
    result = product_wire.ProductCriterionResult.model_validate(raw_result)
    requirement = product_wire.ProductHardThreshold.model_validate(
        {
            "criterion_id": result.criterion_id,
            "metric": {
                "metric_id": "qualified-demand",
                "metric_definition_digest": digest,
                "numerator_definition_digest": digest,
                "denominator_definition_digest": digest,
                "unit_id": "rate",
                "required_segment_ids": ["eligible"],
                "eligibility_policy_digest": digest,
                "censoring_policy_digest": digest,
            },
            "comparison": comparison,
            "threshold": _product_exact_ratio(*threshold),
            "required": True,
        },
    )
    assert product_wire._establishes_hard_threshold(result, requirement) is expected


@pytest.mark.parametrize(
    ("denominator", "error"),
    [(0, "zero denominator"), (2, "satisfied criterion requires exact or certified evidence")],
)
def test_product_satisfied_criterion_rejects_unavailable_exact_value(
    denominator: int, error: str
) -> None:
    result = _product_satisfied_criterion_payload()
    result["denominator"] = denominator
    result["exact_value"] = None
    with pytest.raises(ValidationError, match=error):
        product_wire.ProductCriterionResult.model_validate(result)


def _optional_product_gate_payload() -> dict[str, Any]:
    digest = "sha256:" + "a" * 64
    purpose = "optional_train_start"
    series = "optional-series"
    signer = "gate-signer"
    producer = "evidence-producer"
    threshold_signed_at = "2026-11-01T00:00:00Z"
    start = "2026-11-01T00:00:00.000001Z"
    cutoff = "2026-11-15T00:00:00.000001Z"
    snapshot_signed_at = "2026-11-15T00:00:00.000002Z"
    issued_at = "2026-11-15T00:00:00.000003Z"
    expires_at = "2026-11-22T00:00:00.000001Z"

    def binding(contract_id: str) -> dict[str, str]:
        return {
            "contract_id": contract_id,
            "artifact_digest": digest,
            "schema_digest": digest,
            "projection_digest": digest,
            "exact_source_sha256": digest,
            "subject_digest": digest,
            "scope_digest": digest,
        }

    evidence = {
        "evidence_kind": "trusted_time",
        "evidence_digest": digest,
        "exact_source_sha256": digest,
        "schema_digest": digest,
        "subject_digest": digest,
        "scope_digest": digest,
        "issuer_id": "time-verifier",
        "issuer_role": "time-role",
        "trust_snapshot_digest": digest,
        "signature_envelope_digest": digest,
    }
    predecessor = {
        "basis_assurance_head": binding("assurance-release-head/v1"),
        "external_commit_proof": binding("assurance-head-commit-proof/v1"),
        "trusted_commit_or_readback_at": start,
        "trusted_time_evidence": evidence,
    }
    target = {"target_sprint": "sprint", "target_train": "train"}
    key = dict(target, gate_purpose=purpose, decision_subject_digest=digest)
    common = {
        "gate_purpose": purpose,
        "decision_subject_digest": digest,
        "target_sprint_and_train": target,
        "scope_digest": digest,
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "signature_envelope": digest,
    }
    threshold = binding("product-threshold-definition/v1")
    contract = {
        "contract_id": "product-gate-trusted-time-order/v1",
        "contract_definition_digest": digest,
        "schema_digest": digest,
        "projection_digest": digest,
        "clock_format": "RFC3339_UTC",
        "authority_policy_digest": digest,
        "exact_source_sha256": digest,
    }
    times = {
        **common,
        "contract_id": contract["contract_id"],
        "artifact_kind": "product-gate-trusted-time-order",
        "contract_definition": contract,
        "clock_format": contract["clock_format"],
        "clock_proof": dict(evidence),
        "threshold_definition": threshold,
        "threshold_signature_evidence": dict(evidence, evidence_kind="threshold_signature"),
        "threshold_signed_at": threshold_signed_at,
        "already_committed_predecessor_basis": copy.deepcopy(predecessor),
        "applicable_evidence_window_start": start,
        "evidence_cutoff": cutoff,
        "snapshot_signed_at": snapshot_signed_at,
        "gate_issued_at": issued_at,
        "gate_expires_at": expires_at,
        "minimum_duration_seconds": 1_209_600,
        "maximum_record_age_seconds": 604_800,
        "maximum_evidence_cutoff_age_seconds": 604_800,
    }
    _commit_ascii_test_root(times, ("self_digest", "signature_envelope"))
    authority = {
        "issuer_id": signer,
        "issuer_role": "release_policy_owner",
        "competence_scope": "product_go_no_go",
        "authority_profile": "product-go-no-go-authority/v1",
        "roster_digest": digest,
        "trust_snapshot_digest": digest,
        "detached_signature": {
            "signature_envelope_field": "signature_envelope",
            "signature_profile": "signature-envelope/v1",
            "authority_domain": "release_head",
        },
    }
    transaction_id = "publish-generation-zero"
    insufficient = "INSUFFICIENT_EXPOSURE"
    invalidators = (
        "adapter_capability",
        "candidate",
        "endpoint_protocol",
        "manifest",
        "model_identity",
        "partner_consent_context",
        "privacy_posture",
        "profile_admission",
        "required_claim",
        "serious_incident",
        "source_ledger",
        "threshold_denominator",
    )
    gate = {
        **common,
        "contract_id": "product-gate-record/v1",
        "artifact_kind": "product-gate-record",
        "basis_mode_and_source_subject_digest": {
            "gate_purpose": purpose,
            "required_source": "published_predecessor_GA_release_head_and_external_commit_proof",
            "published_predecessor": predecessor,
            "source_subject_digest": digest,
        },
        "evidence_snapshot_digest_and_cutoff": {
            "snapshot": binding("product-evidence-snapshot/v1"),
            "snapshot_role": "gate_evidence",
            "evidence_cutoff": cutoff,
            "snapshot_signed_at": snapshot_signed_at,
            "evidence_producer_identity": producer,
            "threshold_definition": threshold,
            "trusted_time_order_contract_digest": contract,
        },
        "applicable_exposure_floor_or_threshold_evaluation_digest": {
            "evaluation": binding("optional-train-start-threshold-evaluation/v1"),
            "threshold_definition": threshold,
            "overall_result": insufficient,
            "criterion_results": [
                {
                    "criterion_id": "eligible-exposure",
                    "metric_definition_digest": digest,
                    "arithmetic_profile_digest": digest,
                    "source_ledger_digest": digest,
                    "result": insufficient,
                    "result_assurance": "diagnostic",
                    "numerator": 0,
                    "denominator": 0,
                    "exact_value": None,
                    "certified_enclosure": None,
                    "reasons": ["No eligible exposure in the test snapshot."],
                }
            ],
        },
        "threshold_definition": threshold,
        "producer_consumer_binding": binding("product-gate-producer-consumer-binding/v1"),
        "trusted_time_order_contract_digest": contract,
        "trusted_time_order_observation": times,
        "gate_series_controller_digest": digest,
        "controller_basis": {
            "basis_kind": "bootstrap_configuration",
            "sequence_key": key,
            "series_id": series,
            "bootstrap_configuration_digest": digest,
            "backend_descriptor_digest": digest,
            "atomic_generation_zero_transaction_id": transaction_id,
            "controller_authority": dict(authority, issuer_id="controller"),
            "authorization_effect": "none",
        },
        "controller_owned_sequence_head_atomic_commit": {
            "operation": "publish_generation",
            "transaction_id": transaction_id,
            "sequence_key": key,
            "expected_controller_basis_digest": digest,
            "target_generation": 0,
            "idempotent_command_digest": digest,
            "authorization_effect": "none",
        },
        "issue_and_expiry": {"issued_at": issued_at, "expires_at": expires_at},
        "gate_series_id_generation_and_predecessor_gate_digest": {
            "gate_series_id": series,
            "generation": 0,
            "predecessor_gate_digest": None,
        },
        "issuer_role_competence_signature_and_identity_separation": {
            "authority": authority,
            "evidence_producer_identity": producer,
        },
        "stable_pilot_post_publication_observation_bundle_digest_when_applicable": None,
        "decision_and_reason": {
            "decision": "defer",
            "reason_codes": [insufficient],
            "reasons": ["No eligible exposure in the test snapshot."],
            "signed_train_amendment": None,
        },
        "invalidators": [
            {
                "invalidator": kind,
                "bound_state_digest": digest,
                "invalidation_policy_digest": digest,
            }
            for kind in invalidators
        ],
    }
    _commit_ascii_test_root(gate, ("self_digest", "signature_envelope"))
    return gate


def _optional_product_threshold_payload(basis_observed_at: str) -> dict[str, Any]:
    gate = _optional_product_gate_payload()
    digest = gate["scope_digest"]
    basis = gate["basis_mode_and_source_subject_digest"]["published_predecessor"]
    basis["trusted_commit_or_readback_at"] = basis_observed_at
    metric = {
        "metric_id": "qualified-demand",
        "metric_definition_digest": digest,
        "numerator_definition_digest": digest,
        "denominator_definition_digest": digest,
        "unit_id": "rate",
        "required_segment_ids": ["eligible"],
        "eligibility_policy_digest": digest,
        "censoring_policy_digest": digest,
    }
    window = 1_209_600
    threshold = {
        "contract_id": "product-threshold-definition/v1",
        "artifact_kind": "product-threshold-definition",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "gate_purpose": gate["gate_purpose"],
        "decision_subject_digest": gate["decision_subject_digest"],
        "target_sprint_and_train": gate["target_sprint_and_train"],
        "scope_digest": digest,
        "signature_envelope": gate["signature_envelope"],
        "authorization_effect": "none",
        "basis_assurance_head_and_external_commit_proof_digests": basis,
        "metric_and_denominator_definition_digests": [metric],
        "hard_thresholds": [
            {
                "criterion_id": "minimum-qualified-demand",
                "metric": metric,
                "comparison": "at_least",
                "threshold": {"representation": "rational", "numerator": "1", "denominator": "2"},
                "required": True,
            },
        ],
        "minimum_observation_window_policy_id_and_floor_seconds": {
            "policy_id": "optional-train-start-minimum-observation-window/v1",
            "definition_digest": digest,
            "floor_seconds": window,
        },
        "minimum_observation_window_seconds": window,
        "source_ledger_namespace_digest": digest,
        "signed_at": gate["trusted_time_order_observation"]["threshold_signed_at"],
        "issuer_authority_and_signature": gate[
            "issuer_role_competence_signature_and_identity_separation"
        ]["authority"],
        "evidence_producer_identity": gate["evidence_snapshot_digest_and_cutoff"][
            "evidence_producer_identity"
        ],
        "change_control_identity": "threshold-change-owner",
        "change_control_policy_digest": digest,
    }
    _commit_ascii_test_root(threshold, ("self_digest", "signature_envelope"))
    return threshold


@pytest.mark.parametrize(
    ("basis_observed_at", "reject"),
    [
        ("2026-10-31T23:59:59.999999Z", False),
        ("2026-11-01T00:00:00.000000Z", False),
        ("2026-11-01T00:00:00.000001Z", True),
    ],
)
def test_optional_threshold_own_predecessor_observation_chronology(
    basis_observed_at: str, reject: bool
) -> None:
    threshold = _optional_product_threshold_payload(basis_observed_at)
    if reject:
        message = "optional threshold embeds a predecessor observation after signing"
        with pytest.raises(ValidationError, match=message):
            product_wire.ProductThresholdDefinition.model_validate(threshold)
        with pytest.raises(ValueError, match=message):
            canonical_v1.require_v1_root_self_digest(threshold["contract_id"], threshold)
    else:
        assert (
            product_wire.ProductThresholdDefinition.model_validate(threshold).model_dump(
                mode="json"
            )
            == threshold
        )
        canonical_v1.require_v1_root_self_digest(threshold["contract_id"], threshold)


def test_optional_gate_accepts_exact_predecessor_and_cutoff_age_ceiling() -> None:
    gate = _optional_product_gate_payload()
    parsed = product_wire.ProductGateRecord.model_validate(gate)
    assert parsed.model_dump(mode="json") == gate
    canonical_v1.require_v1_root_self_digest(parsed.contract_id, gate)


def _generation_zero_product_controller(gate: dict[str, Any]) -> dict[str, Any]:
    bootstrap = copy.deepcopy(gate["controller_basis"])
    controller = {
        **{
            key: gate[key]
            for key in (
                "schema_version",
                "signature_envelope",
                "gate_purpose",
                "decision_subject_digest",
                "target_sprint_and_train",
                "scope_digest",
            )
        },
        "contract_id": "product-gate-series-controller/v1",
        "artifact_kind": "product-gate-series-controller",
        "series_id": bootstrap["series_id"],
        "sequence_key": bootstrap["sequence_key"],
        "controller_revision": 0,
        "state": "OPEN",
        "generation": 0,
        "accepted_generation": dict(
            gate["threshold_definition"], contract_id="product-gate-generation/v1"
        ),
        "gate_digest": gate["self_digest"],
        "expected_predecessor": None,
        "bootstrap_configuration": bootstrap,
        "controller_authority": bootstrap["controller_authority"],
        "append_only_cas_backend_descriptor_digest": bootstrap["backend_descriptor_digest"],
        "committed_transaction": copy.deepcopy(
            gate["controller_owned_sequence_head_atomic_commit"]
        ),
        "co_publication_requirement": {
            "sequence_head_relationship": "same_committed_controller_revision",
            "independent_acceptance": "exactly_one_detached_product_gate_acceptance",
            "transaction_visibility": "all_or_nothing",
            "idempotency": "same_id_same_bytes_same_result_changed_bytes_invalid",
        },
    }
    _commit_ascii_test_root(controller, ("self_digest", "signature_envelope"))
    return controller


@pytest.mark.parametrize(
    ("kind", "transaction_field"),
    [
        ("gate", "controller_owned_sequence_head_atomic_commit"),
        ("controller", "committed_transaction"),
    ],
)
def test_product_generation_zero_requires_exact_bootstrap_transaction(
    kind: str, transaction_field: str
) -> None:
    gate = _optional_product_gate_payload()
    if kind == "gate":
        payload = gate
        model = product_wire.ProductGateRecord
    else:
        payload = _generation_zero_product_controller(gate)
        model = product_wire.ProductGateSeriesController
    assert model.model_validate(payload).model_dump(mode="json") == payload
    canonical_v1.require_v1_root_self_digest(payload["contract_id"], payload)

    payload[transaction_field]["transaction_id"] = "different-generation-zero-transaction"
    _commit_ascii_test_root(payload, ("self_digest", "signature_envelope"))

    error = f"G0 {kind} transaction does not match bootstrap proposal"
    with pytest.raises(ValidationError, match=error):
        model.model_validate(payload)
    with pytest.raises(ValueError, match=error):
        canonical_v1.require_v1_root_self_digest(payload["contract_id"], payload)


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("crossed_predecessor", "different published predecessors"),
        ("stale_time_order", "embedded trusted time order self-digest"),
        ("expiry_over_cutoff_ceiling", "expiry cannot extend record or cutoff freshness maximum"),
    ],
)
def test_optional_gate_rejects_invalid_exact_bindings(mutation: str, error: str) -> None:
    gate = _optional_product_gate_payload()
    times = gate["trusted_time_order_observation"]
    if mutation == "crossed_predecessor":
        basis = times["already_committed_predecessor_basis"]
        basis["external_commit_proof"]["artifact_digest"] = "sha256:" + "b" * 64
    elif mutation == "stale_time_order":
        times["clock_proof"]["evidence_digest"] = "sha256:" + "b" * 64
    else:
        expires = "2026-11-22T00:00:00.000002Z"
        times["gate_expires_at"] = expires
        gate["issue_and_expiry"]["expires_at"] = expires
    if mutation != "stale_time_order":
        _commit_ascii_test_root(times, ("self_digest", "signature_envelope"))
    _commit_ascii_test_root(gate, ("self_digest", "signature_envelope"))

    with pytest.raises(ValidationError, match=error):
        product_wire.ProductGateRecord.model_validate(gate)
    with pytest.raises(ValueError, match=error):
        canonical_v1.require_v1_root_self_digest(gate["contract_id"], gate)


def _preregistered_product_snapshot(gate_purpose: str) -> dict[str, Any]:
    gate = _optional_product_gate_payload()
    time_order = gate["trusted_time_order_observation"]
    digest = gate["scope_digest"]
    threshold = gate["threshold_definition"]
    predecessor = time_order["already_committed_predecessor_basis"]
    purpose_bindings: dict[str, Any] = {"gate_purpose": gate_purpose}
    if gate_purpose == "optional_train_start":
        purpose_bindings.update(
            basis_assurance_head_and_external_commit_proof_digests=copy.deepcopy(predecessor),
            threshold_definition_digest=dict(threshold),
            threshold_evaluation_digest=None,
        )
    else:
        predecessor = None
        purpose_bindings["exposure_floor_evaluation_digest"] = None
        if gate_purpose == "pilot_start":
            purpose_bindings["post_publication_observation_bundle_digest"] = None
        else:
            purpose_bindings["candidate_manifest_qualification_and_pilot_digests"] = [
                dict(threshold, contract_id=contract_id)
                for contract_id in (
                    "release-candidate-manifest/v1",
                    "qualification-bundle/v1",
                    "pilot-bundle/v1",
                )
            ]
    snapshot = {
        "contract_id": "product-evidence-snapshot/v1",
        "artifact_kind": "product-evidence-snapshot",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "signature_envelope": gate["signature_envelope"],
        "gate_purpose": gate_purpose,
        "decision_subject_digest": gate["decision_subject_digest"],
        "target_sprint_and_train": gate["target_sprint_and_train"],
        "scope_digest": digest,
        "authorization_effect": "none",
        "snapshot_role": "preregistration",
        "basis_sprint_release_assurance_head_and_external_commit_proof_when_optional": predecessor,
        "intended_users_and_use_cases": ["Synthetic preregistration scope"],
        "preregistered_metric_thresholds": dict(threshold),
        "threshold_signed_at": time_order["threshold_signed_at"],
        "reviewer_reconstruction": [],
        "operational_and_support_burden": {
            "support_seconds": 0,
            "support_cap_seconds": 0,
            "resource_profile_digest": digest,
            "incident_evidence": [],
            "limitations": [],
        },
        "alternatives": [
            {
                "alternative_id": "synthetic-alternative",
                "demand_metric_definition_digest": digest,
                "exact_qualified_demand": None,
                "evidence": [],
                "unavailable_reason": "Synthetic preregistration has no demand observation.",
            }
        ],
        "evidence_cutoff": time_order["evidence_cutoff"],
        "snapshot_signed_at": time_order["snapshot_signed_at"],
        "trusted_time_order_contract_digest": time_order["contract_definition"],
        "source_metric_and_assumption_digests": [
            dict(time_order["clock_proof"], evidence_kind="assumption")
        ],
        "evidence_producer_identity": "evidence-producer",
        "evidence_producer_signature": {
            "signature_envelope_field": "signature_envelope",
            "signature_profile": "signature-envelope/v1",
            "authority_domain": "observation",
        },
        "source_ledger": {
            "namespace_digest": digest,
            "ledger_digest": digest,
            "provenance_digest": digest,
            "observations": [],
            "total_count": 0,
            "eligible_count": 0,
            "failed_count": 0,
            "ineligible_count": 0,
            "censored_count": 0,
        },
        "purpose_bindings": purpose_bindings,
    }
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))
    return snapshot


def _optional_threshold_evaluation_payload() -> dict[str, Any]:
    definition = _optional_product_threshold_payload("2026-10-31T23:59:59.999999Z")
    snapshot = _preregistered_product_snapshot("optional_train_start")
    basis = definition["basis_assurance_head_and_external_commit_proof_digests"]
    start = definition["signed_at"]
    digest = definition["scope_digest"]
    template = snapshot["preregistered_metric_thresholds"]

    def binding(document: dict[str, Any]) -> dict[str, Any]:
        return dict(
            template,
            contract_id=document["contract_id"],
            artifact_digest=document["self_digest"],
            projection_digest=document["self_digest"],
            exact_source_sha256="sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest(),
        )

    threshold_binding = binding(definition)
    snapshot.update(
        preregistered_metric_thresholds=threshold_binding,
        basis_sprint_release_assurance_head_and_external_commit_proof_when_optional=basis,
        evidence_cutoff=start,
        snapshot_signed_at=start,
    )
    snapshot["purpose_bindings"].update(
        threshold_definition_digest=threshold_binding,
        basis_assurance_head_and_external_commit_proof_digests=copy.deepcopy(basis),
    )
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))
    evidence = basis["trusted_time_evidence"]
    observations = [
        {
            "work_unit_id": f"work-{index}",
            "ledger_position": index,
            "source_run_id": f"run-{index}",
            "canonical_operation_id": f"operation-{index}",
            "operation_origin": "partner_end_to_end",
            "execution_status": "completed",
            "processing_status": "valid",
            "eligibility_policy_digest": digest,
            "packet_digest": "sha256:" + str(index + 1) * 64,
            "candidate_digest": None,
            "profile_instance_id": "profile",
            "partner_id": f"partner-{index}",
            "organization_id": f"org-{index}",
            "context_id": f"context-{index}",
            "observed_at": observed_at,
            "disposition": "eligible",
            "conclusion": conclusion,
            "reasons": [],
            "support_seconds": 1,
            "incident_ids": [],
            "source_evidence": dict(evidence, evidence_kind="source_ledger"),
        }
        for index, (observed_at, conclusion) in enumerate(
            (
                ("2026-11-01T00:00:00.000001Z", "supported"),
                ("2026-11-02T00:00:00Z", "violated"),
            )
        )
    ]
    ledger_digest = "sha256:" + "b" * 64
    result = _product_satisfied_criterion_payload()
    result["source_ledger_digest"] = ledger_digest
    evaluation = {
        "contract_id": "optional-train-start-threshold-evaluation/v1",
        "artifact_kind": "optional-train-start-threshold-evaluation",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "signature_envelope": definition["signature_envelope"],
        "gate_purpose": "optional_train_start",
        "decision_subject_digest": definition["decision_subject_digest"],
        "target_sprint_and_train": definition["target_sprint_and_train"],
        "scope_digest": digest,
        "basis_assurance_head_and_external_commit_proof_digests": basis,
        "threshold_definition_digest_and_signature_receipt": {
            "threshold_definition_digest": threshold_binding,
            "signature_receipt": dict(evidence, evidence_kind="threshold_signature"),
            "signed_at": start,
        },
        "input_snapshot": binding(snapshot),
        "input_snapshot_role": "preregistration",
        "exposure_floor_evaluation": None,
        "exposure_floor_requirement": {
            "applicability": "not_applicable",
            "selection_policy_digest": digest,
            "selection_evidence": dict(evidence, evidence_kind="policy"),
        },
        "trusted_threshold_freeze_time": start,
        "observation_window_start": start,
        "minimum_observation_window_seconds": definition["minimum_observation_window_seconds"],
        "metric_and_denominator_definition_digests": definition[
            "metric_and_denominator_definition_digests"
        ],
        "hard_thresholds": definition["hard_thresholds"],
        "qualified_demand": {
            "comparison_policy_digest": digest,
            "selected_profile_comparison": [dict(result, criterion_id="selected-demand")],
            "portfolio_alternative_comparison": [dict(result, criterion_id="portfolio-demand")],
        },
        "adoption_and_repeated_use": [dict(result, criterion_id="repeated-use")],
        "portfolio_alternatives": [
            {
                "alternative_id": "synthetic-alternative",
                "demand_metric_definition_digest": result["metric_definition_digest"],
                "exact_qualified_demand": result["exact_value"],
                "evidence": [dict(evidence, evidence_kind="source_metric")],
                "unavailable_reason": None,
            }
        ],
        "source_ledger_digest": dict(
            snapshot["source_ledger"],
            ledger_digest=ledger_digest,
            observations=observations,
            total_count=len(observations),
            eligible_count=len(observations),
        ),
        "evidence_cutoff": "2026-11-15T00:00:00Z",
        "criterion_results": [result],
        "overall_result": "SATISFIED",
    }
    _commit_ascii_test_root(evaluation, ("self_digest", "signature_envelope"))
    return evaluation


def test_optional_threshold_evaluation_requires_full_window_and_hard_comparison() -> None:
    exact = _optional_threshold_evaluation_payload()
    model = product_wire.OptionalTrainStartThresholdEvaluation
    assert model.model_validate(exact).model_dump(mode="json") == exact
    canonical_v1.require_v1_root_self_digest(exact["contract_id"], exact)

    strict = copy.deepcopy(exact)
    strict["hard_thresholds"][0]["comparison"] = "strictly_greater"
    short = copy.deepcopy(exact)
    short["evidence_cutoff"] = "2026-11-14T23:59:59.999999Z"
    for invalid, reason in (
        (strict, "optional satisfied criterion does not establish its declared hard threshold"),
        (short, "optional satisfied result contradicts duration or either demand comparison"),
    ):
        _commit_ascii_test_root(invalid, ("self_digest", "signature_envelope"))
        with pytest.raises(ValidationError, match=reason):
            model.model_validate(invalid)
        with pytest.raises(ValueError, match=reason):
            canonical_v1.require_v1_root_self_digest(invalid["contract_id"], invalid)


@pytest.mark.parametrize("gate_purpose", ["pilot_start", "ga_ship", "optional_train_start"])
def test_product_snapshot_accepts_exact_preregistered_threshold(gate_purpose: str) -> None:
    snapshot = _preregistered_product_snapshot(gate_purpose)
    parsed = product_wire.ProductEvidenceSnapshot.model_validate(snapshot)
    assert parsed.model_dump(mode="json") == snapshot
    canonical_v1.require_v1_root_self_digest(parsed.contract_id, snapshot)


def test_optional_product_snapshot_rejects_another_exact_threshold_source() -> None:
    snapshot = _preregistered_product_snapshot("optional_train_start")
    purpose_threshold = snapshot["purpose_bindings"]["threshold_definition_digest"]
    purpose_threshold["exact_source_sha256"] = "sha256:" + "b" * 64
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))

    error = "optional snapshot binds different frozen threshold definitions"
    with pytest.raises(ValidationError, match=error):
        product_wire.ProductEvidenceSnapshot.model_validate(snapshot)
    with pytest.raises(ValueError, match=error):
        canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)


@pytest.mark.parametrize(
    ("basis_at", "observed_at", "disposition", "reject"),
    [
        pytest.param(
            "2026-11-01T00:00:00.000001Z",
            "2026-11-01T00:00:00Z",
            "eligible",
            True,
            id="predecessor-later-one-microsecond-early",
        ),
        pytest.param(
            "2026-11-01T00:00:00.000001Z",
            "2026-11-01T00:00:00.000001Z",
            "eligible",
            False,
            id="exact-predecessor-boundary",
        ),
        pytest.param(
            "2026-11-01T00:00:00.000001Z",
            "2026-11-01T00:00:00.000002Z",
            "eligible",
            False,
            id="after-predecessor-boundary",
        ),
        pytest.param(
            "2026-11-01T00:00:00.000001Z",
            "2026-11-01T00:00:00Z",
            "ineligible",
            False,
            id="retain-earlier-ineligible-row",
        ),
        pytest.param(
            "2026-10-31T23:59:59.999999Z",
            "2026-10-31T23:59:59.999999Z",
            "eligible",
            True,
            id="threshold-later-one-microsecond-early",
        ),
        pytest.param(
            "2026-10-31T23:59:59.999999Z",
            "2026-11-01T00:00:00Z",
            "eligible",
            False,
            id="exact-threshold-boundary",
        ),
    ],
)
def test_optional_gate_evidence_snapshot_enforces_later_of_eligibility(
    basis_at: str, observed_at: str, disposition: str, reject: bool
) -> None:
    snapshot = _preregistered_product_snapshot("optional_train_start")
    snapshot["snapshot_role"] = "gate_evidence"
    snapshot["purpose_bindings"]["threshold_evaluation_digest"] = dict(
        snapshot["preregistered_metric_thresholds"],
        contract_id="optional-train-start-threshold-evaluation/v1",
    )
    basis = snapshot["basis_sprint_release_assurance_head_and_external_commit_proof_when_optional"]
    basis["trusted_commit_or_readback_at"] = basis_at
    snapshot["purpose_bindings"]["basis_assurance_head_and_external_commit_proof_digests"] = (
        copy.deepcopy(basis)
    )
    eligible = disposition == "eligible"
    digest = snapshot["scope_digest"]
    snapshot["source_ledger"].update(
        observations=[
            {
                "work_unit_id": "unit",
                "ledger_position": 0,
                "source_run_id": "source-run",
                "canonical_operation_id": "operation",
                "operation_origin": "partner_end_to_end",
                "execution_status": "completed",
                "processing_status": "valid",
                "eligibility_policy_digest": digest,
                "packet_digest": digest,
                "candidate_digest": None,
                "profile_instance_id": None,
                "partner_id": "partner",
                "organization_id": "organization",
                "context_id": "context",
                "observed_at": observed_at,
                "disposition": disposition,
                "conclusion": "supported" if eligible else "not_evaluated",
                "reasons": [] if eligible else ["Observation precedes the eligible window."],
                "support_seconds": 0,
                "incident_ids": [],
                "source_evidence": dict(
                    snapshot["source_metric_and_assumption_digests"][0],
                    evidence_kind="source_ledger",
                ),
            }
        ],
        total_count=1,
        eligible_count=int(eligible),
        ineligible_count=int(not eligible),
    )
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))
    if reject:
        message = "eligible observation precedes the applicable observation start"
        with pytest.raises(ValidationError, match=message):
            product_wire.ProductEvidenceSnapshot.model_validate(snapshot)
        with pytest.raises(ValueError, match=message):
            canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)
    else:
        assert (
            product_wire.ProductEvidenceSnapshot.model_validate(snapshot).model_dump(mode="json")
            == snapshot
        )
        canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)


@pytest.mark.parametrize(
    ("basis_at", "reject"),
    [
        ("2026-11-15T00:00:00.000002Z", False),
        ("2026-11-15T00:00:00.000003Z", True),
    ],
)
def test_optional_snapshot_requires_predecessor_observation_by_signing(
    basis_at: str, reject: bool
) -> None:
    snapshot = _preregistered_product_snapshot("optional_train_start")
    snapshot["evidence_cutoff"] = snapshot["snapshot_signed_at"]
    basis = snapshot["basis_sprint_release_assurance_head_and_external_commit_proof_when_optional"]
    basis["trusted_commit_or_readback_at"] = basis_at
    snapshot["purpose_bindings"]["basis_assurance_head_and_external_commit_proof_digests"] = (
        copy.deepcopy(basis)
    )
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))
    if reject:
        message = "optional snapshot embeds a predecessor observation after signing"
        with pytest.raises(ValidationError, match=message):
            product_wire.ProductEvidenceSnapshot.model_validate(snapshot)
        with pytest.raises(ValueError, match=message):
            canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)
    else:
        assert (
            product_wire.ProductEvidenceSnapshot.model_validate(snapshot).model_dump(mode="json")
            == snapshot
        )
        canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)


@pytest.mark.parametrize(
    ("gate_purpose", "evaluation_field", "expected_contract", "wrong_contract"),
    [
        (
            "pilot_start",
            "exposure_floor_evaluation_digest",
            "product-exposure-floor-evaluation/v1",
            "optional-train-start-threshold-evaluation/v1",
        ),
        (
            "ga_ship",
            "exposure_floor_evaluation_digest",
            "product-exposure-floor-evaluation/v1",
            "optional-train-start-threshold-evaluation/v1",
        ),
        (
            "optional_train_start",
            "threshold_evaluation_digest",
            "optional-train-start-threshold-evaluation/v1",
            "product-exposure-floor-evaluation/v1",
        ),
    ],
)
def test_gate_evidence_snapshot_requires_exact_evaluation_contract_for_purpose(
    gate_purpose: str, evaluation_field: str, expected_contract: str, wrong_contract: str
) -> None:
    snapshot = _preregistered_product_snapshot(gate_purpose)
    snapshot["snapshot_role"] = "gate_evidence"
    bindings = snapshot["purpose_bindings"]
    if gate_purpose == "pilot_start":
        bindings["post_publication_observation_bundle_digest"] = dict(
            snapshot["source_metric_and_assumption_digests"][0],
            evidence_kind="observation_bundle",
        )
    evaluation = dict(snapshot["preregistered_metric_thresholds"], contract_id=expected_contract)
    bindings[evaluation_field] = evaluation
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))

    assert (
        product_wire.ProductEvidenceSnapshot.model_validate(snapshot).model_dump(mode="json")
        == snapshot
    )
    canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)

    evaluation["contract_id"] = wrong_contract
    _commit_ascii_test_root(snapshot, ("self_digest", "signature_envelope"))

    message = "snapshot evaluation has the wrong contract for its purpose"
    with pytest.raises(ValidationError, match=message):
        product_wire.ProductEvidenceSnapshot.model_validate(snapshot)
    with pytest.raises(ValueError, match=message):
        canonical_v1.require_v1_root_self_digest(snapshot["contract_id"], snapshot)


@pytest.mark.parametrize("shared_digest", [False, True])
def test_statistical_veto_allocation_rejects_a_renamed_receipt(shared_digest: bool) -> None:
    def external(
        dependency_kind: str, instance_id: str, digest: str, *, domain: str | None = None
    ) -> dict[str, object]:
        return {
            "kind": "external",
            "dependency_kind": dependency_kind,
            "instance_id": instance_id,
            "digest": digest,
            "digest_basis": "domain-separated-projection" if domain else "exact-file-bytes",
            "projection_domain": domain,
        }

    allocation_digest = "sha256:" + "a" * 64
    crossing_digest = allocation_digest if shared_digest else "sha256:" + "b" * 64
    value = {
        "family_root_digest": _D,
        "registration_id": "fixture-registration",
        "endpoint_id": "fixture-endpoint",
        "registration_state_projection_contract_id": "registration-state-projection/v1",
        "registration_state_projection": external(
            "source-ledger", "fixture-state", _D, domain="registration-state-projection/v1"
        ),
        "family_alpha_fail": _product_exact_ratio(1, 20),
        "endpoint_weight": _product_exact_ratio(1, 2),
        "registration_weight": _product_exact_ratio(1, 3),
        "effective_alpha_fail": _product_exact_ratio(1, 120),
        "allocation_policy_reference": external("policy", "fixture-policy", _D),
        "allocation_receipt_reference": external(
            "source-ledger", "allocation-instance", allocation_digest
        ),
        "crossing_receipt_reference": external(
            "source-ledger", "crossing-instance", crossing_digest
        ),
    }
    if shared_digest:
        with pytest.raises(ValidationError, match="repeats a receipt digest"):
            matching_wire.VetoAllocationBinding.model_validate(value)
    else:
        binding = matching_wire.VetoAllocationBinding.model_validate(value)
        assert binding.allocation_receipt_reference.digest == allocation_digest
        assert binding.crossing_receipt_reference.digest == crossing_digest


def _d1_checkpoint(crossing_direction: str) -> dict[str, Any]:
    half = _product_exact_ratio(1, 2)
    zero, one = _product_exact_ratio(0, 1), _product_exact_ratio(1, 1)
    scope = dict.fromkeys(
        (
            "family_root_digest",
            "family_root_creation_receipt_digest",
            "program_decision_digest",
            "required_claim_namespace_digest",
            "population_frame_digest",
            "policy_lineage_digest",
            "horizon_closure_policy_digest",
        ),
        _D,
    )
    scope["tenant_id"] = "fixture-tenant"
    protocol = dict.fromkeys(
        (
            "sampling_design_digest",
            "frozen_probability_distribution_digest",
            "cluster_derivation_digest",
            "reducer_digest",
            "within_draw_protocol_digest",
            "full_filtration_contract_digest",
            "model_identity_requirement_digest",
            "stationarity_assumption_digest",
            "quarantine_protocol_digest",
            "retry_protocol_digest",
            "missingness_protocol_digest",
        ),
        _D,
    )
    protocol.update(
        sampling_design_id="iid-superpopulation-draw/v1",
        retry_attempt_limit=1,
        draw_timeout_seconds=30,
    )
    direction_rows = {}
    states = {}
    clusters = []
    commitments = []
    for position in (1, 2):
        draw = _ascii_test_wire_digest("fixture-d1-draw", position)
        commitment = _ascii_test_wire_digest("fixture-d1-checkpoint", position)
        tick = 10 * position
        commitments.append(
            {
                "batch_ordinal": position,
                "first_position": position,
                "last_position": position,
                "committed_last_position": position,
                "checkpoint_tick": tick,
                "checkpoint_evidence_digest": commitment,
                "bet": zero,
            }
        )
        clusters.append(
            {
                **dict.fromkeys(
                    (
                        "batch_assignment_digest",
                        "endpoint_set_digest",
                        "within_draw_protocol_digest",
                        "source_evidence_digest",
                        "terminal_disposition_digest",
                        "rng_root_digest",
                        "execution_context_digest",
                    ),
                    _D,
                ),
                "position": position,
                "batch_ordinal": position,
                "cluster_identity": {
                    "cluster_contract_id": "verifier-scheduled-draw-cluster/v1",
                    "position": position,
                    "signed_draw_receipt_digest": draw,
                    "sampling_design_digest": _D,
                    "reset_isolation_receipt_digest": _D,
                    "case_lineage_digest": _D,
                },
                "source_identity": {
                    "identity_contract_id": "source-event-identity/v1",
                    "run_id": "fixture-run",
                    "producer_id": "fixture-producer",
                    "producer_epoch": "fixture-epoch",
                    "event_id": f"event-{position}",
                },
                "draw_receipt_digest": draw,
                "committed_checkpoint_digest": commitment,
                "checkpoint_tick": tick,
                "draw_issued_tick": tick + 1,
                "execution_start_tick": tick + 2,
                "terminal_tick": tick + 3,
            }
        )
    method = "bounded-mean-directional-e/v1"
    for direction in ("PASS", "FAIL"):
        crossing = direction == crossing_direction
        direction_rows[direction] = {
            **dict.fromkeys(
                (
                    "method_version_digest",
                    "decision_adapter_digest",
                    "method_admission_digest",
                    "qualification_digest",
                    "allocation_receipt_digest",
                ),
                _D,
            ),
            "direction": direction,
            "method_id": method,
            "endpoint_weight": one,
            "effective_alpha": _product_exact_ratio(3, 4) if crossing else half,
        }
        numeric = {
            **dict.fromkeys(
                (
                    "algorithm_version_digest",
                    "source_digest",
                    "protocol_digest",
                    "arithmetic_profile_digest",
                    "rounding_policy_digest",
                    "work_profile_digest",
                    "platform_dependency_profile_digest",
                    "enclosure_certificate_digest",
                ),
                _D,
            ),
            "assurance": "certified_enclosure",
            "lower": one,
            "upper": _product_exact_ratio(3, 2) if crossing else one,
            "algorithm_id": "fixture-algorithm",
            "precision_bits": 64,
            "work_status": "completed",
            "randomization_identity_digest": None,
        }
        next_bet = (-1 if direction == "PASS" else 1) if crossing else 0
        states[direction] = {
            "direction": direction,
            "consumed_values": [zero, zero] if crossing_direction == "PASS" else [one, one],
            "batch_bets": [
                commitments[0],
                dict(commitments[1], bet=_product_exact_ratio(next_bet, 1)),
            ],
            "current_wealth": numeric,
            "historical_maximum": dict(numeric),
            "first_crossing": {
                "prefix": 2,
                "atomic_update_tick": 23,
                "crossing_certificate_digest": _D,
            }
            if crossing
            else None,
        }
    checkpoint = {
        **dict.fromkeys(
            (
                "registration_digest",
                "statistical_identity_digest",
                "endpoint_set_digest",
                "predecessor_checkpoint_digest",
                "writer_lease_receipt_digest",
                "expected_head_digest",
                "ordered_source_ledger_digest",
                "consumed_prefix_head_digest",
                "schedule_parameters_digest",
                "batch_assignment_digest",
                "full_filtration_contract_digest",
                "allocation_context_digest",
                "predecessor_registration_projection_digest",
            ),
            _D,
        ),
        "contract_id": "statistical-checkpoint/v1",
        "artifact_kind": "statistical-checkpoint",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "scope": scope,
        "registration_index": 1,
        "registration_lifecycle": "activated",
        "registration_stop_status": "DECISIVE_CLOSED",
        "protocol": protocol,
        "schedule": {
            "predictable_update_protocol_id": "fixed-batch-boundary/v1",
            "batch_schedule_parameters_digest": _D,
            "batch_assignment_digest": _D,
            "horizon": 3,
            "first_batch_size": 1,
            "batch_size": 1,
            "maximum_in_flight": 1,
            "analysis_order": "registered_position_order",
            "next_batch_gate": "all_launched_positions_terminal",
        },
        "work_profile": {
            "work_profile_digest": _D,
            "arithmetic_profile_digest": _D,
            "maximum_digits": 16,
            "maximum_operations": 4096,
            "maximum_precision_bits": 64,
            "maximum_wall_seconds": 10,
            "maximum_memory_bytes": 1048576,
        },
        "checkpoint_ordinal": 2,
        "checkpoint_tick": 24,
        "issued_at_utc": "2026-11-10T00:00:00Z",
        "signer_id": "fixture-signer",
        "atomic_publication_intent": {
            "transaction_id": "fixture-transaction",
            "family_root_digest": _D,
            "statistical_identity_digest": _D,
            "registration_index": 1,
            "expected_checkpoint_head_digest": _D,
            "checkpoint_ordinal": 2,
            "checkpoint_tick": 24,
            "consumed_prefix_head_digest": _D,
            "writer_lease_receipt_digest": _D,
        },
        "consumed_prefix": 2,
        "ordered_clusters": clusters,
        "endpoint_registrations": [
            {
                "endpoint_id": "fixture-endpoint",
                "endpoint_definition_digest": _D,
                "endpoint_protocol_digest": _D,
                "normalized_lower": zero,
                "normalized_upper": one,
                "registered_margin": half,
                "mandatory_pass": True,
                "reporting": None,
                "pass_direction": direction_rows["PASS"],
                "fail_veto_direction": direction_rows["FAIL"],
            }
        ],
        "endpoints": [
            {
                "endpoint_id": "fixture-endpoint",
                "endpoint_protocol_digest": _D,
                "d1": {
                    "method_id": method,
                    "registered_margin": half,
                    "pass_state": states["PASS"],
                    "fail_state": states["FAIL"],
                },
                "b1": None,
                "endpoint_state": crossing_direction,
                "frozen_decision_prefix": 2,
                "endpoint_close_evidence_digest": _D,
            }
        ],
        "predictable_update_protocol_id": "fixed-batch-boundary/v1",
        "close_policy": "close-on-first-decisive-crossing/v1",
        "committed_next_batch": None,
        "authorization_effect": "none",
    }
    _commit_ascii_test_root(checkpoint)
    return checkpoint


@pytest.mark.parametrize("direction", ["PASS", "FAIL"])
@pytest.mark.parametrize(
    ("upper", "contradiction"), [((13, 10), True), ((4, 3), True), ((3, 2), False)]
)
def test_d1_crossing_requires_historical_maximum_upper_above_exact_threshold(
    direction: str, upper: tuple[int, int], contradiction: bool
) -> None:
    value = _d1_checkpoint(direction)
    value["endpoints"][0]["d1"][f"{direction.lower()}_state"]["historical_maximum"]["upper"] = (
        _product_exact_ratio(*upper)
    )
    _commit_ascii_test_root(value)
    if contradiction:
        message = "D1 crossing contradicts the historical maximum upper bound"
        with pytest.raises(ValidationError, match=message):
            statistical_wire.StatisticalCheckpoint.model_validate(value)
        with pytest.raises(ValueError, match=message):
            canonical_v1.require_v1_root_self_digest(value["contract_id"], value)
    else:
        parsed = statistical_wire.StatisticalCheckpoint.model_validate(value)
        assert parsed.authorization_effect == "none"
        canonical_v1.require_v1_root_self_digest(value["contract_id"], value)


def _inspect_statistical_original(
    value: dict[str, Any],
) -> canonical_v1.V1OriginalContentReadback:
    _commit_ascii_test_root(value)
    raw = _ascii_test_wire_bytes(value)
    return canonical_v1.inspect_v1_original_content(
        raw,
        expected_contract_id=value["contract_id"],
        expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
        expected_projection_digest=value["self_digest"],
    )


@pytest.mark.parametrize(
    ("result_name", "lower", "upper", "work_status", "expected_error"),
    [
        ("current_wealth", (1, 1), (1, 1), "completed", False),
        ("current_wealth", (1, 2), (2, 1), "NUMERIC_RESOLUTION_INSUFFICIENT", False),
        ("historical_maximum", (1, 2), (2, 1), "resource_exhausted", False),
        ("current_wealth", (0, 1), (0, 1), "completed", True),
        ("current_wealth", (2, 1), (2, 1), "completed", True),
        ("historical_maximum", (2, 1), (2, 1), "completed", True),
    ],
)
def test_original_reader_checks_all_zero_d1_wealth_bounds(
    result_name: str,
    lower: tuple[int, int],
    upper: tuple[int, int],
    work_status: str,
    expected_error: bool,
) -> None:
    value = _d1_checkpoint("PASS")
    replay = value["endpoints"][0]["d1"]
    # The PASS path uses a nonzero second bet and can end with exact wealth above one.
    pass_wealth = _product_exact_ratio(3, 2)
    replay["pass_state"]["current_wealth"].update(
        assurance="exact", lower=pass_wealth, upper=pass_wealth, enclosure_certificate_digest=None
    )
    zero_state = replay["fail_state"]
    for result in (zero_state["current_wealth"], zero_state["historical_maximum"]):
        result.update(lower=_product_exact_ratio(1, 2), upper=_product_exact_ratio(2, 1))
    selected = zero_state[result_name]
    selected.update(
        lower=_product_exact_ratio(*lower),
        upper=_product_exact_ratio(*upper),
        work_status=work_status,
    )
    if lower == upper:
        selected.update(assurance="exact", enclosure_certificate_digest=None)
    if expected_error:
        with pytest.raises(
            ValueError, match="all-zero D1 replay bets require wealth bounds containing one"
        ):
            _inspect_statistical_original(value)
    else:
        assert _inspect_statistical_original(value).projection_digest == value["self_digest"]


def test_original_reader_rejects_all_zero_d1_crossing_in_later_batch() -> None:
    value = _d1_checkpoint("PASS")
    state = value["endpoints"][0]["d1"]["pass_state"]
    # The wide enclosure contains one and exceeds the threshold, but the exact wealth is one.
    state["batch_bets"][1]["bet"] = _product_exact_ratio(0, 1)
    with pytest.raises(ValueError, match="all-zero D1 replay bets cannot produce a crossing"):
        _inspect_statistical_original(value)


def _d1_checkpoint_with_two_fixed_batches(
    terminals: tuple[int, ...], checkpoint_tick: int
) -> dict[str, Any]:
    value = _d1_checkpoint("PASS")
    batch_size = len(terminals) // 2
    value["schedule"].update(
        first_batch_size=batch_size,
        batch_size=batch_size,
        horizon=len(terminals) + 1,
        maximum_in_flight=batch_size,
    )
    first_batch_row, second_batch_row = value["ordered_clusters"]
    clusters = []
    for position, terminal in enumerate(terminals, start=1):
        row = copy.deepcopy(first_batch_row if position <= batch_size else second_batch_row)
        draw = _ascii_test_wire_digest("fixture-prefix-draw", position)
        row.update(position=position, draw_receipt_digest=draw, terminal_tick=terminal)
        row["source_identity"]["event_id"] = f"fixture-prefix-event-{position}"
        row["cluster_identity"].update(position=position, signed_draw_receipt_digest=draw)
        clusters.append(row)

    prior = second_batch_row["committed_checkpoint_digest"]
    value.update(
        consumed_prefix=len(terminals),
        ordered_clusters=clusters,
        checkpoint_tick=checkpoint_tick,
        expected_head_digest=prior,
        predecessor_checkpoint_digest=prior,
    )
    value["atomic_publication_intent"].update(
        checkpoint_tick=checkpoint_tick, expected_checkpoint_head_digest=prior
    )
    registered = value["endpoint_registrations"][0]
    registered["pass_direction"]["effective_alpha"] = _product_exact_ratio(9, 20)
    registered["fail_veto_direction"]["effective_alpha"] = _product_exact_ratio(1, 4)
    endpoint = value["endpoints"][0]
    for state in (endpoint["d1"]["pass_state"], endpoint["d1"]["fail_state"]):
        state["consumed_values"] = [_product_exact_ratio(0, 1) for _ in terminals]
        first, second = state["batch_bets"]
        first.update(last_position=batch_size, committed_last_position=batch_size)
        second.update(
            first_position=batch_size + 1,
            last_position=len(terminals),
            committed_last_position=len(terminals),
        )
    return value


def _set_fixed_batch_pass(
    endpoint: dict[str, Any], prefix: int, tick: int, wealth: tuple[int, int]
) -> None:
    endpoint["frozen_decision_prefix"] = prefix
    state = endpoint["d1"]["pass_state"]
    state["consumed_values"] = state["consumed_values"][:prefix]
    state["batch_bets"][-1]["last_position"] = prefix
    exact_wealth = _product_exact_ratio(*wealth)
    for result in (state["current_wealth"], state["historical_maximum"]):
        result.update(
            assurance="exact",
            lower=exact_wealth,
            upper=exact_wealth,
            enclosure_certificate_digest=None,
        )
    state["first_crossing"].update(prefix=prefix, atomic_update_tick=tick)


@pytest.mark.parametrize("crossing_tick", [25, 26, 27])
def test_checkpoint_original_crossing_waits_for_its_complete_source_prefix(
    crossing_tick: int,
) -> None:
    value = _d1_checkpoint_with_two_fixed_batches((13, 14, 26, 23), checkpoint_tick=27)
    # The preceding terminal tick is 26 while position four terminates at 23.
    _set_fixed_batch_pass(value["endpoints"][0], 4, crossing_tick, (9, 4))
    if crossing_tick < 26:
        with pytest.raises(
            ValueError, match="crossing tick is outside its completed source/checkpoint order"
        ):
            _inspect_statistical_original(value)
    else:
        assert _inspect_statistical_original(value).projection_digest == value["self_digest"]


def _d1_close_from_checkpoint(
    checkpoint: dict[str, Any], conclusion: str, *, close_tick: int
) -> dict[str, Any]:
    _commit_ascii_test_root(checkpoint)
    close = {
        **dict.fromkeys(
            (
                "predecessor_ledger_entry_digest",
                "launched_position_set_digest",
                "compiler_consumer_registry_digest",
                "no_next_batch_gate_digest",
            ),
            _D,
        ),
        **{
            name: checkpoint[name]
            for name in (
                "schema_version",
                "scope",
                "registration_digest",
                "registration_index",
                "statistical_identity_digest",
                "endpoint_set_digest",
                "endpoint_registrations",
                "issued_at_utc",
                "signer_id",
                "close_policy",
                "authorization_effect",
            )
        },
        "contract_id": "statistical-bundle-close-receipt/v1",
        "artifact_kind": "statistical-bundle-close-receipt",
        "registration_lifecycle_at_decision": "activated",
        "final_checkpoint_digest": checkpoint["self_digest"],
        "atomic_close_publication_intent": {
            "transaction_id": "fixture-close-transaction",
            "statistical_identity_digest": checkpoint["statistical_identity_digest"],
            "registration_index": checkpoint["registration_index"],
            "expected_lifecycle_ledger_entry_digest": _D,
            "final_checkpoint_digest": checkpoint["self_digest"],
            "close_tick": close_tick,
            "no_next_batch_gate_digest": _D,
            "operation": "close_registration_without_next_batch",
        },
        "close_tick": close_tick,
        "terminal_reason": "decisive_crossing",
        "conclusion": conclusion,
        "registration_decision_prefix": checkpoint["consumed_prefix"],
        "horizon": checkpoint["schedule"]["horizon"],
        "launched_positions": list(range(1, checkpoint["consumed_prefix"] + 1)),
        "endpoint_vector": [
            {
                "endpoint_id": row["endpoint_id"],
                "mandatory_pass": reg["mandatory_pass"],
                "fail_veto_enabled": reg["fail_veto_direction"] is not None,
                "state": row["endpoint_state"],
                "pass_crossing": row["d1"]["pass_state"]["first_crossing"]
                if reg["mandatory_pass"]
                else None,
                "fail_crossing": row["d1"]["fail_state"]["first_crossing"]
                if reg["fail_veto_direction"] is not None
                else None,
                "decision_prefix": row["frozen_decision_prefix"],
                "result_artifact_digest": _D,
            }
            for reg, row in zip(
                checkpoint["endpoint_registrations"], checkpoint["endpoints"], strict=True
            )
        ],
        "consumer_instances": [
            {
                "consumer_instance_id": f"fixture-instance-{ordinal}",
                "claim_id": "fixture-claim",
                "consumer_id": "fixture-statistical-consumer",
                "requirement_id": "fixture-requirement",
                "endpoint_id": row["endpoint_id"],
                "obligation_id": None,
                "nullable_projection_contract_digest": _D,
                "consumer_kind": "statistical",
                "compiler_derivation_digest": _D,
                "consumer_contract_digest": _D,
            }
            for ordinal, row in enumerate(checkpoint["endpoint_registrations"], start=1)
        ],
        "drain_state": "PENDING_LAUNCHED_EVIDENCE_DRAIN",
        "limitations": [],
    }
    _commit_ascii_test_root(close)
    return close


@pytest.mark.parametrize(
    ("first_tick", "later_tick", "admitted"),
    [(26, 27, True), (26, 26, True), (27, 26, False)],
)
def test_statistical_original_crossing_ticks_follow_registered_prefix_order(
    first_tick: int, later_tick: int, admitted: bool
) -> None:
    value = _d1_checkpoint_with_two_fixed_batches((13, 14, 15, 22, 26, 23), checkpoint_tick=28)
    late_endpoint = value["endpoints"][0]
    late_registration = value["endpoint_registrations"][0]
    late_endpoint["d1"]["fail_state"] = None
    late_registration["fail_veto_direction"] = None
    early_endpoint = copy.deepcopy(late_endpoint)
    early_registration = copy.deepcopy(late_registration)
    early_endpoint["endpoint_id"] = early_registration["endpoint_id"] = "fixture-early-pass"
    value["endpoints"].append(early_endpoint)
    value["endpoint_registrations"].append(early_registration)
    # Both thresholds are 20/9. The early stream crosses at 9/4, while a
    # different observation holds the later stream at 15/8 through position five.
    late_endpoint["d1"]["pass_state"]["consumed_values"][4] = _product_exact_ratio(1, 4)
    _set_fixed_batch_pass(early_endpoint, 5, first_tick, (9, 4))
    _set_fixed_batch_pass(late_endpoint, 6, later_tick, (45, 16))
    close = _d1_close_from_checkpoint(value, "PASS", close_tick=29)

    for record in (value, close):
        if admitted:
            assert _inspect_statistical_original(record).projection_digest == record["self_digest"]
        else:
            with pytest.raises(
                ValueError, match="crossing ticks reverse registered position order"
            ):
                _inspect_statistical_original(record)


@pytest.mark.parametrize("second_tick", [23, 24])
def test_statistical_roots_require_one_atomic_tick_per_position(second_tick: int) -> None:
    checkpoint = _d1_checkpoint("PASS")
    second = _d1_checkpoint("FAIL")
    registration = second["endpoint_registrations"][0]
    registration.update(endpoint_id="fixture-sentinel", mandatory_pass=False, pass_direction=None)
    replay = second["endpoints"][0]
    replay["endpoint_id"] = registration["endpoint_id"]
    replay["d1"]["pass_state"] = None
    replay["d1"]["fail_state"]["first_crossing"]["atomic_update_tick"] = second_tick
    checkpoint["endpoint_registrations"].append(registration)
    checkpoint["endpoints"].append(replay)
    close = _d1_close_from_checkpoint(checkpoint, "FAIL", close_tick=25)

    for value, model in (
        (checkpoint, statistical_wire.StatisticalCheckpoint),
        (close, statistical_wire.StatisticalBundleCloseReceipt),
    ):
        if second_tick == 23:
            assert model.model_validate(value).authorization_effect == "none"
            canonical_v1.require_v1_root_self_digest(value["contract_id"], value)
        else:
            message = "crossings at one registered position must share an atomic update tick"
            with pytest.raises(ValidationError, match=message):
                model.model_validate(value)
            with pytest.raises(ValueError, match=message):
                canonical_v1.require_v1_root_self_digest(value["contract_id"], value)


def _statistical_registration_fixture(
    lifecycle: str = "activated", index: int = 1
) -> dict[str, Any]:
    checkpoint = _d1_checkpoint("PASS")
    allocated = lifecycle in ("activated", "closed")
    endpoints = copy.deepcopy(checkpoint["endpoint_registrations"])
    for endpoint in endpoints:
        for name in ("pass_direction", "fail_veto_direction"):
            direction = endpoint[name]
            if direction is not None:
                direction["effective_alpha"] = (
                    _product_exact_ratio(1, 20 * index * (index + 1)) if allocated else None
                )
                direction["allocation_receipt_digest"] = _D if allocated else None
    activation = (
        {
            **dict.fromkeys(
                (
                    "activation_receipt_digest",
                    "activation_preview_digest",
                    "preview_signature_receipt_digest",
                    "expected_family_head_digest",
                    "activated_statistical_identity_digest",
                    "alpha_spend_receipt_digest",
                ),
                _D,
            ),
            "registration_index": index,
            "family_head_subject_binding": "frozen_statistical_identity_and_allocation_record",
            "committed_family_head_digest": _ascii_test_wire_digest("new-family-head", index),
            "activated_at_utc": checkpoint["issued_at_utc"],
            "informed_cost_acknowledgment_digest": _D if index >= 5 else None,
        }
        if allocated
        else None
    )
    registration = {
        **dict.fromkeys(
            (
                "lifecycle_ledger_entry_digest",
                "lifecycle_ledger_subject_digest",
                "predecessor_ledger_entry_digest",
                "candidate_manifest_digest",
                "required_claim_manifest_digest",
                "model_identity_digest",
                "statistical_identity_digest",
                "endpoint_set_digest",
                "consumer_registry_digest",
                "qualification_envelope_digest",
                "future_position_generator_digest",
                "continuation_policy_digest",
            ),
            _D,
        ),
        "contract_id": "statistical-registration/v1",
        "artifact_kind": "statistical-registration",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "scope": copy.deepcopy(checkpoint["scope"]),
        "reservation_id": "fixture-reservation",
        "lifecycle": lifecycle,
        "lifecycle_ledger_subject_kind": "frozen_statistical_identity",
        "registration_index": index if allocated else None,
        "activation": activation,
        "baseline_manifest_digest": None,
        "protocol": copy.deepcopy(checkpoint["protocol"]),
        "schedule": copy.deepcopy(checkpoint["schedule"]),
        "work_profile": copy.deepcopy(checkpoint["work_profile"]),
        "family_alpha_pass": _product_exact_ratio(1, 20),
        "family_alpha_fail": _product_exact_ratio(1, 20),
        "registration_weight_rule": "telescoping_1_over_k_k_plus_one",
        "registration_weight": _product_exact_ratio(1, index * (index + 1)) if allocated else None,
        "endpoints": endpoints,
        "combination_rule": "mandatory_and_with_enabled_fail_veto",
        "precedence": "CONFLICT>FAIL>PASS>OPEN",
        "close_policy": "close-on-first-decisive-crossing/v1",
        "issued_at_utc": checkpoint["issued_at_utc"],
        "signer_id": checkpoint["signer_id"],
        "authorization_effect": "none",
    }
    _commit_ascii_test_root(registration)
    return registration


@pytest.mark.parametrize("lifecycle", ["reserved", "activated", "closed", "voided_unactivated"])
def test_statistical_registration_exact_lifecycle_and_allocation(lifecycle: str) -> None:
    payload = _statistical_registration_fixture(lifecycle)
    value = statistical_wire.StatisticalRegistration.model_validate(payload)
    assert value.model_dump(mode="json") == payload
    assert value.authorization_effect == "none"


def test_statistical_registration_exact_telescoping_allocation_property() -> None:
    from fractions import Fraction

    from hypothesis import given, settings
    from hypothesis import strategies as st

    @settings(max_examples=40, derandomize=True)
    @given(st.integers(1, 20))
    def verify(index: int) -> None:
        payload = _statistical_registration_fixture(index=index)
        value = statistical_wire.StatisticalRegistration.model_validate(payload)
        assert value.registration_weight is not None
        weight = Fraction(
            int(value.registration_weight.numerator), int(value.registration_weight.denominator)
        )
        assert weight == Fraction(1, index * (index + 1))
        assert sum((Fraction(1, k * (k + 1)) for k in range(1, index + 1)), Fraction()) == (
            Fraction(1) - Fraction(1, index + 1)
        )
        assert value.activation is not None
        assert (value.activation.informed_cost_acknowledgment_digest is not None) == (index >= 5)

    verify()


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("index", "only allocated lifecycle"),
        ("activation", "allocation index, activation and exact weight"),
        ("identity", "lifecycle ledger must bind frozen identity"),
        ("direction", "allocation receipt and effective alpha exist exactly"),
        ("wrong-activation-identity", "different frozen registration identity"),
        ("family-budget", "family alpha budgets"),
        ("duplicate-endpoint", "repeats an endpoint"),
        ("digit-limit", "rational exceeds its declared digit profile"),
        ("fail-sum", "FAIL-veto endpoint weights exceed one"),
        ("fail-digits", "FAIL-weight accumulation"),
        ("activation-index", "different registration index"),
        ("registration-weight", "exact telescoping rule"),
        ("product-digits", "structural allocation products"),
        ("alpha", "does not match its exact family spend"),
        ("cost-ack", "requires informed-cost acknowledgment"),
        ("same-head", "advance the exact expected family head"),
    ],
)
def test_statistical_registration_rejects_inconsistent_exact_allocation(
    mutation: str, message: str
) -> None:
    payload = _statistical_registration_fixture(
        "reserved" if mutation in ("fail-sum", "fail-digits") else "activated",
        index=5 if mutation == "cost-ack" else 1,
    )
    if mutation == "index":
        payload["registration_index"] = None
    elif mutation == "activation":
        payload["activation"] = None
    elif mutation == "identity":
        payload["lifecycle_ledger_subject_digest"] = "sha256:" + "b" * 64
    elif mutation == "direction":
        payload["endpoints"][0]["pass_direction"]["allocation_receipt_digest"] = None
        payload["endpoints"][0]["pass_direction"]["effective_alpha"] = None
    elif mutation == "wrong-activation-identity":
        payload["activation"]["activated_statistical_identity_digest"] = "sha256:" + "b" * 64
    elif mutation == "family-budget":
        payload["family_alpha_fail"] = _product_exact_ratio(1, 1)
    elif mutation == "duplicate-endpoint":
        payload["endpoints"].append(copy.deepcopy(payload["endpoints"][0]))
    elif mutation == "digit-limit":
        payload["work_profile"]["maximum_digits"] = 1
    elif mutation in ("fail-sum", "fail-digits"):
        endpoint = copy.deepcopy(payload["endpoints"][0])
        endpoint["endpoint_id"] = "second-endpoint"
        if mutation == "fail-digits":
            payload["work_profile"]["maximum_digits"] = 3
            payload["endpoints"][0]["fail_veto_direction"]["endpoint_weight"] = (
                _product_exact_ratio(1, 7)
            )
            endpoint["fail_veto_direction"]["endpoint_weight"] = _product_exact_ratio(1, 11)
        payload["endpoints"].append(endpoint)
    elif mutation == "activation-index":
        payload["activation"]["registration_index"] = 2
    elif mutation == "registration-weight":
        payload["registration_weight"] = _product_exact_ratio(1, 3)
    elif mutation == "product-digits":
        payload["work_profile"]["maximum_digits"] = 3
    elif mutation == "alpha":
        payload["endpoints"][0]["pass_direction"]["effective_alpha"] = _product_exact_ratio(1, 39)
    elif mutation == "cost-ack":
        payload["activation"]["informed_cost_acknowledgment_digest"] = None
    else:
        payload["activation"]["committed_family_head_digest"] = payload["activation"][
            "expected_family_head_digest"
        ]
    _commit_ascii_test_root(payload)
    with pytest.raises(ValidationError, match=message):
        statistical_wire.StatisticalRegistration.model_validate(payload)


def _independent_disposition_fixture(kind: str) -> dict[str, Any]:
    drain = _two_by_two_evidence_drain()
    row = copy.deepcopy(
        next(row for row in drain["latest_dispositions"] if row["disposition"] == "consumed")
    )
    if kind == "pending":
        row["dimensions"] = dict(
            row["dimensions"], execution_status="pending", conclusion="not_evaluated"
        )
        row["disposition"] = "pending"
        row["terminal_result"] = None
        row["authorization_effect"] = "pending"
    elif kind == "not-applicable":
        dimensions = dict(
            row["dimensions"], applicability="not_applicable", conclusion="not_evaluated"
        )
        row["dimensions"] = dimensions
        row["terminal_result"]["dimensions"] = copy.deepcopy(dimensions)
        row["disposition"] = "proven_not_applicable"
        result = row["terminal_result"]
        row["nonapplicability_proof"] = {
            field: copy.deepcopy(result[field])
            for field in (
                "launched_position_digest",
                "consumer_instance_id",
                "source_identity",
                "source_evidence_digest",
            )
        }
        row["nonapplicability_proof"]["proof"] = copy.deepcopy(row["append_ledger"])
        row["nonapplicability_proof"]["independence_receipt"] = copy.deepcopy(
            row["context"]["classification_policy"]
        )
    elif kind == "supported":
        row["disposition"] = "supported"
    else:
        raise AssertionError(kind)
    _commit_ascii_test_root(row)
    return row


@pytest.mark.parametrize("kind", ["pending", "supported", "not-applicable"])
def test_evidence_disposition_retains_distinct_processing_and_applicability(kind: str) -> None:
    from agent_assure.schema.v1_evidence import EvidenceConsumerDisposition

    row = _independent_disposition_fixture(kind)
    result = EvidenceConsumerDisposition.model_validate(row)
    assert result.model_dump(mode="json") == row
    assert result.authorization_effect == ("pending" if kind == "pending" else "none")


@pytest.mark.parametrize(
    ("kind", "mutation", "message"),
    [
        ("pending", "completed", "pending disposition cannot assert a terminal result"),
        ("pending", "wrong-effect", "authorization effect is not derived"),
        ("pending", "first-index", "first append-only disposition"),
        ("pending", "before-launch", "disposition precedes its launch"),
        ("pending", "wrong-consumer-kind", "cannot adopt another consumer kind"),
        ("not-applicable", "missing-proof", "requires an independent, exact-cell proof"),
        ("not-applicable", "wrong-proof-scope", "proof changes exact source/cell/scope"),
        ("not-applicable", "wrong-applicability", "cannot stand for another applicability"),
        ("supported", "wrong-conclusion", "supported disposition disagrees"),
    ],
)
def test_evidence_disposition_never_promotes_mismatched_cell_facts(
    kind: str, mutation: str, message: str
) -> None:
    from agent_assure.schema.v1_evidence import EvidenceConsumerDisposition

    row = _independent_disposition_fixture(kind)
    if mutation == "completed":
        row["dimensions"]["execution_status"] = "completed"
    elif mutation == "wrong-effect":
        row["authorization_effect"] = "none"
    elif mutation == "first-index":
        row["row_index"] = 1
    elif mutation == "before-launch":
        row["recorded_at_utc"] = "2026-01-01T00:00:00Z"
    elif mutation == "wrong-consumer-kind":
        row["context"]["context_kind"] = "integrity"
    elif mutation == "missing-proof":
        row["nonapplicability_proof"] = None
    elif mutation == "wrong-proof-scope":
        row["nonapplicability_proof"]["proof"]["scope_digest"] = "sha256:" + "d" * 64
    elif mutation == "wrong-applicability":
        row["dimensions"]["applicability"] = "applicable"
        row["terminal_result"]["dimensions"]["applicability"] = "applicable"
    else:
        row["dimensions"]["conclusion"] = "inconclusive"
        row["terminal_result"]["dimensions"]["conclusion"] = "inconclusive"
    _commit_ascii_test_root(row)
    with pytest.raises(ValidationError, match=message):
        EvidenceConsumerDisposition.model_validate(row)


def test_evidence_statistical_endpoint_crossing_exclusion_is_distinct_from_registration() -> None:
    from agent_assure.schema.v1_evidence import EvidenceConsumerDisposition

    drain = _two_by_two_evidence_drain(statistical_first=True)
    source = next(
        row
        for row in drain["latest_dispositions"]
        if row["context"]["context_kind"] == "statistical" and row["launched"]["position"] == 2
    )
    row = copy.deepcopy(source)
    row["context"]["registration_decision_prefix"] = 2
    row["context"]["endpoint_first_crossing_prefix"] = 1
    row["disposition"] = "excluded_after_endpoint_decisive_prefix"
    _commit_ascii_test_root(row)
    assert EvidenceConsumerDisposition.model_validate(row).authorization_effect == "none"
    wrong = dict(row, disposition="consumed_through_endpoint_prefix")
    _commit_ascii_test_root(wrong)
    with pytest.raises(ValidationError, match="statistical exclusion precedence"):
        EvidenceConsumerDisposition.model_validate(wrong)
    wrong = copy.deepcopy(row)
    wrong["context"]["effective_statistical_result_digest"] = "sha256:" + "d" * 64
    _commit_ascii_test_root(wrong)
    with pytest.raises(ValidationError, match="ordinary statistical row must retain"):
        EvidenceConsumerDisposition.model_validate(wrong)


def _product_floor_fixture(kind: str) -> dict[str, Any]:
    gate = _optional_product_gate_payload()
    opt = _optional_threshold_evaluation_payload()
    t = gate["trusted_time_order_observation"]
    d = gate["decision_subject_digest"]
    ev = t["clock_proof"]
    start, cutoff = "2026-11-01T00:00:00Z", "2026-11-15T00:00:00Z"
    pilot = kind == "pilot"
    optional = kind == "optional"
    n = 2 if optional else 3
    minima = (
        (604800, 3, 2, 2, 0, 0, 2, 1)
        if pilot
        else ((1209600, 2, 2, 2, 20, 10, 0, 2) if optional else (1209600, 3, 2, 2, 30, 10, 0, 2))
    )
    floor = dict(
        zip(
            (
                "minimum_elapsed_seconds",
                "minimum_partners",
                "minimum_organizations",
                "minimum_contexts",
                "minimum_work_units",
                "minimum_work_units_per_partner",
                "minimum_fresh_host_rehearsals",
                "minimum_independent_reconstructions",
            ),
            minima,
            strict=True,
        ),
        definition_digest=d,
        profile_id=(
            "stable-pilot-start-floor/v1"
            if pilot
            else ("optional-profile-ga-floor/v1" if optional else "stable-ga-floor/v1")
        ),
    )
    window = dict(
        start=start,
        cutoff=cutoff,
        elapsed_seconds=_product_exact_ratio(1209600, 1),
        trusted_start_evidence=ev,
        trusted_cutoff_evidence=ev,
    )
    partners = [
        dict(
            partner_id=f"partner-{i}",
            organization_id=f"org-{i}",
            context_id=f"context-{i}",
            consent_receipt=dict(ev, evidence_kind="consent"),
            consent_validity=dict(
                issued_at="2026-10-31T00:00:00Z", expires_at="2026-11-16T00:00:00Z"
            ),
            named_and_enrolled=True,
        )
        for i in range(n)
    ]
    base = opt["source_ledger_digest"]["observations"][0]
    rows = [
        dict(
            base,
            work_unit_id=f"work-{i:03}",
            ledger_position=i,
            source_run_id=f"run-{i:03}",
            canonical_operation_id=f"operation-{i:03}",
            partner_id=partners[i // 10]["partner_id"],
            organization_id=partners[i // 10]["organization_id"],
            context_id=partners[i // 10]["context_id"],
            candidate_digest=d,
            profile_instance_id="profile",
            observed_at=start,
        )
        for i in range(0 if pilot else n * 10)
    ]
    ledger = dict(
        opt["source_ledger_digest"],
        observations=rows,
        total_count=len(rows),
        eligible_count=len(rows),
    )
    units = dict(
        work_units=rows,
        per_partner_counts=[]
        if pilot
        else [dict(partner_id=row["partner_id"], eligible_work_unit_count=10) for row in partners],
        total_eligible_count=len(rows),
    )
    recs = [
        dict(
            attempt_id=f"attempt-{i}",
            reviewer_id=f"reviewer-{i}",
            evidence_producer_id="evidence-producer",
            candidate_or_decision_subject_digest=d,
            receipt=dict(ev, evidence_kind="reconstruction"),
            result="completed",
            reasons=[],
        )
        for i in range(1 if pilot else 2)
    ]
    rehearsals = [
        dict(
            rehearsal_id=f"rehearsal-{i}",
            partner_id=partners[i]["partner_id"],
            own_agent_identity_digest=d,
            fresh_host_identity_digest=d,
            candidate_or_decision_subject_digest=d,
            completed_at=cutoff,
            result="completed",
            receipt=dict(ev, evidence_kind="rehearsal"),
        )
        for i in range(2 if pilot else 0)
    ]
    criterion = dict(
        _product_satisfied_criterion_payload(), source_ledger_digest=ledger["ledger_digest"]
    )
    profile_floors = (
        [
            dict(
                profile_instance_id="profile",
                candidate_digest=d,
                window=window,
                floor_profile=floor,
                partner_rows=partners,
                work_units=units,
                reconstructions=recs,
                criterion_results=[criterion],
                overall_result="SATISFIED",
            )
        ]
        if optional
        else []
    )
    p = dict(
        {
            k: gate[k]
            for k in (
                "schema_version",
                "signature_envelope",
                "decision_subject_digest",
                "target_sprint_and_train",
                "scope_digest",
            )
        },
        contract_id="product-exposure-floor-evaluation/v1",
        artifact_kind="product-exposure-floor-evaluation",
        gate_purpose="pilot_start" if pilot else "ga_ship",
        exposure_floor_profile_id_and_definition_digest=floor,
        evidence_producer_identity="evidence-producer",
        pilot_preview_start_basis=dict(
            preview_publication=dict(
                gate["threshold_definition"], contract_id="preview-publication/v1"
            ),
            trusted_readback_at=start,
            trusted_readback_evidence=dict(ev, evidence_kind="readback"),
        )
        if pilot
        else None,
        threshold_definition=gate["threshold_definition"],
        input_snapshot=opt["input_snapshot"],
        input_snapshot_role="preregistration",
        exact_candidate_or_decision_subject_digest=d,
        canonical_utc_start_and_cutoff_with_trusted_timestamp_provenance=window,
        append_only_source_ledger_and_provenance_digest=ledger,
        partner_rows_with_consent_receipt_organization_and_context_ids=partners,
        deduplicated_eligible_work_units_and_per_partner_counts=units,
        exact_initial_profile_instance_set_and_digest_when_optional=dict(
            initial_profile_instance_ids=["profile"], set_digest=d
        )
        if optional
        else None,
        per_initial_profile_start_cutoff_elapsed_seconds_and_floor_results_when_optional=profile_floors,
        reconstruction_receipts_and_distinct_reviewer_identities=recs,
        fresh_host_rehearsal_receipts=rehearsals,
        all_failed_ineligible_censored_attempts_support_and_incidents=copy.deepcopy(ledger),
        criterion_results_overall_result_signer_and_record_digest=dict(
            criterion_results=[criterion],
            overall_result="SATISFIED",
            signer=gate["issuer_role_competence_signature_and_identity_separation"]["authority"],
        ),
    )
    return copy.deepcopy(p)


@pytest.mark.parametrize("kind", ["pilot", "stable", "optional"])
def test_product_exposure_floor_governed_minima(kind: str) -> None:
    payload = _product_floor_fixture(kind)
    _commit_ascii_test_root(payload, ("self_digest", "signature_envelope"))
    result = product_wire.ProductExposureFloorEvaluation.model_validate(payload)
    assert result.model_dump(mode="json") == payload


@pytest.mark.parametrize(
    ("kind", "mutation", "message"),
    [
        ("stable", "minima", "weakens a governed minimum"),
        ("stable", "subject", "floor exact subject differs"),
        ("stable", "ledger", "retain the complete same source ledger"),
        ("stable", "count", "exposure counts disagree"),
        ("stable", "organization", "work unit does not match exact consented"),
        ("stable", "consent", "effective consent at its observation"),
        ("stable", "start", "GA window start is not first eligible"),
        ("stable", "preview", "GA floor cannot substitute preview time"),
        ("stable", "initial", "stable floor cannot masquerade"),
        ("stable", "criterion", "floor criterion binds another source ledger"),
        ("stable", "elapsed", "satisfied exposure contradicts minimum"),
        ("stable", "reconstruction", "satisfied exposure lacks required fresh"),
        ("pilot", "preview", "pilot window start is not exact preview"),
        ("pilot", "rehearsal-partner", "fresh-host rehearsal lacks exact"),
        ("pilot", "rehearsal", "satisfied exposure lacks required fresh"),
        ("pilot", "rehearsal-receipt", "typed rehearsal receipt"),
        ("optional", "initial", "exactly every canonical initial profile"),
        (
            "optional",
            "profile-candidate",
            "initial-profile exposure contains a different profile or candidate",
        ),
        ("optional", "profile-result", "satisfied exposure lacks required fresh"),
        ("optional", "profile-cutoff", "per-profile cutoff must equal"),
        ("optional", "profile-start", "initial profile start is not its first eligible"),
    ],
)
def test_product_exposure_floor_rejects_inconsistent_observations(
    kind: str, mutation: str, message: str
) -> None:
    payload = _product_floor_fixture(kind)
    other = "sha256:" + "d" * 64
    floor = payload["exposure_floor_profile_id_and_definition_digest"]
    window = payload["canonical_utc_start_and_cutoff_with_trusted_timestamp_provenance"]
    partners = payload["partner_rows_with_consent_receipt_organization_and_context_ids"]
    units = payload["deduplicated_eligible_work_units_and_per_partner_counts"]
    signoff = payload["criterion_results_overall_result_signer_and_record_digest"]
    if mutation == "minima":
        floor["minimum_partners"] = 2
    elif mutation == "subject":
        payload["exact_candidate_or_decision_subject_digest"] = other
    elif mutation == "ledger":
        payload["all_failed_ineligible_censored_attempts_support_and_incidents"][
            "ledger_digest"
        ] = other
    elif mutation == "count":
        units["total_eligible_count"] += 1
    elif mutation == "organization":
        partners[0]["organization_id"] = "different-org"
    elif mutation == "consent":
        partners[0]["consent_validity"]["expires_at"] = "2026-10-31T12:00:00Z"
    elif mutation == "start":
        window.update(
            start="2026-10-31T23:59:59Z", elapsed_seconds=_product_exact_ratio(1209601, 1)
        )
    elif mutation == "preview":
        payload["pilot_preview_start_basis"] = (
            None
            if kind == "pilot"
            else _product_floor_fixture("pilot")["pilot_preview_start_basis"]
        )
    elif mutation == "initial":
        payload["exact_initial_profile_instance_set_and_digest_when_optional"] = (
            None
            if kind == "optional"
            else _product_floor_fixture("optional")[
                "exact_initial_profile_instance_set_and_digest_when_optional"
            ]
        )
    elif mutation == "criterion":
        signoff["criterion_results"][0]["source_ledger_digest"] = other
    elif mutation == "elapsed":
        window.update(
            cutoff="2026-11-14T23:59:59Z", elapsed_seconds=_product_exact_ratio(1209599, 1)
        )
    elif mutation == "reconstruction":
        payload["reconstruction_receipts_and_distinct_reviewer_identities"].pop()
    elif mutation == "rehearsal-partner":
        payload["fresh_host_rehearsal_receipts"][0]["partner_id"] = "unknown-partner"
    elif mutation == "rehearsal":
        payload["fresh_host_rehearsal_receipts"].pop()
    elif mutation == "rehearsal-receipt":
        payload["fresh_host_rehearsal_receipts"][0]["receipt"]["evidence_kind"] = "trusted_time"
    else:
        profile = payload[
            "per_initial_profile_start_cutoff_elapsed_seconds_and_floor_results_when_optional"
        ][0]
        if mutation == "profile-candidate":
            profile["candidate_digest"] = other
        elif mutation == "profile-result":
            profile["overall_result"] = "INSUFFICIENT_EXPOSURE"
        elif mutation == "profile-cutoff":
            profile["window"] = dict(
                window,
                cutoff="2026-11-15T00:00:01Z",
                elapsed_seconds=_product_exact_ratio(1209601, 1),
            )
        else:
            profile["window"] = dict(
                window,
                start="2026-10-31T23:59:59Z",
                elapsed_seconds=_product_exact_ratio(1209601, 1),
            )
    _commit_ascii_test_root(payload, ("self_digest", "signature_envelope"))
    with pytest.raises(ValidationError, match=message):
        product_wire.ProductExposureFloorEvaluation.model_validate(payload)


def _authorization_test_external(kind: str) -> dict[str, Any]:
    return {
        "kind": "external",
        "dependency_kind": kind,
        "instance_id": "fixture-" + kind,
        "digest": _RELEASE_DIGEST,
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }


def _preflight_claim_fixture(tier3: bool) -> dict[str, Any]:
    return dict(
        requirement_id="requirement",
        claim_id="claim",
        evidence_mode_id="population-rate/v1",
        quantifier_id="quantifier",
        scope_digest=_RELEASE_DIGEST,
        authority_reference=_authorization_test_external("trust"),
        identity_class="provider_resolved_nonimmutable_version"
        if tier3
        else "immutable_local_artifact",
        identity_release_bearing=not tier3,
        reachable=not tier3,
        expected_effect="advisory_only" if tier3 else "release_bearing",
        unmet_prerequisites=[],
        blocking_reasons=["PROVIDER_IDENTITY_NOT_RELEASE_BEARING"] if tier3 else [],
    )


@pytest.mark.parametrize("tier3", [True, False])
def test_authorization_preflight_preserves_identity_eligibility(tier3: bool) -> None:
    row = _preflight_claim_fixture(tier3)
    assert (
        matching_wire.PreflightClaimReachability.model_validate(row).model_dump(mode="json") == row
    )


@pytest.mark.parametrize(
    ("tier3", "changes", "message"),
    [
        (True, {"blocking_reasons": []}, "must expose its blocking cause"),
        (True, {"identity_release_bearing": True}, "cannot become release bearing"),
        (True, {"reachable": True}, "advisory-only evidence cannot satisfy"),
        (True, {"expected_effect": "release_bearing"}, "cannot become release bearing"),
        (False, {"unmet_prerequisites": ["MISSING"]}, "cannot hide unmet prerequisites"),
        (False, {"blocking_reasons": ["MISSING"]}, "cannot hide unmet prerequisites"),
    ],
)
def test_authorization_preflight_rejects_promoted_identity(
    tier3: bool, changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        matching_wire.PreflightClaimReachability.model_validate(
            dict(_preflight_claim_fixture(tier3), **changes)
        )


@pytest.mark.parametrize(
    ("status", "claims", "message"),
    [
        ("required", ["a", "b"], None),
        ("not_required", [], None),
        ("required", [], "explicit claim set differ"),
        ("not_required", ["a"], "explicit claim set differ"),
        ("required", ["b", "a"], "unique and canonically ordered"),
        ("required", ["a", "a"], "unique and canonically ordered"),
    ],
)
def test_authorization_preflight_family_exact_census(
    status: str, claims: list[str], message: str | None
) -> None:
    row = dict(family_id="family", status=status, claim_ids=claims)
    if message:
        with pytest.raises(ValidationError, match=message):
            matching_wire.PreflightFamilyPresence.model_validate(row)
    else:
        assert (
            matching_wire.PreflightFamilyPresence.model_validate(row).model_dump(mode="json") == row
        )


def _authorization_evidence_match_fixture(kind: str) -> dict[str, Any]:
    policy = _authorization_test_external("policy")
    row = dict(
        requirement_id="requirement",
        claim_id="claim",
        source_obligation_id="obligation",
        evidence_mode_id="universal-per-run/v1",
        quantifier_id="quantifier",
        scope_digest=_RELEASE_DIGEST,
        consumer_id="consumer",
        combination_group_id="group",
        combination_rule_id="rule",
        evidence_references=[_authorization_test_external("source-ledger")],
        conclusion="supported",
        processing_status="valid",
        verdict_bearing=True,
        applicability="applicable",
        applicability_proof_reference=policy,
        applicable_exposure=1,
        minimum_exposure=1,
        qualification_eligible=True,
        qualification_reference=_authorization_test_external("method"),
        reason_codes=[],
        unresolved_fact_references=[],
        explanation_complete=True,
    )
    if kind == "unresolved":
        row.update(
            processing_status="prerequisites_unmet",
            conclusion=None,
            verdict_bearing=False,
            applicability="unresolved",
            applicability_proof_reference=None,
            qualification_eligible=False,
            qualification_reference=None,
            evidence_references=[],
            reason_codes=["MISSING"],
            explanation_complete=False,
        )
    elif kind == "limited":
        row.update(
            processing_status="resource_limited",
            conclusion="inconclusive",
            verdict_bearing=False,
            reason_codes=["RESOURCE_LIMIT"],
        )
    return row


@pytest.mark.parametrize("kind", ["valid", "unresolved", "limited"])
def test_authorization_evidence_processing_dimensions_separate(kind: str) -> None:
    row = _authorization_evidence_match_fixture(kind)
    assert (
        matching_wire.AuthorizationEvidenceMatch.model_validate(row).model_dump(mode="json") == row
    )


@pytest.mark.parametrize(
    ("kind", "changes", "message"),
    [
        ("valid", {"processing_status": "invalid"}, "cannot fabricate a logical verdict"),
        ("valid", {"processing_status": "internal_error"}, "cannot fabricate a logical verdict"),
        ("valid", {"evidence_references": []}, "missing evidence needs explicit"),
        ("valid", {"conclusion": None}, "retain its explicit logical conclusion"),
        ("limited", {"reason_codes": []}, "requires an explicit bounded reason"),
        ("limited", {"conclusion": "supported"}, "cannot create favorable or substantive evidence"),
        ("limited", {"verdict_bearing": True}, "cannot report a substantive verdict"),
        ("valid", {"applicability_proof_reference": None}, "requires its actual scope proof"),
        ("valid", {"qualification_reference": None}, "qualification needs its actual"),
        (
            "valid",
            {"evidence_references": [_authorization_test_external("source-ledger")] * 2},
            "unique canonical reference order",
        ),
    ],
)
def test_authorization_evidence_processing_never_invents_verdict(
    kind: str, changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        matching_wire.AuthorizationEvidenceMatch.model_validate(
            dict(_authorization_evidence_match_fixture(kind), **changes)
        )


def _required_claim_row_fixture(population: bool) -> dict[str, Any]:
    policy, trust, method, ledger = (
        _authorization_test_external(kind)
        for kind in ("policy", "trust", "method", "source-ledger")
    )
    selector = dict(
        selector_id="selector",
        selector_digest=_RELEASE_DIGEST,
        definition_reference=dict(
            policy,
            instance_id="selector-policy",
            digest_basis="domain-separated-projection",
            projection_domain="agent-assure:claim-scope-selector/v1",
        ),
    )
    return dict(
        requirement_id="requirement",
        claim_id="claim",
        source_obligation_id="obligation",
        evidence_mode_id="population-rate/v1" if population else "universal-per-run/v1",
        quantifier_id="quantifier",
        quantifier_definition_reference=policy,
        consumer_id="consumer",
        combination_group_id="group",
        combination_rule_id="rule",
        combination_rule_reference=policy,
        evidence_contract_id="fixture-evidence/v1",
        candidate_subject_digest=_RELEASE_DIGEST,
        baseline_subject_digest=_RELEASE_DIGEST,
        baseline_nonapplicability_reference=None,
        scope_selector=selector,
        scope_digest=_RELEASE_DIGEST,
        minimum_exposure=1,
        exposure_unit_id="run",
        coverage_policy_reference=policy,
        eligibility_policy_reference=policy,
        approval_use_semantics="observed_consumption",
        authority_reference=trust,
        admission_reference=policy,
        method_reference=method,
        method_qualification_reference=method,
        statistical_policy_reference=policy if population else None,
        allocation_reference=ledger if population else None,
    )


@pytest.mark.parametrize("population", [True, False])
@pytest.mark.parametrize("baseline", [True, False])
def test_authorization_requirement_binds_exact_scope_and_registration(
    population: bool, baseline: bool
) -> None:
    row = _required_claim_row_fixture(population)
    if not baseline:
        row.update(
            baseline_subject_digest=None,
            baseline_nonapplicability_reference=_authorization_test_external("policy"),
        )
    assert matching_wire.RequiredClaimRow.model_validate(row).model_dump(mode="json") == row


@pytest.mark.parametrize(
    ("population", "mutation", "message"),
    [
        (False, "scope", "selector and scope digest differ"),
        (False, "baseline", "baseline requires an exact subject"),
        (False, "both-baselines", "baseline requires an exact subject"),
        (False, "selector-digest", "selector definition and selector digest differ"),
        (False, "selector-basis", "selector requires its exact canonical projection"),
        (False, "selector-domain", "selector uses a different registered projection domain"),
        (True, "allocation", "population requirement needs exact"),
        (False, "allocation-smuggled", "universal requirement cannot smuggle"),
    ],
)
def test_authorization_requirement_rejects_scope_and_allocation_substitution(
    population: bool, mutation: str, message: str
) -> None:
    row = _required_claim_row_fixture(population)
    if mutation == "scope":
        row["scope_digest"] = "sha256:" + "d" * 64
    elif mutation == "baseline":
        row["baseline_subject_digest"] = None
    elif mutation == "both-baselines":
        row["baseline_nonapplicability_reference"] = _authorization_test_external("policy")
    elif mutation == "selector-digest":
        row["scope_selector"]["selector_digest"] = "sha256:" + "d" * 64
    elif mutation == "selector-basis":
        row["scope_selector"]["definition_reference"].update(
            digest_basis="exact-file-bytes", projection_domain=None
        )
    elif mutation == "selector-domain":
        row["scope_selector"]["definition_reference"]["projection_domain"] = "agent-assure:other/v1"
    elif mutation == "allocation":
        row["allocation_reference"] = None
    else:
        row["allocation_reference"] = _authorization_test_external("source-ledger")
    with pytest.raises(ValidationError, match=message):
        matching_wire.RequiredClaimRow.model_validate(row)


@pytest.mark.parametrize(
    ("rule", "proof", "accepted"),
    [
        ("universal-veto-dominates/v1", False, True),
        ("scope-disjointness-proof/v1", True, True),
        ("scope-disjointness-proof/v1", False, False),
        ("universal-veto-dominates/v1", True, False),
    ],
)
def test_authorization_scope_composition_requires_exact_proof(
    rule: str, proof: bool, accepted: bool
) -> None:
    row = dict(
        universal_claim_id="universal",
        population_claim_id="population",
        universal_scope_digest=_RELEASE_DIGEST,
        population_scope_digest=_RELEASE_DIGEST,
        rule=rule,
        disjointness_proof_reference=_authorization_test_external("method") if proof else None,
    )
    if accepted:
        assert (
            matching_wire.ClaimScopeComposition.model_validate(row).model_dump(mode="json") == row
        )
    else:
        with pytest.raises(ValidationError, match="scope disjointness requires its exact proof"):
            matching_wire.ClaimScopeComposition.model_validate(row)
