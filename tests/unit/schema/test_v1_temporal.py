"""Method-local schema profile tests only; no compiler/evaluator admission."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1_temporal import measure_temporal_original
from agent_assure.schema.v1_base import V1_SCHEMA_CONTRACT_IDS
from agent_assure.schema.v1_temporal import (
    MAX_TEMPORAL_CANONICAL_BYTES,
    MAX_TEMPORAL_FORMULA_DEPTH,
    MAX_TEMPORAL_FORMULA_NODES,
    MAX_TEMPORAL_MEMBERSHIP,
    MAX_TEMPORAL_PREDICATES,
    TEMPORAL_AST_DOMAIN,
    TEMPORAL_IR_DOMAIN,
    TEMPORAL_REGISTRY_DOMAIN,
    TemporalAst,
    TemporalMonitorIr,
    TemporalPredicateRegistry,
    temporal_registry_digest,
    temporal_schema_bytes,
)

DIGEST = "sha256:" + "ab" * 32
SECOND_DIGEST = "sha256:" + "01" * 32
SCHEMA_RESOURCES = (
    Path(__file__).resolve().parents[3] / "src/agent_assure/schema_resources/temporal/v1"
)


def _predicate_definition(
    predicate_id: str, value_kind: str = "boolean", unit: str | None = None
) -> dict[str, Any]:
    return {
        "predicate_id": predicate_id,
        "value_kind": value_kind,
        "unit": unit,
        "definition_digest": DIGEST,
        "observation_contract_id": "synthetic-test-only/v1",
    }


def _registry() -> dict[str, Any]:
    return {
        "registry_profile_id": "temporal-predicate-registry/v1",
        "definitions": [
            _predicate_definition("approval"),
            _predicate_definition("counter", "integer", "count"),
            _predicate_definition("execute"),
            _predicate_definition("ratio", "rational", "ratio"),
            _predicate_definition("text", "text"),
        ],
    }


def _registry_digest(registry: dict[str, Any]) -> str:
    # Independent domain-separated digest construction in the test.
    return (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:temporal-predicate-registry/v1\0" + canonical_bytes(registry)
        ).hexdigest()
    )


def _bindings() -> dict[str, Any]:
    registry = _registry()
    return {
        "schema_version": "1",
        "profile_id": "bounded-temporal-authoring/v1",
        "scope_digest": DIGEST,
        "observation_policy_digest": DIGEST,
        "source_digest": SECOND_DIGEST,
        "macro_profile_id": "stable-temporal-macros/v1",
        "macro_profile_digest": DIGEST,
        "compiler_profile_id": "typed-temporal-compiler/v1",
        "compiler_profile_digest": DIGEST,
        "predicate_registry": registry,
        "predicate_registry_digest": _registry_digest(registry),
        "required_order_model": "complete_total_order",
        "supported_order_models": ["complete_total_order"],
        "include_aborted": True,
        "maximum_reference_word_positions": 4096,
    }


def _atom(predicate_id: str = "approval") -> dict[str, Any]:
    return {"kind": "atom", "predicate_id": predicate_id}


def _formula(predicate_id: str = "approval") -> dict[str, Any]:
    return {"op": "predicate", "predicate": _atom(predicate_id)}


def _rational(numerator: str = "1", denominator: str = "1") -> dict[str, Any]:
    return {"representation": "rational", "numerator": numerator, "denominator": denominator}


def _macro(name: str) -> dict[str, Any]:
    if name in ("absence", "eventually"):
        return {"macro": name, "predicate": _atom("execute")}
    if name in ("strict_prior", "fresh_prior"):
        return {
            "macro": name,
            "approval": _atom(),
            "execution": _atom("execute"),
            "approval_use_semantics": "observed_consumption",
            "action_correlation_policy_digest": DIGEST,
            "approval_use_policy_digest": DIGEST,
            "approval_validity_policy_digest": DIGEST,
        }
    result = {"macro": name, "trigger": _atom(), "response": _atom("execute")}
    if name == "within":
        result.update(
            elapsed_lower=_rational("3"),
            elapsed_upper=_rational("7"),
            elapsed_unit="s",
            timing_policy_digest=DIGEST,
            correlation_policy_digest=DIGEST,
        )
    return result


def _ast(name: str = "eventually") -> dict[str, Any]:
    return {
        **_bindings(),
        "contract_id": "temporal-ast/v1",
        "authoring": {"surface": "stable", "macro": _macro(name)},
    }


def _expert(formula: dict[str, Any]) -> dict[str, Any]:
    return {
        **_bindings(),
        "contract_id": "temporal-ast/v1",
        "authoring": {"surface": "expert_total_order", "formula": formula},
    }


def _ir(instruction: dict[str, Any]) -> dict[str, Any]:
    return {
        **_bindings(),
        "contract_id": "temporal-monitor-ir/v1",
        "source_ast_digest": DIGEST,
        "instruction": instruction,
    }


@pytest.mark.parametrize(
    ("contract", "filename"),
    [
        ("temporal-ast/v1", "temporal-ast.schema.json"),
        ("temporal-monitor-ir/v1", "temporal-monitor-ir.schema.json"),
    ],
)
def test_generated_schema_exact_and_all_objects_closed(contract: str, filename: str) -> None:
    assert contract not in V1_SCHEMA_CONTRACT_IDS
    assert len(V1_SCHEMA_CONTRACT_IDS) == 42
    raw = (SCHEMA_RESOURCES / filename).read_bytes()
    generated = temporal_schema_bytes(contract)  # type: ignore[arg-type]
    assert raw == generated
    schema = json.loads(raw)
    Draft202012Validator.check_schema(schema)
    pending: list[Any] = [schema]
    object_count = 0
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False
                object_count += 1
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    assert object_count >= 15


@pytest.mark.parametrize(
    "name", ("absence", "eventually", "response", "strict_prior", "fresh_prior", "within")
)
def test_stable_macros_validate_exact_closed_resources(name: str) -> None:
    payload = _ast(name)
    model = TemporalAst.model_validate(payload)
    assert model.model_dump(mode="json") == payload
    schema = json.loads(temporal_schema_bytes("temporal-ast/v1"))
    Draft202012Validator(schema).validate(payload)
    ir_payload = _ir(
        {
            "instruction_kind": "deferred_macro",
            "evaluation_status": "requires_admitted_macro_evaluator",
            "macro": payload["authoring"]["macro"],
        }
    )
    assert TemporalMonitorIr.model_validate(ir_payload).model_dump(mode="json") == ir_payload
    Draft202012Validator(json.loads(temporal_schema_bytes("temporal-monitor-ir/v1"))).validate(
        ir_payload
    )


@pytest.mark.parametrize("op", ("not", "X", "Xw", "F", "G"))
def test_expert_unary_exact_arity(op: str) -> None:
    assert TemporalAst.model_validate(_expert({"op": op, "operand": _formula()}))
    assert TemporalMonitorIr.model_validate(
        _ir({"instruction_kind": "finite_boolean", "formula": {"op": op, "operand": _formula()}})
    )
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert({"op": op}))
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert({"op": op, "operand": _formula(), "extra": True}))


@pytest.mark.parametrize("op", ("and", "or", "implies", "U", "W"))
def test_expert_binary_exact_arity_and_operand_order(op: str) -> None:
    formula = {"op": op, "left": _formula(), "right": _formula("execute")}
    model = TemporalAst.model_validate(_expert(formula))
    assert model.model_dump(mode="json")["authoring"]["formula"] == formula
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert({"op": op, "left": _formula()}))


@pytest.mark.parametrize("raw_macro", ("X", "Xw", "U", "W", "first_precedence", "arbitrary"))
def test_raw_operators_never_accepted_as_stable_macro(raw_macro: str) -> None:
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_ast(raw_macro))


@pytest.mark.parametrize(
    "surface",
    (
        {"surface": "stable", "macro": {"macro": "eventually", "predicate": {"op": "X"}}},
        {"surface": "expert_total_order", "formula": {"op": "first_precedence"}},
        {"surface": "stable", "formula": {"op": "constant", "value": True}},
    ),
)
def test_unknown_expert_or_untyped_executable_expression_rejected(surface: dict[str, Any]) -> None:
    payload = {**_ast(), "authoring": surface}
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(payload)


@pytest.mark.parametrize(
    "predicate",
    [
        _atom("unknown"),
        _atom("counter"),
        {
            "kind": "compare",
            "predicate_id": "counter",
            "operator": "eq",
            "value": {"kind": "integer", "value": True, "unit": "count"},
        },
        {
            "kind": "compare",
            "predicate_id": "counter",
            "operator": "eq",
            "value": {"kind": "boolean", "value": True},
        },
        {
            "kind": "compare",
            "predicate_id": "counter",
            "operator": "eq",
            "value": {"kind": "integer", "value": "2", "unit": "s"},
        },
        {
            "kind": "compare",
            "predicate_id": "counter",
            "operator": "eq",
            "value": {"kind": "integer", "value": "02", "unit": "count"},
        },
        {
            "kind": "compare",
            "predicate_id": "ratio",
            "operator": "lt",
            "value": {"kind": "rational", "value": _rational("2", "4"), "unit": "ratio"},
        },
        {
            "kind": "compare",
            "predicate_id": "text",
            "operator": "lt",
            "value": {"kind": "text", "value": "x"},
        },
    ],
)
def test_unknown_predicate_kind_unit_and_noncanonical_values_rejected(
    predicate: dict[str, Any],
) -> None:
    payload = _ast()
    payload["authoring"]["macro"]["predicate"] = predator = deepcopy(predicate)
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(payload)
    assert predator == predicate


@pytest.mark.parametrize(
    ("predicate", "operator", "value"),
    [
        ("counter", "ge", {"kind": "integer", "value": "9007199254740993", "unit": "count"}),
        ("ratio", "lt", {"kind": "rational", "value": _rational("-1", "3"), "unit": "ratio"}),
        ("text", "eq", {"kind": "text", "value": ""}),
        ("approval", "eq", {"kind": "boolean", "value": False}),
    ],
)
def test_exact_typed_comparisons(predicate: str, operator: str, value: dict[str, Any]) -> None:
    payload = _ast()
    payload["authoring"]["macro"]["predicate"] = {
        "kind": "compare",
        "predicate_id": predicate,
        "operator": operator,
        "value": value,
    }
    assert TemporalAst.model_validate(payload).model_dump(mode="json") == payload


def test_membership_is_bounded_unique_canonical_and_single_typed() -> None:
    payload = _ast()
    expr = {
        "kind": "membership",
        "predicate_id": "text",
        "values": [{"kind": "text", "value": "a"}, {"kind": "text", "value": "b"}],
    }
    payload["authoring"]["macro"]["predicate"] = expr
    assert TemporalAst.model_validate(payload)
    original = deepcopy(expr["values"])
    bad_lists = [
        list(reversed(original)),
        [original[0], original[0]],
        [original[0], {"kind": "boolean", "value": False}],
        [{"kind": "text", "value": f"{i:04d}"} for i in range(MAX_TEMPORAL_MEMBERSHIP + 1)],
        [],
    ]
    for values in bad_lists:
        expr["values"] = values
        with pytest.raises(ValidationError):
            TemporalAst.model_validate(payload)


def test_registry_exact_bytes_order_uniqueness_and_digests() -> None:
    registry = _registry()
    model = TemporalPredicateRegistry.model_validate(registry)
    assert temporal_registry_digest(model) == _registry_digest(registry)
    assert TEMPORAL_REGISTRY_DOMAIN == b"agent-assure:temporal-predicate-registry/v1"
    payload = _ast()
    payload["predicate_registry_digest"] = SECOND_DIGEST
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(payload)
    for definitions in (
        list(reversed(registry["definitions"])),
        [*registry["definitions"], registry["definitions"][-1]],
        [_predicate_definition(f"{i:04d}") for i in range(MAX_TEMPORAL_PREDICATES + 1)],
        [_predicate_definition("number", "integer")],
        [_predicate_definition("boolean", "boolean", "s")],
        [],
    ):
        with pytest.raises(ValidationError):
            TemporalPredicateRegistry.model_validate({**registry, "definitions": definitions})


def test_partial_order_is_only_deferred_macro_obligation() -> None:
    payload = _ast("strict_prior")
    payload.update(required_order_model="partial_order", supported_order_models=["partial_order"])
    assert TemporalAst.model_validate(payload)
    ir_payload = {
        **_ir(
            {
                "instruction_kind": "deferred_macro",
                "evaluation_status": "requires_admitted_macro_evaluator",
                "macro": _macro("strict_prior"),
            }
        ),
        "required_order_model": "partial_order",
        "supported_order_models": ["partial_order"],
    }
    assert TemporalMonitorIr.model_validate(ir_payload)
    for invalid in (
        {
            **_expert(_formula()),
            "required_order_model": "partial_order",
            "supported_order_models": ["partial_order"],
        },
        {
            **_expert(_formula()),
            "supported_order_models": ["complete_total_order", "partial_order"],
        },
        {**_ast(), "supported_order_models": ["partial_order"]},
        {**_ast(), "supported_order_models": ["complete_total_order", "complete_total_order"]},
        {**_ast(), "supported_order_models": ["partial_order", "complete_total_order"]},
    ):
        with pytest.raises(ValidationError):
            TemporalAst.model_validate(invalid)
    ir_payload["instruction"] = {"instruction_kind": "finite_boolean", "formula": _formula()}
    with pytest.raises(ValidationError):
        TemporalMonitorIr.model_validate(ir_payload)


def test_policies_scope_and_ordered_elapsed_interval_are_required() -> None:
    payload = _ast("within")
    payload["authoring"]["macro"]["elapsed_lower"] = _rational("8")
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(payload)
    payload = _ast("within")
    payload["authoring"]["macro"]["elapsed_lower"] = _rational("-2")
    assert TemporalAst.model_validate(payload)
    for name, field in (
        ("eventually", "scope_digest"),
        ("eventually", "include_aborted"),
        ("strict_prior", "approval_use_semantics"),
        ("fresh_prior", "action_correlation_policy_digest"),
        ("strict_prior", "approval_validity_policy_digest"),
        ("within", "correlation_policy_digest"),
    ):
        payload = _ast(name)
        if field in payload:
            del payload[field]
        else:
            del payload["authoring"]["macro"][field]
        with pytest.raises(ValidationError):
            TemporalAst.model_validate(payload)


def _balanced(depth: int) -> dict[str, Any]:
    if depth == 0:
        return {"op": "constant", "value": True}
    return {"op": "and", "left": _balanced(depth - 1), "right": _balanced(depth - 1)}


def test_formula_depth_nodes_and_raw_cycle_are_bounded() -> None:
    formula = _formula()
    for _ in range(MAX_TEMPORAL_FORMULA_DEPTH - 1):
        formula = {"op": "not", "operand": formula}
    assert TemporalAst.model_validate(_expert(formula))
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert({"op": "not", "operand": formula}))
    assert 2**10 - 1 > MAX_TEMPORAL_FORMULA_NODES
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert(_balanced(9)))
    cycle: dict[str, Any] = {"op": "not"}
    cycle["operand"] = cycle
    with pytest.raises(ValidationError):
        TemporalAst.model_validate(_expert(cycle))
    for positions in (0, 4097, True):
        with pytest.raises(ValidationError):
            TemporalAst.model_validate({**_ast(), "maximum_reference_word_positions": positions})


@pytest.mark.parametrize("contract", ("temporal-ast/v1", "temporal-monitor-ir/v1"))
def test_projection_readback_measures_exact_original_without_trust(contract: str) -> None:
    if contract == "temporal-ast/v1":
        payload = _ast("eventually")
        domain = b"agent-assure:temporal-ast/v1"
        assert TEMPORAL_AST_DOMAIN == domain
    else:
        payload = _ir({"instruction_kind": "finite_boolean", "formula": _formula()})
        domain = b"agent-assure:temporal-monitor-ir/v1"
        assert TEMPORAL_IR_DOMAIN == domain
    raw = canonical_bytes(payload)
    measured = measure_temporal_original(
        raw,
        expected_contract_id=contract,  # type: ignore[arg-type]
        expected_registry_digest=payload["predicate_registry_digest"],
    )
    assert measured.original_sha256 == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert (
        measured.projection_digest == "sha256:" + hashlib.sha256(domain + b"\0" + raw).hexdigest()
    )
    assert measured.registry_digest == payload["predicate_registry_digest"]
    assert measured.bytes_count == len(raw)
    with pytest.raises(ValueError):
        measure_temporal_original(
            raw,
            expected_contract_id=contract,  # type: ignore[arg-type]
            expected_registry_digest=SECOND_DIGEST,
        )


def test_projection_readback_rejects_wrong_root_format_duplicate_keys_and_invalid_bytes() -> None:
    payload = _ast()
    canonical = canonical_bytes(payload)
    values = [
        canonical + b"\n",
        b'{"contract_id":"wrong",' + canonical[1:],
        b'{"x":0.1}',
        b'{"x":NaN}',
        b'{"x":99999999999999999}',
        b"[]",
        b"\xff",
        b"",
        b"x" * (MAX_TEMPORAL_CANONICAL_BYTES + 1),
    ]
    for value in values:
        with pytest.raises(ValueError):
            measure_temporal_original(
                value,
                expected_contract_id="temporal-ast/v1",
                expected_registry_digest=payload["predicate_registry_digest"],
            )
    with pytest.raises(ValueError):
        measure_temporal_original(
            canonical,
            expected_contract_id="temporal-monitor-ir/v1",
            expected_registry_digest=payload["predicate_registry_digest"],
        )
