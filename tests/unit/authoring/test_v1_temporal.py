"""Approved temporal lowering, exact readback, and independent reference tests."""

from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agent_assure.authoring import v1_temporal as compiler
from agent_assure.authoring.v1_temporal import (
    REQUIRES_ADMITTED_MACRO_EVALUATOR,
    TEMPORAL_ORDER_MODEL_UNSUPPORTED,
    ExpectedTemporalContext,
    TemporalCompilation,
    classify_synthetic_eventuality_prefix,
    compile_temporal_ast,
    evaluate_finite_reference,
    read_compiled_temporal_ir,
    read_temporal_ast,
    serialize_temporal_ast,
    verify_temporal_schema_resources,
)
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_temporal import (
    TemporalAst,
    TemporalPredicateRegistry,
    temporal_registry_digest,
)

D = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/v1/temporal/TEMP-01A-vectors.json"
VECTORS = json.loads(FIXTURE.read_bytes())


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _definition(
    predicate_id: str, kind: str = "boolean", unit: str | None = None
) -> dict[str, Any]:
    return {
        "predicate_id": predicate_id,
        "value_kind": kind,
        "unit": unit,
        "definition_digest": D,
        "observation_contract_id": "synthetic-reference-only/v1",
    }


def _registry() -> dict[str, Any]:
    return {
        "registry_profile_id": "temporal-predicate-registry/v1",
        "definitions": [
            _definition("approval"),
            _definition("counter", "integer", "count"),
            _definition("execute"),
            _definition("p"),
            _definition("q"),
            _definition("ratio", "rational", "ratio"),
            _definition("review_complete"),
            _definition("text", "text"),
        ],
    }


def _context(**changes: Any) -> ExpectedTemporalContext:
    registry = TemporalPredicateRegistry.model_validate(_registry())
    return ExpectedTemporalContext(
        source_digest=OTHER,
        scope_digest=D,
        observation_policy_digest=D,
        predicate_registry_digest=temporal_registry_digest(registry),
        macro_profile_digest=D,
        compiler_profile_digest=OTHER,
        **{
            "required_order_model": "complete_total_order",
            "supported_order_models": ("complete_total_order",),
            "include_aborted": True,
            "maximum_reference_word_positions": 4096,
            **changes,
        },
    )


def _ast(authoring: dict[str, Any], context: ExpectedTemporalContext) -> TemporalAst:
    return TemporalAst.model_validate(
        {
            "schema_version": "1",
            "profile_id": "bounded-temporal-authoring/v1",
            "scope_digest": context.scope_digest,
            "observation_policy_digest": context.observation_policy_digest,
            "source_digest": context.source_digest,
            "macro_profile_id": "stable-temporal-macros/v1",
            "macro_profile_digest": context.macro_profile_digest,
            "compiler_profile_id": "typed-temporal-compiler/v1",
            "compiler_profile_digest": context.compiler_profile_digest,
            "predicate_registry": _registry(),
            "predicate_registry_digest": context.predicate_registry_digest,
            "required_order_model": context.required_order_model,
            "supported_order_models": list(context.supported_order_models),
            "include_aborted": context.include_aborted,
            "maximum_reference_word_positions": context.maximum_reference_word_positions,
            "contract_id": "temporal-ast/v1",
            "authoring": authoring,
        }
    )


def _atom(name: str) -> dict[str, Any]:
    return {"kind": "atom", "predicate_id": name}


def _pred(name: str = "p") -> dict[str, Any]:
    return {"op": "predicate", "predicate": _atom(name)}


def _unary(op: str, operand: dict[str, Any]) -> dict[str, Any]:
    return {"op": op, "operand": operand}


def _binary(op: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"op": op, "left": left, "right": right}


def _ratio(n: int, d: int = 1) -> dict[str, Any]:
    return {"representation": "rational", "numerator": str(n), "denominator": str(d)}


def _bool(value: bool) -> dict[str, Any]:
    return {"kind": "boolean", "value": value}


def _macro(name: str, p: str = "p", q: str = "q") -> dict[str, Any]:
    if name in ("absence", "eventually"):
        return {"macro": name, "predicate": _atom(p)}
    if name in ("strict_prior", "fresh_prior"):
        return {
            "macro": name,
            "approval": _atom(p),
            "execution": _atom(q),
            "approval_use_semantics": "observed_consumption",
            "action_correlation_policy_digest": D,
            "approval_use_policy_digest": OTHER,
            "approval_validity_policy_digest": D,
        }
    macro = {"macro": name, "trigger": _atom(p), "response": _atom(q)}
    if name == "within":
        macro.update(
            elapsed_lower=_ratio(3),
            elapsed_upper=_ratio(7),
            elapsed_unit="s",
            timing_policy_digest=D,
            correlation_policy_digest=OTHER,
        )
    return macro


def _compile_authoring(
    authoring: dict[str, Any], context: ExpectedTemporalContext
) -> TemporalCompilation:
    ast = _ast(authoring, context)
    original = serialize_temporal_ast(ast, expected_context=context)
    return compile_temporal_ast(original, expected_context=context)


def _expert(formula: dict[str, Any], context: ExpectedTemporalContext) -> TemporalCompilation:
    return _compile_authoring({"surface": "expert_total_order", "formula": formula}, context)


def _stable(macro: dict[str, Any], context: ExpectedTemporalContext) -> TemporalCompilation:
    return _compile_authoring({"surface": "stable", "macro": macro}, context)


def _word(rows: list[dict[str, bool]]) -> list[dict[str, Any]]:
    return [{name: _bool(value) for name, value in row.items()} for row in rows]


def _truth(compiled: TemporalCompilation, word: object, context: ExpectedTemporalContext) -> bool:
    truth = evaluate_finite_reference(
        compiled, word, expected_context=context, reference_order_model="complete_total_order"
    )
    assert truth.authorization_effect == "none"
    assert truth.observation_eligibility == "not_evaluated"
    assert truth.ir_projection_digest == compiled.ir_projection.projection_digest
    return truth.truth


def test_exact_resource_pins_and_no_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    measured = verify_temporal_schema_resources()
    assert [(item.contract_id, item.bytes_count, item.raw_sha256) for item in measured] == [
        (
            "temporal-ast/v1",
            28646,
            "sha256:f192ae8310e891347eef0abf8091e745f550b7a747c70ac85083ab703a418748",
        ),
        (
            "temporal-monitor-ir/v1",
            29207,
            "sha256:85d54c4c1de3c27eb6c1731dc4e7c5c446055492f92e36797c348adcf4844ef4",
        ),
    ]
    package = tmp_path / "temporal" / "v1"
    package.mkdir(parents=True)
    monkeypatch.setattr(compiler, "files", lambda _: tmp_path)
    context = _context()
    ast = _ast({"surface": "stable", "macro": _macro("eventually")}, context)
    with pytest.raises(ValueError, match="resource unavailable"):
        serialize_temporal_ast(ast, expected_context=context)
    for data in (b"changed", b"", b"x" * 65_537):
        (package / "temporal-ast.schema.json").write_bytes(data)
        with pytest.raises(ValueError, match="resource digest or size"):
            serialize_temporal_ast(ast, expected_context=context)


def test_active_model_schema_must_match_pinned_resource(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compiler, "temporal_schema_bytes", lambda _: b"not-current-model")
    with pytest.raises(ValueError, match="active temporal model differs"):
        verify_temporal_schema_resources()


@pytest.mark.parametrize(
    ("macro_name", "expected_formula"),
    [
        ("absence", _unary("G", _unary("not", _pred()))),
        ("eventually", _unary("F", _pred())),
        ("response", _unary("G", _binary("implies", _pred(), _unary("F", _pred("q"))))),
    ],
)
def test_exact_lowering_projection_and_independent_ast_pin(
    macro_name: str, expected_formula: dict[str, Any]
) -> None:
    context = _context()
    compiled = _stable(_macro(macro_name), context)
    ast_payload = compiled.ast.model.model_dump(mode="json")
    assert compiled.ast_original == canonical_bytes(ast_payload)
    assert compiled.ast.projection.original_sha256 == _digest(compiled.ast_original)
    assert compiled.ast.projection.projection_digest == _digest(
        b"agent-assure:temporal-ast/v1\0" + compiled.ast_original
    )
    assert compiled.ir_projection.projection_digest == _digest(
        b"agent-assure:temporal-monitor-ir/v1\0" + compiled.ir_original
    )
    ir_payload = compiled.ir_model.model_dump(mode="json")
    expected_ir = {
        **{
            key: value
            for key, value in ast_payload.items()
            if key not in ("contract_id", "authoring")
        },
        "contract_id": "temporal-monitor-ir/v1",
        "source_ast_digest": compiled.ast.projection.projection_digest,
        "instruction": {"instruction_kind": "finite_boolean", "formula": expected_formula},
    }
    assert ir_payload == expected_ir
    assert compiled.ir_original == canonical_bytes(expected_ir)
    assert compiled.authorization_effect == compiled.ast.authorization_effect == "none"
    pinned = replace(
        context,
        expected_ast_original_sha256=compiled.ast.projection.original_sha256,
        expected_ast_projection_digest=compiled.ast.projection.projection_digest,
    )
    assert read_temporal_ast(compiled.ast_original, expected_context=pinned) == compiled.ast
    assert (
        read_compiled_temporal_ir(
            compiled.ir_original, source_ast_original=compiled.ast_original, expected_context=pinned
        )
        == compiled
    )
    with pytest.raises(ValueError, match="original/projection pins"):
        read_temporal_ast(
            compiled.ast_original,
            expected_context=replace(pinned, expected_ast_original_sha256=OTHER),
        )
    with pytest.raises(ValueError, match="original/projection pins"):
        compile_temporal_ast(
            compiled.ast_original,
            expected_context=replace(pinned, expected_ast_projection_digest=OTHER),
        )


@pytest.mark.parametrize("name", ("strict_prior", "fresh_prior", "within"))
def test_specialized_macros_preserve_exact_deferred_obligation(name: str) -> None:
    context = _context()
    macro = _macro(name)
    compiled = _stable(macro, context)
    assert compiled.ir_model.model_dump(mode="json")["instruction"] == {
        "instruction_kind": "deferred_macro",
        "evaluation_status": "requires_admitted_macro_evaluator",
        "macro": macro,
    }
    with pytest.raises(ValueError, match=REQUIRES_ADMITTED_MACRO_EVALUATOR):
        _truth(compiled, [], context)


@pytest.mark.parametrize(
    "name", ("absence", "eventually", "response", "strict_prior", "fresh_prior", "within")
)
@pytest.mark.parametrize(
    ("required", "supported"),
    [
        ("partial_order", ("partial_order",)),
        ("complete_total_order", ("complete_total_order", "partial_order")),
    ],
)
def test_any_partial_order_declaration_defers_without_discarding_bindings(
    name: str, required: str, supported: tuple[str, ...]
) -> None:
    context = _context(required_order_model=required, supported_order_models=supported)
    macro = _macro(name)
    compiled = _stable(macro, context)
    assert compiled.ir_model.model_dump(mode="json")["instruction"]["macro"] == macro
    assert compiled.ir_model.required_order_model == required
    assert compiled.ir_model.supported_order_models == supported
    with pytest.raises(ValueError, match=TEMPORAL_ORDER_MODEL_UNSUPPORTED):
        _truth(compiled, [], context)


@pytest.mark.parametrize(
    "change",
    [
        {"scope_digest": OTHER},
        {"source_digest": D},
        {"observation_policy_digest": OTHER},
        {"predicate_registry_digest": OTHER},
        {"macro_profile_digest": OTHER},
        {"compiler_profile_digest": D},
        {"required_order_model": "partial_order", "supported_order_models": ("partial_order",)},
        {"supported_order_models": ("complete_total_order", "partial_order")},
        {"include_aborted": False},
        {"maximum_reference_word_positions": 10},
    ],
)
def test_exact_external_context_verification(change: dict[str, Any]) -> None:
    context = _context()
    ast = _ast({"surface": "stable", "macro": _macro("eventually")}, context)
    original = canonical_bytes(ast.model_dump(mode="json"))
    substituted = replace(context, **change)
    with pytest.raises(ValueError):
        serialize_temporal_ast(ast, expected_context=substituted)
    with pytest.raises(ValueError):
        compile_temporal_ast(original, expected_context=substituted)


@pytest.mark.parametrize(
    "change",
    [
        {"scope_digest": "not-a-digest"},
        {"source_digest": True},
        {"required_order_model": "invented"},
        {"supported_order_models": []},
        {"supported_order_models": ("partial_order",)},
        {"supported_order_models": ("complete_total_order", "complete_total_order")},
        {"supported_order_models": ("partial_order", "complete_total_order")},
        {"supported_order_models": ("complete_total_order", "invented")},
        {"include_aborted": 1},
        {"maximum_reference_word_positions": True},
        {"maximum_reference_word_positions": 4097},
        {"maximum_reference_word_positions": 0},
        {"expected_ast_original_sha256": D},
        {"expected_ast_original_sha256": "invalid", "expected_ast_projection_digest": D},
    ],
)
def test_invalid_expected_context_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        replace(_context(), **change)


def test_original_and_deterministic_ir_replay_cannot_be_substituted() -> None:
    context = _context()
    compiled = _stable(_macro("eventually"), context)
    for change in (
        {"source_ast_digest": D},
        {
            "instruction": {
                "instruction_kind": "finite_boolean",
                "formula": {"op": "constant", "value": True},
            }
        },
        {"source_digest": D},
        {"scope_digest": OTHER},
    ):
        altered = canonical_bytes({**json.loads(compiled.ir_original), **change})
        with pytest.raises(ValueError):
            read_compiled_temporal_ir(
                altered, source_ast_original=compiled.ast_original, expected_context=context
            )
    for raw in (compiled.ast_original + b"\n", b"{}", b"null"):
        with pytest.raises(ValueError):
            compile_temporal_ast(raw, expected_context=context)
    with pytest.raises(ValueError):
        read_compiled_temporal_ir(
            compiled.ir_original + b"\n",
            source_ast_original=compiled.ast_original,
            expected_context=context,
        )
    with pytest.raises(ValueError):
        serialize_temporal_ast(compiled.ast.model.model_dump(), expected_context=context)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_temporal_ast(compiled.ast_original, expected_context={})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exact source replay"):
        _truth(replace(compiled, ir_original=b"changed"), [], context)
    with pytest.raises(ValueError, match="exact temporal compilation"):
        _truth(compiled.ir_model, [], context)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=TEMPORAL_ORDER_MODEL_UNSUPPORTED):
        evaluate_finite_reference(
            compiled,
            [],
            expected_context=context,
            reference_order_model="partial_order",
        )


def _oracle(formula: dict[str, Any], word: list[dict[str, bool]], i: int = 0) -> bool:
    # Independent quantifier oracle: intentionally not a backward recurrence.
    op = formula["op"]
    if op == "constant":
        return formula["value"]
    if op == "predicate":
        return bool(word and word[i][formula["predicate"]["predicate_id"]])
    if op == "not":
        return not _oracle(formula["operand"], word, i)
    if op in ("and", "or", "implies"):
        a = _oracle(formula["left"], word, i)
        b = _oracle(formula["right"], word, i)
        return (a and b) if op == "and" else (a or b) if op == "or" else (not a or b)
    if op == "X":
        return i + 1 < len(word) and _oracle(formula["operand"], word, i + 1)
    if op == "Xw":
        return i + 1 >= len(word) or _oracle(formula["operand"], word, i + 1)
    if op == "F":
        return any(_oracle(formula["operand"], word, k) for k in range(i, len(word)))
    if op == "G":
        return all(_oracle(formula["operand"], word, k) for k in range(i, len(word)))
    if op in ("U", "W"):
        strong = any(
            _oracle(formula["right"], word, witness)
            and all(_oracle(formula["left"], word, k) for k in range(i, witness))
            for witness in range(i, len(word))
        )
        return strong or (
            op == "W" and all(_oracle(formula["left"], word, k) for k in range(i, len(word)))
        )
    raise AssertionError("test oracle unknown operator")


def test_finite_truth_differential_all_small_words() -> None:
    context = _context()
    p, q = _pred(), _pred("q")
    formulas = [
        p,
        {"op": "constant", "value": True},
        *[_unary(op, p) for op in ("not", "X", "Xw", "F", "G")],
        *[_binary(op, p, q) for op in ("and", "or", "implies", "U", "W")],
        _unary("G", _binary("implies", p, _unary("F", q))),
        _unary("X", _unary("Xw", q)),
        _binary("U", _unary("not", p), _unary("G", q)),
        _unary("F", _binary("W", p, q)),
        _binary("and", _unary("Xw", p), _unary("not", q)),
    ]
    alphabet = [
        dict(zip(("p", "q"), values, strict=True))
        for values in itertools.product((False, True), repeat=2)
    ]
    words = [
        list(values) for length in range(3) for values in itertools.product(alphabet, repeat=length)
    ]
    checks = 0
    for formula in formulas:
        compiled = _expert(formula, context)
        for word in words:
            assert _truth(compiled, _word(word), context) == _oracle(formula, word)
            checks += 1
    assert checks == 17 * 21 == 357


def test_same_position_response_absence_and_eventuality() -> None:
    context = _context()
    response = _stable(_macro("response"), context)
    assert _truth(response, _word([{"p": True, "q": True}]), context)
    assert _truth(response, _word([{"p": True, "q": False}, {"p": False, "q": True}]), context)
    assert not _truth(response, _word([{"p": False, "q": True}, {"p": True, "q": False}]), context)
    absent = _stable(_macro("absence"), context)
    eventually = _stable(_macro("eventually"), context)
    assert _truth(absent, [], context) and not _truth(eventually, [], context)
    assert not _truth(absent, _word([{"p": True}]), context)
    assert _truth(eventually, _word([{"p": True}]), context)


def test_maximum_approved_reference_word_position_bound() -> None:
    context = _context()
    p, q = _pred(), _pred("q")
    compiled = _expert(_binary("U", p, _unary("G", q)), context)
    # Every preceding p holds and the only terminal q-run begins at the last
    # position. Backward DP must not repeatedly scan suffixes for every p.
    word = [{"p": _bool(i < 4095), "q": _bool(i == 4095)} for i in range(4096)]
    assert _truth(compiled, word, context)
    with pytest.raises(ValueError, match="word exceeds its bound"):
        _truth(compiled, [*word, {"p": _bool(False), "q": _bool(True)}], context)


@pytest.mark.parametrize(
    ("predicate", "value", "expected"),
    [
        (
            {
                "kind": "compare",
                "predicate_id": "counter",
                "operator": "gt",
                "value": {"kind": "integer", "value": "9007199254740992", "unit": "count"},
            },
            {"kind": "integer", "value": "9007199254740993", "unit": "count"},
            True,
        ),
        (
            {
                "kind": "compare",
                "predicate_id": "counter",
                "operator": "ge",
                "value": {"kind": "integer", "value": "2", "unit": "count"},
            },
            {"kind": "integer", "value": "1", "unit": "count"},
            False,
        ),
        (
            {
                "kind": "compare",
                "predicate_id": "ratio",
                "operator": "lt",
                "value": {"kind": "rational", "value": _ratio(-1, 3), "unit": "ratio"},
            },
            {"kind": "rational", "value": _ratio(-2, 5), "unit": "ratio"},
            True,
        ),
        (
            {
                "kind": "compare",
                "predicate_id": "ratio",
                "operator": "le",
                "value": {"kind": "rational", "value": _ratio(1, 3), "unit": "ratio"},
            },
            {"kind": "rational", "value": _ratio(1, 3), "unit": "ratio"},
            True,
        ),
        (
            {
                "kind": "compare",
                "predicate_id": "text",
                "operator": "eq",
                "value": {"kind": "text", "value": ""},
            },
            {"kind": "text", "value": ""},
            True,
        ),
        (
            {"kind": "compare", "predicate_id": "p", "operator": "eq", "value": _bool(False)},
            _bool(True),
            False,
        ),
        (
            {
                "kind": "membership",
                "predicate_id": "text",
                "values": [{"kind": "text", "value": "a"}, {"kind": "text", "value": "b"}],
            },
            {"kind": "text", "value": "b"},
            True,
        ),
        (
            {
                "kind": "membership",
                "predicate_id": "text",
                "values": [{"kind": "text", "value": "a"}, {"kind": "text", "value": "b"}],
            },
            {"kind": "text", "value": "c"},
            False,
        ),
    ],
)
def test_exact_typed_scalar_reference(
    predicate: dict[str, Any], value: dict[str, Any], expected: bool
) -> None:
    context = _context()
    compiled = _expert({"op": "predicate", "predicate": predicate}, context)
    assert _truth(compiled, [{predicate["predicate_id"]: value}], context) is expected
    assert _truth(compiled, [], context) is False


def test_invalid_and_bounded_word_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    context = _context(maximum_reference_word_positions=2)
    compiled = _stable(_macro("eventually"), context)
    cycle: list[Any] = []
    cycle.append(cycle)
    for word in (
        "not-an-array",
        {},
        [1],
        [{}],
        [{"p": _bool(True), "unknown": _bool(False)}],
        [{"p": True}],
        [{"p": {"kind": "text", "value": "true"}}],
        [{"p": {"kind": "boolean", "value": "true"}}],
        [{"p": _bool(True), "counter": {"kind": "integer", "value": "1", "unit": "s"}}],
        [{"p": _bool(True), "counter": {"kind": "integer", "value": True, "unit": "count"}}],
        [{"p": _bool(True)}] * 3,
        cycle,
    ):
        with pytest.raises(ValueError):
            _truth(compiled, word, context)
    assert _truth(compiled, ({"p": _bool(True)},), context)
    membership = {
        "kind": "membership",
        "predicate_id": "text",
        "values": [{"kind": "text", "value": "a"}, {"kind": "text", "value": "b"}],
    }
    bound_compiled = _expert({"op": "predicate", "predicate": membership}, context)
    monkeypatch.setattr(compiler, "_MAX_REFERENCE_WORK_CELLS", 2)
    with pytest.raises(ValueError, match="work bound"):
        _truth(bound_compiled, [{"text": {"kind": "text", "value": "a"}}], context)


def _seed(identifier: str) -> dict[str, Any]:
    return next(row["reference"] for row in VECTORS["seed_vectors"] if row["seed_id"] == identifier)


@pytest.mark.parametrize("identifier", ("TEMP-016", "TEMP-017", "TEMP-018", "TEMP-019"))
def test_eventuality_prefix_seed_reference_only(identifier: str) -> None:
    seed = _seed(identifier)
    data, expected = seed["input"], seed["expected"]
    context = _context(include_aborted=data.get("include_aborted", True))
    compiled = _stable(_macro("eventually", data["predicate"]), context)
    reference = classify_synthetic_eventuality_prefix(
        compiled,
        _word([{data["predicate"]: data["eligible_witness"]}]),
        expected_context=context,
        synthetic_boundary="closed" if data["observation_closed"] else "open",
        synthetic_termination=data.get("termination", "open"),
    )
    assert reference.reference_conclusion == expected["conclusion"]
    assert reference.excluded_exposure == expected.get("excluded_exposure", 0)
    assert reference.authorization_effect == "none"
    assert reference.observation_eligibility == "not_evaluated"


def test_excluded_abort_precedes_truth_even_with_witness(monkeypatch: pytest.MonkeyPatch) -> None:
    context = _context(include_aborted=False)
    compiled = _stable(_macro("eventually"), context)

    def forbidden(*_: object) -> None:
        raise AssertionError("excluded case must not evaluate witness truth")

    monkeypatch.setattr(compiler, "_positions", forbidden)
    result = classify_synthetic_eventuality_prefix(
        compiled,
        _word([{"p": True}]),
        expected_context=context,
        synthetic_boundary="closed",
        synthetic_termination="aborted",
    )
    assert result.reference_conclusion == "not_evaluated" and result.excluded_exposure == 1


def test_invalid_prefix_reference_contract_and_declarations() -> None:
    context = _context()
    compiled = _stable(_macro("eventually"), context)
    for boundary, termination in (("unknown", "open"), ("open", "invalid")):
        with pytest.raises(ValueError, match="unknown synthetic"):
            classify_synthetic_eventuality_prefix(
                compiled,
                [],
                expected_context=context,
                synthetic_boundary=boundary,  # type: ignore[arg-type]
                synthetic_termination=termination,  # type: ignore[arg-type]
            )
    absence = _stable(_macro("absence"), context)
    with pytest.raises(ValueError, match="requires the stable eventually macro"):
        classify_synthetic_eventuality_prefix(
            absence,
            [],
            expected_context=context,
            synthetic_boundary="open",
            synthetic_termination="open",
        )


def _adapt_seed_formula(value: dict[str, Any]) -> dict[str, Any]:
    key, contained = next(iter(value.items()))
    return _pred(contained) if key == "atom" else _unary(key, _adapt_seed_formula(contained))


@pytest.mark.parametrize("i", range(20, 27))
def test_finite_expert_reference_seed(i: int) -> None:
    seed = _seed(f"TEMP-{i:03d}")
    context = _context()
    compiled = _expert(_adapt_seed_formula(seed["input"]["ast"]), context)
    assert _truth(compiled, _word(seed["input"]["word"]), context) is seed["expected"]["truth"]


def test_legacy_first_precedence_seed_is_reference_only_not_a_stable_macro() -> None:
    seed = _seed("TEMP-009")
    assert seed["expected"] == {
        "conclusion": "supported",
        "limitation": "Not the action-bound universal approval macro.",
    }
    assert seed["input"]["observation_closed"] is False
    assert seed["input"]["required_history_closed"] is True
    context = _context()
    with pytest.raises(ValueError):
        _stable(_macro("first_precedence"), context)
    # The legacy reference (not B) W A holds on the stipulated one-position
    # witness word. This is not an open actual-history evaluation or a strict
    # authorization proof for the retained legacy seed.
    formula = _binary("W", _unary("not", _pred("execute")), _pred("approval"))
    compiled = _expert(formula, context)
    word = _word([{"approval": True, "execute": False}])
    assert _truth(compiled, word, context)
    deferred = _stable(_macro("strict_prior", "approval", "execute"), context)
    with pytest.raises(ValueError, match=REQUIRES_ADMITTED_MACRO_EVALUATOR):
        _truth(deferred, word, context)


def test_retained_seed_roster_and_no_authority() -> None:
    assert VECTORS["projection"] == "public-reference/v1"
    assert VECTORS["reference_encoding"] == "RFC8785"
    assert VECTORS["reference_only"] is True
    assert VECTORS["authorization_effect"] == "none"
    assert VECTORS["observation_eligibility"] == "not_evaluated"
    ids = {row["seed_id"] for row in VECTORS["seed_vectors"]}
    assert ids == {"TEMP-009", *(f"TEMP-{i:03d}" for i in range(16, 27))}
    for row in VECTORS["seed_vectors"]:
        assert row["seed_id"] == row["reference"]["id"]
        body = canonical_bytes(row["reference"])
        assert row["source_json_body_bytes"] == len(body)
        assert row["source_json_body_sha256"] == _digest(body)
