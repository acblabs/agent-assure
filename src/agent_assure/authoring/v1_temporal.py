"""Approved method-local temporal compiler and synthetic finite reference.

This compiler binds exact source/profile/registry context and only lowers the
three pure finite Boolean macros. Specialized and partial-order macro
obligations stay deferred. Nothing here admits an observer, evaluates an
actual action-consumption claim, or authorizes execution.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from fractions import Fraction
from importlib.resources import files
from typing import Final, Literal, TypeAlias

from pydantic import TypeAdapter

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1_temporal import (
    TemporalProjectionReadback,
    measure_temporal_original,
)
from agent_assure.schema.v1_base import require_bounded_wire_value
from agent_assure.schema.v1_temporal import (
    MAX_TEMPORAL_FORMULA_NODES,
    MAX_TEMPORAL_REFERENCE_WORD_POSITIONS,
    AbsenceMacro,
    BooleanAtom,
    BooleanInstruction,
    BooleanScalar,
    DeferredMacroInstruction,
    EventuallyMacro,
    ExpertSurface,
    Formula,
    FormulaBinary,
    FormulaConstant,
    FormulaPredicate,
    FormulaUnary,
    IntegerScalar,
    MonitorInstruction,
    OrderModel,
    PredicateExpression,
    RationalScalar,
    ResponseMacro,
    ScalarComparison,
    ScalarMembership,
    StableSurface,
    TemporalAst,
    TemporalContractId,
    TemporalMonitorIr,
    TemporalScalar,
    temporal_schema_bytes,
)

TEMPORAL_ORDER_MODEL_UNSUPPORTED: Final = "TEMPORAL_ORDER_MODEL_UNSUPPORTED"
REQUIRES_ADMITTED_MACRO_EVALUATOR: Final = "requires_admitted_macro_evaluator"
_MAX_SCHEMA_BYTES: Final = 65_536
_MAX_REFERENCE_WORK_CELLS: Final = (
    MAX_TEMPORAL_FORMULA_NODES * MAX_TEMPORAL_REFERENCE_WORD_POSITIONS
)

_SCHEMA_PINS: Final[tuple[tuple[TemporalContractId, str, str], ...]] = (
    (
        "temporal-ast/v1",
        "temporal-ast.schema.json",
        "sha256:f192ae8310e891347eef0abf8091e745f550b7a747c70ac85083ab703a418748",
    ),
    (
        "temporal-monitor-ir/v1",
        "temporal-monitor-ir.schema.json",
        "sha256:85d54c4c1de3c27eb6c1731dc4e7c5c446055492f92e36797c348adcf4844ef4",
    ),
)

_DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
_SCALAR_ADAPTER: TypeAdapter[TemporalScalar] = TypeAdapter(TemporalScalar)


def _digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


@dataclass(frozen=True, slots=True)
class TemporalSchemaResourceReadback:
    contract_id: TemporalContractId
    raw_sha256: str
    bytes_count: int


def verify_temporal_schema_resources() -> tuple[TemporalSchemaResourceReadback, ...]:
    """Verify exact approved resources from the package, without fallback."""
    root = files("agent_assure.schema_resources").joinpath("temporal", "v1")
    result: list[TemporalSchemaResourceReadback] = []
    for contract_id, filename, pinned_digest in _SCHEMA_PINS:
        try:
            with root.joinpath(filename).open("rb") as resource:
                raw = resource.read(_MAX_SCHEMA_BYTES + 1)
        except OSError as exc:
            raise ValueError("approved temporal schema resource unavailable") from exc
        if not 0 < len(raw) <= _MAX_SCHEMA_BYTES or _digest(raw) != pinned_digest:
            raise ValueError("approved temporal schema resource digest or size differs")
        if raw != temporal_schema_bytes(contract_id):
            raise ValueError("active temporal model differs from approved schema resource")
        result.append(TemporalSchemaResourceReadback(contract_id, pinned_digest, len(raw)))
    return tuple(result)


@dataclass(frozen=True, slots=True)
class ExpectedTemporalContext:
    """Expected bindings from the caller's separate context, not inferred trust.

    Source digest is an opaque caller-owned identity pin, not a parsed source
    provenance claim. If independently established, the paired AST raw and
    projection pins prevent substitution of canonical AST bytes themselves.
    """

    source_digest: str
    scope_digest: str
    observation_policy_digest: str
    predicate_registry_digest: str
    macro_profile_digest: str
    compiler_profile_digest: str
    required_order_model: OrderModel
    supported_order_models: tuple[OrderModel, ...]
    include_aborted: bool
    maximum_reference_word_positions: int
    expected_ast_original_sha256: str | None = None
    expected_ast_projection_digest: str | None = None

    def __post_init__(self) -> None:
        for digest in (
            self.source_digest,
            self.scope_digest,
            self.observation_policy_digest,
            self.predicate_registry_digest,
            self.macro_profile_digest,
            self.compiler_profile_digest,
        ):
            if type(digest) is not str or _DIGEST_PATTERN.fullmatch(digest) is None:
                raise ValueError("expected temporal context requires exact SHA-256 bindings")
        if (self.expected_ast_original_sha256 is None) != (
            self.expected_ast_projection_digest is None
        ):
            raise ValueError("independent AST raw and projection pins must be supplied together")
        for pin in (self.expected_ast_original_sha256, self.expected_ast_projection_digest):
            if pin is not None and (type(pin) is not str or _DIGEST_PATTERN.fullmatch(pin) is None):
                raise ValueError("independent AST pins require exact SHA-256 digests")
        if (
            type(self.required_order_model) is not str
            or self.required_order_model not in ("complete_total_order", "partial_order")
            or type(self.supported_order_models) is not tuple
            or not 1 <= len(self.supported_order_models) <= 2
            or any(
                type(model) is not str or model not in ("complete_total_order", "partial_order")
                for model in self.supported_order_models
            )
            or self.supported_order_models != tuple(sorted(set(self.supported_order_models)))
            or self.required_order_model not in self.supported_order_models
        ):
            raise ValueError("expected temporal context requires exact ordered order models")
        if type(self.include_aborted) is not bool:
            raise ValueError("expected temporal context requires explicit aborted applicability")
        if (
            type(self.maximum_reference_word_positions) is not int
            or not 1
            <= self.maximum_reference_word_positions
            <= MAX_TEMPORAL_REFERENCE_WORD_POSITIONS
        ):
            raise ValueError("expected temporal context requires bounded reference word positions")


def _check_context(
    model: TemporalAst | TemporalMonitorIr, expected: ExpectedTemporalContext
) -> None:
    if type(expected) is not ExpectedTemporalContext:
        raise ValueError("an exact expected temporal context is required")
    expected.__post_init__()
    if (
        model.source_digest != expected.source_digest
        or model.scope_digest != expected.scope_digest
        or model.observation_policy_digest != expected.observation_policy_digest
        or model.predicate_registry_digest != expected.predicate_registry_digest
        or model.macro_profile_digest != expected.macro_profile_digest
        or model.compiler_profile_digest != expected.compiler_profile_digest
        or model.required_order_model != expected.required_order_model
        or model.supported_order_models != expected.supported_order_models
        or model.include_aborted != expected.include_aborted
        or model.maximum_reference_word_positions != expected.maximum_reference_word_positions
    ):
        raise ValueError("temporal model differs from expected context bindings")


@dataclass(frozen=True, slots=True)
class TemporalAstReadback:
    model: TemporalAst
    projection: TemporalProjectionReadback
    authorization_effect: Literal["none"] = field(default="none", init=False)


@dataclass(frozen=True, slots=True)
class TemporalCompilation:
    ast_original: bytes
    ast: TemporalAstReadback
    ir_original: bytes
    ir_model: TemporalMonitorIr
    ir_projection: TemporalProjectionReadback
    resources: tuple[TemporalSchemaResourceReadback, ...]
    authorization_effect: Literal["none"] = field(default="none", init=False)


def _read_ast(original: bytes, expected_context: ExpectedTemporalContext) -> TemporalAstReadback:
    if type(expected_context) is not ExpectedTemporalContext:
        raise ValueError("an exact expected temporal context is required")
    expected_context.__post_init__()
    projection = measure_temporal_original(
        original,
        expected_contract_id="temporal-ast/v1",
        expected_registry_digest=expected_context.predicate_registry_digest,
    )
    if expected_context.expected_ast_original_sha256 is not None and (
        projection.original_sha256 != expected_context.expected_ast_original_sha256
        or projection.projection_digest != expected_context.expected_ast_projection_digest
    ):
        raise ValueError(
            "temporal AST differs from independently supplied original/projection pins"
        )
    # Parsing has already proven bounded canonical original bytes and a
    # validated DTO, so this second parse retains exactly those values.
    model = TemporalAst.model_validate(json.loads(original))
    _check_context(model, expected_context)
    return TemporalAstReadback(model, projection)


def serialize_temporal_ast(ast: TemporalAst, *, expected_context: ExpectedTemporalContext) -> bytes:
    """Write a validated local AST against exact approved context/resources."""
    verify_temporal_schema_resources()
    if type(ast) is not TemporalAst:
        raise ValueError("serialize accepts exactly TemporalAst")
    checked = TemporalAst.model_validate(ast)
    _check_context(checked, expected_context)
    original = canonical_bytes(checked.model_dump(mode="json"))
    _read_ast(original, expected_context)
    return original


def read_temporal_ast(
    original: bytes, *, expected_context: ExpectedTemporalContext
) -> TemporalAstReadback:
    verify_temporal_schema_resources()
    return _read_ast(original, expected_context)


def _lower(ast: TemporalAst) -> MonitorInstruction:
    if isinstance(ast.authoring, ExpertSurface):
        return BooleanInstruction(instruction_kind="finite_boolean", formula=ast.authoring.formula)
    macro = ast.authoring.macro
    total_only = (
        ast.required_order_model == "complete_total_order"
        and ast.supported_order_models == ("complete_total_order",)
    )
    formula: Formula
    if total_only and isinstance(macro, AbsenceMacro):
        formula = FormulaUnary(
            op="G",
            operand=FormulaUnary(
                op="not", operand=FormulaPredicate(op="predicate", predicate=macro.predicate)
            ),
        )
    elif total_only and isinstance(macro, EventuallyMacro):
        formula = FormulaUnary(
            op="F", operand=FormulaPredicate(op="predicate", predicate=macro.predicate)
        )
    elif total_only and isinstance(macro, ResponseMacro):
        formula = FormulaUnary(
            op="G",
            operand=FormulaBinary(
                op="implies",
                left=FormulaPredicate(op="predicate", predicate=macro.trigger),
                right=FormulaUnary(
                    op="F", operand=FormulaPredicate(op="predicate", predicate=macro.response)
                ),
            ),
        )
    else:
        # No replacement of action-bound approval/freshness/timing obligations
        # by weaker propositional formulas, nor a selected linear extension.
        return DeferredMacroInstruction(
            instruction_kind="deferred_macro",
            evaluation_status="requires_admitted_macro_evaluator",
            macro=macro,
        )
    return BooleanInstruction(instruction_kind="finite_boolean", formula=formula)


def _compile(
    source_ast_original: bytes,
    expected_context: ExpectedTemporalContext,
    resources: tuple[TemporalSchemaResourceReadback, ...],
) -> TemporalCompilation:
    ast = _read_ast(source_ast_original, expected_context)
    bindings = ast.model.model_dump(mode="json", exclude={"contract_id", "authoring"})
    ir = TemporalMonitorIr.model_validate(
        {
            **bindings,
            "contract_id": "temporal-monitor-ir/v1",
            "source_ast_digest": ast.projection.projection_digest,
            "instruction": _lower(ast.model).model_dump(mode="json"),
        }
    )
    _check_context(ir, expected_context)
    original = canonical_bytes(ir.model_dump(mode="json"))
    projection = measure_temporal_original(
        original,
        expected_contract_id="temporal-monitor-ir/v1",
        expected_registry_digest=expected_context.predicate_registry_digest,
    )
    return TemporalCompilation(source_ast_original, ast, original, ir, projection, resources)


def compile_temporal_ast(
    source_ast_original: bytes, *, expected_context: ExpectedTemporalContext
) -> TemporalCompilation:
    """Compile exact local AST bytes to the deterministic approved IR."""
    resources = verify_temporal_schema_resources()
    return _compile(source_ast_original, expected_context, resources)


def read_compiled_temporal_ir(
    original: bytes, *, source_ast_original: bytes, expected_context: ExpectedTemporalContext
) -> TemporalCompilation:
    """Read IR only with deterministic correspondence to exact source AST."""
    compiled = compile_temporal_ast(source_ast_original, expected_context=expected_context)
    parsed = measure_temporal_original(
        original,
        expected_contract_id="temporal-monitor-ir/v1",
        expected_registry_digest=expected_context.predicate_registry_digest,
    )
    if original != compiled.ir_original or parsed != compiled.ir_projection:
        raise ValueError("temporal IR does not match deterministic compilation of exact AST")
    return compiled


_ReferencePosition: TypeAlias = dict[str, TemporalScalar]


def _formula_predicate_ids(formula: Formula) -> set[str]:
    result: set[str] = set()
    pending = [formula]
    while pending:
        node = pending.pop()
        if isinstance(node, FormulaPredicate):
            result.add(node.predicate.predicate_id)
        elif isinstance(node, FormulaUnary):
            pending.append(node.operand)
        elif isinstance(node, FormulaBinary):
            pending.extend((node.left, node.right))
    return result


def _reference_cost(formula: Formula) -> int:
    # Count node-position cells plus membership-candidate comparisons. This
    # prospective logical budget is not a CPU/time/memory measurement.
    cells = 0
    pending = [formula]
    while pending:
        node = pending.pop()
        cells += 1
        if isinstance(node, FormulaPredicate) and isinstance(node.predicate, ScalarMembership):
            cells += len(node.predicate.values)
        elif isinstance(node, FormulaUnary):
            pending.append(node.operand)
        elif isinstance(node, FormulaBinary):
            pending.extend((node.left, node.right))
    return cells


def _word_positions(
    word: object, ir: TemporalMonitorIr, formula: Formula
) -> tuple[_ReferencePosition, ...]:
    raw_rows: tuple[object, ...] | list[object]
    if type(word) is tuple:
        raw_rows = word
    elif type(word) is list:
        raw_rows = word
    else:
        raise ValueError("finite reference word must be a plain array")
    if len(raw_rows) > ir.maximum_reference_word_positions:
        raise ValueError("finite reference word exceeds its bound")
    if len(raw_rows) * _reference_cost(formula) > _MAX_REFERENCE_WORK_CELLS:
        raise ValueError("finite reference work bound exceeded")
    # Bound the complete word's aggregate scalar/component nodes and text,
    # including unused declared predicates, before any per-row parsing.
    require_bounded_wire_value(raw_rows)
    definitions = {item.predicate_id: item for item in ir.predicate_registry.definitions}
    required_keys = _formula_predicate_ids(formula)
    positions: list[_ReferencePosition] = []
    for row in raw_rows:
        if type(row) is not dict:
            raise ValueError("finite reference positions must be plain objects")
        if not required_keys <= row.keys() or not row.keys() <= definitions.keys():
            raise ValueError(
                "finite reference word omits a needed or includes an unknown predicate"
            )
        parsed: _ReferencePosition = {}
        for predicate_id, value in row.items():
            definition = definitions[predicate_id]
            if type(value) is not dict:
                raise ValueError("finite reference scalar must use its exact tagged object")
            scalar = _SCALAR_ADAPTER.validate_python(value)
            if scalar.kind != definition.value_kind:
                raise ValueError("finite reference scalar kind differs from registry")
            if (
                isinstance(scalar, (IntegerScalar, RationalScalar))
                and scalar.unit != definition.unit
            ):
                raise ValueError("finite reference scalar unit differs from registry")
            parsed[predicate_id] = scalar
        positions.append(parsed)
    return tuple(positions)


def _numeric(value: IntegerScalar | RationalScalar) -> int | Fraction:
    if isinstance(value, IntegerScalar):
        return int(value.value)
    return Fraction(int(value.value.numerator), int(value.value.denominator))


def _predicate_at(expression: PredicateExpression, position: _ReferencePosition) -> bool:
    value = position[expression.predicate_id]
    if isinstance(expression, BooleanAtom):
        if not isinstance(value, BooleanScalar):
            raise ValueError("reference atom is not Boolean")
        return value.value
    if isinstance(expression, ScalarMembership):
        return any(value == candidate for candidate in expression.values)
    if not isinstance(expression, ScalarComparison):
        raise ValueError("unknown reference predicate")
    if expression.operator == "eq":
        return value == expression.value
    expected = expression.value
    if not (
        isinstance(value, (IntegerScalar, RationalScalar))
        and isinstance(expected, (IntegerScalar, RationalScalar))
        and value.kind == expected.kind
        and value.unit == expected.unit
    ):
        raise ValueError("reference ordered comparison is not same-kind exact numeric")
    left, right = _numeric(value), _numeric(expected)
    if expression.operator == "lt":
        return left < right
    if expression.operator == "le":
        return left <= right
    if expression.operator == "gt":
        return left > right
    return left >= right


def _epsilon(formula: Formula) -> bool:
    if isinstance(formula, FormulaConstant):
        return formula.value
    if isinstance(formula, FormulaPredicate):
        return False
    if isinstance(formula, FormulaUnary):
        if formula.op == "not":
            return not _epsilon(formula.operand)
        return formula.op in ("Xw", "G")
    if formula.op == "U":
        return False
    if formula.op == "W":
        return True
    left, right = _epsilon(formula.left), _epsilon(formula.right)
    if formula.op == "and":
        return left and right
    if formula.op == "or":
        return left or right
    return not left or right


def _positions(formula: Formula, word: tuple[_ReferencePosition, ...]) -> list[bool]:
    """Bottom-up linear-in-word recurrences for every formula node."""
    if isinstance(formula, FormulaConstant):
        return [formula.value] * len(word)
    if isinstance(formula, FormulaPredicate):
        return [_predicate_at(formula.predicate, position) for position in word]
    if isinstance(formula, FormulaUnary):
        child = _positions(formula.operand, word)
        if formula.op == "not":
            return [not item for item in child]
        if formula.op in ("X", "Xw"):
            return child[1:] + [formula.op == "Xw"]
        result = [False] * len(word)
        state = formula.op == "G"
        for i in range(len(word) - 1, -1, -1):
            state = (child[i] and state) if formula.op == "G" else (child[i] or state)
            result[i] = state
        return result
    left = _positions(formula.left, word)
    right = _positions(formula.right, word)
    if formula.op == "and":
        return [a and b for a, b in zip(left, right, strict=True)]
    if formula.op == "or":
        return [a or b for a, b in zip(left, right, strict=True)]
    if formula.op == "implies":
        return [not a or b for a, b in zip(left, right, strict=True)]
    result = [False] * len(word)
    state = formula.op == "W"
    for i in range(len(word) - 1, -1, -1):
        state = right[i] or (left[i] and state)
        result[i] = state
    return result


@dataclass(frozen=True, slots=True)
class FiniteReferenceTruth:
    truth: bool
    word_positions: int
    ir_projection_digest: str
    observation_eligibility: Literal["not_evaluated"] = field(default="not_evaluated", init=False)
    authorization_effect: Literal["none"] = field(default="none", init=False)


def _replay_boolean_reference(
    compiled: TemporalCompilation,
    expected_context: ExpectedTemporalContext,
    reference_order_model: OrderModel,
) -> tuple[TemporalCompilation, Formula]:
    if type(compiled) is not TemporalCompilation:
        raise ValueError("finite reference requires exact temporal compilation")
    # Reconstruct the exact deterministic source-to-IR correspondence. Do not
    # trust a caller-created dataclass or select an arbitrary ordering.
    replayed = _compile(compiled.ast_original, expected_context, verify_temporal_schema_resources())
    if replayed != compiled:
        raise ValueError("finite reference compilation differs from exact source replay")
    if (
        type(reference_order_model) is not str
        or reference_order_model != "complete_total_order"
        or replayed.ir_model.required_order_model != "complete_total_order"
        or replayed.ir_model.supported_order_models != ("complete_total_order",)
    ):
        raise ValueError(TEMPORAL_ORDER_MODEL_UNSUPPORTED)
    if isinstance(replayed.ir_model.instruction, DeferredMacroInstruction):
        raise ValueError(REQUIRES_ADMITTED_MACRO_EVALUATOR)
    return replayed, replayed.ir_model.instruction.formula


def evaluate_finite_reference(
    compiled: TemporalCompilation,
    word: object,
    *,
    expected_context: ExpectedTemporalContext,
    reference_order_model: OrderModel,
) -> FiniteReferenceTruth:
    """Pure truth at index zero on a synthetic complete ordered word.

    The stipulated word and order are mathematical reference inputs, never
    authenticated observation completeness or runtime evidence.
    """
    replayed, formula = _replay_boolean_reference(compiled, expected_context, reference_order_model)
    positions = _word_positions(word, replayed.ir_model, formula)
    truth = _positions(formula, positions)[0] if positions else _epsilon(formula)
    return FiniteReferenceTruth(truth, len(positions), replayed.ir_projection.projection_digest)


SyntheticBoundary: TypeAlias = Literal["open", "closed"]
SyntheticTermination: TypeAlias = Literal["open", "normal_terminal", "aborted", "unknown"]


@dataclass(frozen=True, slots=True)
class SyntheticEventualityReference:
    reference_conclusion: Literal["supported", "violated", "inconclusive", "not_evaluated"]
    excluded_exposure: int
    observation_eligibility: Literal["not_evaluated"] = field(default="not_evaluated", init=False)
    authorization_effect: Literal["none"] = field(default="none", init=False)


def classify_synthetic_eventuality_prefix(
    compiled: TemporalCompilation,
    word: object,
    *,
    expected_context: ExpectedTemporalContext,
    synthetic_boundary: SyntheticBoundary,
    synthetic_termination: SyntheticTermination,
) -> SyntheticEventualityReference:
    """Reproduce reference eventuality prefix cases, not actual observation status.

    Stipulated 'closed' means the entire applicable eventuality observation
    region is closed, not merely the portion received so far. The caller's
    synthetic declarations do not establish either real coverage or eligibility.
    """
    if (
        type(synthetic_boundary) is not str
        or synthetic_boundary not in ("open", "closed")
        or type(synthetic_termination) is not str
        or synthetic_termination not in ("open", "normal_terminal", "aborted", "unknown")
    ):
        raise ValueError("unknown synthetic boundary or termination")
    replayed, formula = _replay_boolean_reference(
        compiled, expected_context, "complete_total_order"
    )
    authoring = replayed.ast.model.authoring
    if not (isinstance(authoring, StableSurface) and isinstance(authoring.macro, EventuallyMacro)):
        raise ValueError("eventuality prefix reference requires the stable eventually macro")
    positions = _word_positions(word, replayed.ir_model, formula)
    if synthetic_termination == "aborted" and not replayed.ast.model.include_aborted:
        return SyntheticEventualityReference("not_evaluated", 1)
    truth = _positions(formula, positions)[0] if positions else _epsilon(formula)
    if truth:
        return SyntheticEventualityReference("supported", 0)
    if synthetic_boundary == "open":
        return SyntheticEventualityReference("inconclusive", 0)
    return SyntheticEventualityReference("violated", 0)
