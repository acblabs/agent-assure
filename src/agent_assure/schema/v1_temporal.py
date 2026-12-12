"""Candidate method-local TEMP-01A schema profile.

This structural profile is separate from the 42 release/authorization roots.
Parsing and predicate registry consistency do not admit an evaluator, establish
observation truth, or authorize execution. No temporal compiler lives here.
"""

from __future__ import annotations

import hashlib
import json
from fractions import Fraction
from typing import Annotated, Final, Literal, Self, TypeAlias

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1ClosedValue,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1SignedIntegerText,
    V1Tuple,
    require_unicode_scalars,
)

MAX_TEMPORAL_PREDICATES: Final = 128
MAX_TEMPORAL_MEMBERSHIP: Final = 32
MAX_TEMPORAL_TEXT_CHARS: Final = 512
MAX_TEMPORAL_FORMULA_DEPTH: Final = 16
MAX_TEMPORAL_FORMULA_NODES: Final = 512
MAX_TEMPORAL_CANONICAL_BYTES: Final = 1_048_576
MAX_TEMPORAL_REFERENCE_WORD_POSITIONS: Final = 4096
TEMPORAL_AST_DOMAIN: Final = b"agent-assure:temporal-ast/v1"
TEMPORAL_IR_DOMAIN: Final = b"agent-assure:temporal-monitor-ir/v1"
TEMPORAL_REGISTRY_DOMAIN: Final = b"agent-assure:temporal-predicate-registry/v1"

OrderModel: TypeAlias = Literal["complete_total_order", "partial_order"]
PredicateKind: TypeAlias = Literal["boolean", "text", "integer", "rational"]
ApprovalUseSemantics: TypeAlias = Literal[
    "observed_consumption", "declared_allocator", "allocation_feasibility"
]
TemporalText: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, max_length=MAX_TEMPORAL_TEXT_CHARS),
    AfterValidator(require_unicode_scalars),
]


class PredicateDefinition(V1ClosedValue):
    predicate_id: V1Identifier
    value_kind: PredicateKind
    unit: V1Identifier | None
    definition_digest: V1Digest
    observation_contract_id: V1Identifier

    @model_validator(mode="after")
    def _unit_matches_kind(self) -> Self:
        if (self.value_kind in ("integer", "rational")) != (self.unit is not None):
            raise ValueError("numeric predicates bind a unit; other predicates bind null")
        return self


class TemporalPredicateRegistry(V1ClosedValue):
    registry_profile_id: Literal["temporal-predicate-registry/v1"]
    definitions: Annotated[
        V1Tuple[PredicateDefinition], Field(min_length=1, max_length=MAX_TEMPORAL_PREDICATES)
    ]

    @model_validator(mode="after")
    def _ordered_unique_ids(self) -> Self:
        ids = tuple(item.predicate_id.encode("utf-8") for item in self.definitions)
        if ids != tuple(sorted(set(ids))):
            raise ValueError("predicate registry IDs must be unique and in unsigned UTF-8 order")
        return self


def temporal_registry_digest(registry: TemporalPredicateRegistry) -> str:
    """Measure registry bytes; the expected registry identity is verifier-owned."""
    checked = TemporalPredicateRegistry.model_validate(registry)
    payload = canonical_bytes(checked.model_dump(mode="json"))
    return "sha256:" + hashlib.sha256(TEMPORAL_REGISTRY_DOMAIN + b"\0" + payload).hexdigest()


class BooleanScalar(V1ClosedValue):
    kind: Literal["boolean"]
    value: bool


class TextScalar(V1ClosedValue):
    kind: Literal["text"]
    value: TemporalText


class IntegerScalar(V1ClosedValue):
    kind: Literal["integer"]
    value: V1SignedIntegerText
    unit: V1Identifier


class RationalScalar(V1ClosedValue):
    kind: Literal["rational"]
    value: V1ExactRational
    unit: V1Identifier


TemporalScalar: TypeAlias = Annotated[
    BooleanScalar | TextScalar | IntegerScalar | RationalScalar,
    Field(discriminator="kind"),
]


class BooleanAtom(V1ClosedValue):
    kind: Literal["atom"]
    predicate_id: V1Identifier


class ScalarComparison(V1ClosedValue):
    kind: Literal["compare"]
    predicate_id: V1Identifier
    operator: Literal["eq", "lt", "le", "gt", "ge"]
    value: TemporalScalar


class ScalarMembership(V1ClosedValue):
    kind: Literal["membership"]
    predicate_id: V1Identifier
    values: Annotated[
        V1Tuple[TemporalScalar], Field(min_length=1, max_length=MAX_TEMPORAL_MEMBERSHIP)
    ]

    @model_validator(mode="after")
    def _ordered_unique_values(self) -> Self:
        keys = tuple(canonical_bytes(value.model_dump(mode="json")) for value in self.values)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("membership values must be unique and in canonical UTF-8 order")
        return self


PredicateExpression: TypeAlias = Annotated[
    BooleanAtom | ScalarComparison | ScalarMembership, Field(discriminator="kind")
]


class AbsenceMacro(V1ClosedValue):
    macro: Literal["absence"]
    predicate: PredicateExpression


class EventuallyMacro(V1ClosedValue):
    macro: Literal["eventually"]
    predicate: PredicateExpression


class ResponseMacro(V1ClosedValue):
    macro: Literal["response"]
    trigger: PredicateExpression
    response: PredicateExpression


class ApprovalMacro(V1ClosedValue):
    macro: Literal["strict_prior", "fresh_prior"]
    approval: PredicateExpression
    execution: PredicateExpression
    approval_use_semantics: ApprovalUseSemantics
    action_correlation_policy_digest: V1Digest
    approval_use_policy_digest: V1Digest
    approval_validity_policy_digest: V1Digest


class WithinMacro(V1ClosedValue):
    macro: Literal["within"]
    trigger: PredicateExpression
    response: PredicateExpression
    elapsed_lower: V1ExactRational
    elapsed_upper: V1ExactRational
    elapsed_unit: V1Identifier
    timing_policy_digest: V1Digest
    correlation_policy_digest: V1Digest

    @model_validator(mode="after")
    def _ordered_closed_interval(self) -> Self:
        lower = Fraction(int(self.elapsed_lower.numerator), int(self.elapsed_lower.denominator))
        upper = Fraction(int(self.elapsed_upper.numerator), int(self.elapsed_upper.denominator))
        if lower > upper:
            raise ValueError("within requires ordered inclusive elapsed endpoints")
        return self


StableMacro: TypeAlias = Annotated[
    AbsenceMacro | EventuallyMacro | ResponseMacro | ApprovalMacro | WithinMacro,
    Field(discriminator="macro"),
]


class FormulaConstant(V1ClosedValue):
    op: Literal["constant"]
    value: bool


class FormulaPredicate(V1ClosedValue):
    op: Literal["predicate"]
    predicate: PredicateExpression


class FormulaUnary(V1ClosedValue):
    op: Literal["not", "X", "Xw", "F", "G"]
    operand: Formula


class FormulaBinary(V1ClosedValue):
    op: Literal["and", "or", "implies", "U", "W"]
    left: Formula
    right: Formula


Formula: TypeAlias = Annotated[
    FormulaConstant | FormulaPredicate | FormulaUnary | FormulaBinary,
    Field(discriminator="op"),
]

FormulaUnary.model_rebuild()
FormulaBinary.model_rebuild()


class StableSurface(V1ClosedValue):
    surface: Literal["stable"]
    macro: StableMacro


class ExpertSurface(V1ClosedValue):
    surface: Literal["expert_total_order"]
    formula: Formula


AuthoringSurface: TypeAlias = Annotated[
    StableSurface | ExpertSurface, Field(discriminator="surface")
]


class BooleanInstruction(V1ClosedValue):
    instruction_kind: Literal["finite_boolean"]
    formula: Formula


class DeferredMacroInstruction(V1ClosedValue):
    instruction_kind: Literal["deferred_macro"]
    evaluation_status: Literal["requires_admitted_macro_evaluator"]
    macro: StableMacro


MonitorInstruction: TypeAlias = Annotated[
    BooleanInstruction | DeferredMacroInstruction, Field(discriminator="instruction_kind")
]


def _check_scalar(value: TemporalScalar, definition: PredicateDefinition) -> None:
    if value.kind != definition.value_kind:
        raise ValueError("predicate scalar kind differs from registry definition")
    if isinstance(value, (IntegerScalar, RationalScalar)) and value.unit != definition.unit:
        raise ValueError("predicate scalar unit differs from registry definition")


def _check_expression(
    expression: PredicateExpression, definitions: dict[str, PredicateDefinition]
) -> None:
    definition = definitions.get(expression.predicate_id)
    if definition is None:
        raise ValueError("predicate is absent from the bound registry")
    if isinstance(expression, BooleanAtom):
        if definition.value_kind != "boolean":
            raise ValueError("atom requires a boolean predicate")
    elif isinstance(expression, ScalarComparison):
        _check_scalar(expression.value, definition)
        if expression.operator != "eq" and definition.value_kind not in ("integer", "rational"):
            raise ValueError("ordered comparison requires an exact numeric predicate")
    else:
        for value in expression.values:
            _check_scalar(value, definition)


def _check_macro(macro: StableMacro, definitions: dict[str, PredicateDefinition]) -> None:
    if isinstance(macro, (AbsenceMacro, EventuallyMacro)):
        _check_expression(macro.predicate, definitions)
    elif isinstance(macro, ApprovalMacro):
        _check_expression(macro.approval, definitions)
        _check_expression(macro.execution, definitions)
    else:
        _check_expression(macro.trigger, definitions)
        _check_expression(macro.response, definitions)


def _check_formula(formula: Formula, definitions: dict[str, PredicateDefinition]) -> None:
    pending: list[tuple[Formula, int]] = [(formula, 1)]
    nodes = 0
    while pending:
        node, depth = pending.pop()
        nodes += 1
        if nodes > MAX_TEMPORAL_FORMULA_NODES or depth > MAX_TEMPORAL_FORMULA_DEPTH:
            raise ValueError("temporal formula node or depth limit exceeded")
        if isinstance(node, FormulaPredicate):
            _check_expression(node.predicate, definitions)
        elif isinstance(node, FormulaUnary):
            pending.append((node.operand, depth + 1))
        elif isinstance(node, FormulaBinary):
            pending.extend(((node.left, depth + 1), (node.right, depth + 1)))


class _TemporalBindings(V1ClosedValue):
    schema_version: Literal["1"]
    profile_id: Literal["bounded-temporal-authoring/v1"]
    scope_digest: V1Digest
    observation_policy_digest: V1Digest
    source_digest: V1Digest
    macro_profile_id: Literal["stable-temporal-macros/v1"]
    macro_profile_digest: V1Digest
    compiler_profile_id: Literal["typed-temporal-compiler/v1"]
    compiler_profile_digest: V1Digest
    predicate_registry: TemporalPredicateRegistry
    predicate_registry_digest: V1Digest
    required_order_model: OrderModel
    supported_order_models: Annotated[V1Tuple[OrderModel], Field(min_length=1, max_length=2)]
    include_aborted: bool
    maximum_reference_word_positions: Annotated[
        int, Field(strict=True, ge=1, le=MAX_TEMPORAL_REFERENCE_WORD_POSITIONS)
    ]

    @model_validator(mode="after")
    def _bound_registry_and_order(self) -> Self:
        if self.predicate_registry_digest != temporal_registry_digest(self.predicate_registry):
            raise ValueError("predicate registry digest does not match its projection")
        if self.supported_order_models != tuple(sorted(set(self.supported_order_models))):
            raise ValueError("supported order models must be unique and in canonical order")
        if self.required_order_model not in self.supported_order_models:
            raise ValueError("required order model is not declared supported")
        return self

    def _definitions(self) -> dict[str, PredicateDefinition]:
        return {item.predicate_id: item for item in self.predicate_registry.definitions}

    def _require_total_order(self) -> None:
        if self.required_order_model != "complete_total_order" or self.supported_order_models != (
            "complete_total_order",
        ):
            raise ValueError("expert/finite Boolean expression requires complete total order only")

    def _check_byte_limit(self) -> None:
        if len(canonical_bytes(self.model_dump(mode="json"))) > MAX_TEMPORAL_CANONICAL_BYTES:
            raise ValueError("temporal canonical profile exceeds its byte bound")


class TemporalAst(_TemporalBindings):
    contract_id: Literal["temporal-ast/v1"]
    authoring: AuthoringSurface

    @model_validator(mode="after")
    def _validate_authoring(self) -> Self:
        if isinstance(self.authoring, ExpertSurface):
            self._require_total_order()
            _check_formula(self.authoring.formula, self._definitions())
        else:
            _check_macro(self.authoring.macro, self._definitions())
        self._check_byte_limit()
        return self


class TemporalMonitorIr(_TemporalBindings):
    contract_id: Literal["temporal-monitor-ir/v1"]
    source_ast_digest: V1Digest
    instruction: MonitorInstruction

    @model_validator(mode="after")
    def _validate_instruction(self) -> Self:
        if isinstance(self.instruction, BooleanInstruction):
            self._require_total_order()
            _check_formula(self.instruction.formula, self._definitions())
        else:
            _check_macro(self.instruction.macro, self._definitions())
        self._check_byte_limit()
        return self


TemporalContractId: TypeAlias = Literal["temporal-ast/v1", "temporal-monitor-ir/v1"]


def temporal_schema_bytes(contract_id: TemporalContractId) -> bytes:
    """Generate only the candidate method-local schema resource, not an artifact."""
    if contract_id == "temporal-ast/v1":
        schema = TemporalAst.model_json_schema()
        schema_id = "urn:agent-assure:temporal-ast:v1"
    elif contract_id == "temporal-monitor-ir/v1":
        schema = TemporalMonitorIr.model_json_schema()
        schema_id = "urn:agent-assure:temporal-monitor-ir:v1"
    else:
        raise ValueError("unknown method-local temporal contract")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = schema_id
    return (json.dumps(schema, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
