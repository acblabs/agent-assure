"""Development-wheel checks for pure historical mutation-contract inspection.

The fixtures below are in-memory synthetic data. No operator resolver, evaluator,
campaign executor, legacy evidence writer, or package-version override is used.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.evaluation.evaluator import EvaluationReport
from agent_assure.mutation.campaign import (
    _require_unchanged_campaign_source,
    _select_operators,
    build_core_catalog,
)
from agent_assure.mutation.catalog import (
    CatalogIntegrityError,
    introduction_components_from_source,
    registered_operators,
)
from agent_assure.mutation.execution import (
    MutationEvaluatorBinding,
    _basis_sufficiency_limitation,
    _prerequisite_checks,
    _target_observation_is_evaluable,
)
from agent_assure.mutation.operators import PayloadChange
from agent_assure.mutation.paths import (
    apply_payload_changes,
    parse_json_pointer,
    pointer_matches_template,
    structural_changed_paths,
)
from agent_assure.mutation.selection import select_target
from agent_assure.privacy.detectors import PRIVACY_PROFILE_DIGEST, PRIVACY_PROFILE_ID
from agent_assure.schema.common import ReasonCode
from agent_assure.schema.mutation import (
    HUMAN_REVIEW_SUFFICIENCY_CHECK_ID,
    HUMAN_REVIEW_SUFFICIENCY_LIMITATION,
    RFC8785_SAFE_INTEGER_MAX,
    STOCHASTIC_SUFFICIENCY_CHECK_ID,
    STOCHASTIC_SUFFICIENCY_LIMITATION,
    AssuranceMutationResult,
    EvidenceEvaluationBasis,
    MutationResultState,
    PrerequisiteState,
)
from agent_assure.schema.run import AgentRunRecord, RunSet
from agent_assure.schema.suite import CompiledSuite

_A = "a" * 64
_B = "b" * 64
_C = "c" * 64


@pytest.mark.parametrize(
    ("pointer", "message"),
    [
        ("label", "must start"),
        ("/items/*", "cannot contain a wildcard"),
        ("/label~", "invalid escape"),
        ("/label~2", "invalid escape"),
    ],
)
def test_exact_pointer_rejects_malformed_addresses(pointer: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_json_pointer(pointer)


def test_pointer_copy_preserves_exact_escaped_labels_and_source() -> None:
    source = {"labels": [{"a/b~c": "blue"}, {"a/b~c": "green"}]}
    candidate = apply_payload_changes(source, (PayloadChange("/labels/0/a~1b~0c", "red"),))
    assert source == {"labels": [{"a/b~c": "blue"}, {"a/b~c": "green"}]}
    assert candidate == {"labels": [{"a/b~c": "red"}, {"a/b~c": "green"}]}
    assert structural_changed_paths(source, candidate) == ("/labels/0/a~1b~0c",)
    assert pointer_matches_template("/labels/0/a~1b~0c", "/labels/*/a~1b~0c")
    assert not pointer_matches_template("/labels/0/a~1b~0c", "/labels/*")
    assert apply_payload_changes(source, (PayloadChange("/labels/1", "amber"),)) == {
        "labels": [{"a/b~c": "blue"}, "amber"]
    }


@pytest.mark.parametrize(
    ("pointer", "message"),
    [
        ("/missing/name", "does not exist"),
        ("/labels/9/name", "out of range"),
        ("/labels/9", "out of range"),
        ("/labels/01/name", "invalid array index"),
        ("/labels/no/name", "invalid array index"),
        ("/title/name/value", "crosses a scalar"),
        ("/title/name", "parent is not a container"),
    ],
)
def test_pointer_replacement_fails_atomically(pointer: str, message: str) -> None:
    source = {"title": "sample", "labels": [{"name": "blue"}]}
    with pytest.raises(ValueError, match=message):
        apply_payload_changes(source, (PayloadChange(pointer, "amber"),))
    assert source == {"title": "sample", "labels": [{"name": "blue"}]}


def test_duplicate_replacements_are_rejected_before_application() -> None:
    source = {"label": "blue"}
    with pytest.raises(ValueError, match="unique JSON Pointer"):
        apply_payload_changes(
            source, (PayloadChange("/label", "red"), PayloadChange("/label", "green"))
        )
    assert source == {"label": "blue"}


@pytest.mark.parametrize("seed", [-1, RFC8785_SAFE_INTEGER_MAX + 1])
def test_target_selection_rejects_out_of_range_seeds(seed: int) -> None:
    with pytest.raises(ValueError, match="mutation seed must be between"):
        select_target(
            (), source_digest=_A, operator_id="inspection", operator_version="1.0.0", seed=seed
        )


@pytest.mark.parametrize("seed", [0, RFC8785_SAFE_INTEGER_MAX])
def test_target_selection_with_no_targets_is_not_a_mutation(seed: int) -> None:
    assert (
        select_target(
            (), source_digest=_A, operator_id="inspection", operator_version="1.0.0", seed=seed
        )
        is None
    )


def _never_invoke_evaluator(_suite: CompiledSuite, _subject: RunSet) -> EvaluationReport:
    raise AssertionError("historical metadata inspection must not invoke the evaluator")


def _binding() -> MutationEvaluatorBinding:
    return MutationEvaluatorBinding(
        evaluator=_never_invoke_evaluator,
        method_id="synthetic-inspection",
        implementation_version="0.6.6",
        implementation_digest=_A,
        evaluation_basis=EvidenceEvaluationBasis.deterministic,
        protocol_digest=None,
        population_id="synthetic-fixture",
        gate_profile_id="inspection-profile",
        gate_profile_digest=_B,
        waiver_set_digest=_C,
        evaluation_date="2026-07-20",
    )


@pytest.mark.parametrize(
    ("field", "value", "message", "exception"),
    [
        ("evaluator", None, "must be callable", TypeError),
        ("method_id", " ", "method_id must be a machine identifier", ValueError),
        ("implementation_version", "1.0.0a3.dev0", "implementation_version", ValueError),
        ("implementation_digest", "0" * 64, "implementation_digest", ValueError),
        ("evaluation_basis", "deterministic", "must be an enum", TypeError),
        ("protocol_digest", "0" * 64, "protocol_digest", ValueError),
        ("evaluation_basis", EvidenceEvaluationBasis.stochastic, "require a protocol", ValueError),
        (
            "evaluation_basis",
            EvidenceEvaluationBasis.human_reviewed,
            "require a protocol",
            ValueError,
        ),
        ("population_id", " ", "population_id", ValueError),
        ("gate_profile_id", " ", "gate_profile_id", ValueError),
        ("gate_profile_digest", "bad", "gate_profile_digest", ValueError),
        ("waiver_set_digest", "0" * 64, "waiver_set_digest", ValueError),
        ("evaluation_date", "2026-02-30", "evaluation_date", ValueError),
    ],
)
def test_evaluator_binding_checks_historical_identity(
    field: str, value: object, message: str, exception: type[Exception]
) -> None:
    with pytest.raises(exception, match=message):
        replace(_binding(), **{field: value})


def test_evaluator_binding_preserves_explicit_protocol_and_basis() -> None:
    binding = replace(
        _binding(), evaluation_basis=EvidenceEvaluationBasis.human_reviewed, protocol_digest=_C
    )
    assert binding.protocol_digest == _C
    assert binding.evaluation_basis is EvidenceEvaluationBasis.human_reviewed
    assert binding.evaluator is _never_invoke_evaluator


def test_run_observation_applicability_checks_exact_index_and_case_uniqueness() -> None:
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "run_record.json"
    run = AgentRunRecord.model_validate_json(fixture.read_text(encoding="utf-8"))
    subject = RunSet(
        runset_id="inspection-runset",
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        suite_id="inspection-suite",
        suite_version="1.0.0",
        suite_digest=_A,
        fixture_manifest_digest=_B,
        runs=(run,),
    )
    assert _target_observation_is_evaluable(subject, ("/runs/0/label",)) is True
    for paths in (("/runs",), ("/labels/0",), ("/runs/01",), ("/runs/other",), ("/runs/2",)):
        assert _target_observation_is_evaluable(subject, paths) is None
    assert _target_observation_is_evaluable(subject, ()) is False
    assert _target_observation_is_evaluable(subject, ("/runs/0/name", "/runs/1/name")) is False
    repeated = RunSet.model_validate(
        {
            **subject.model_dump(mode="json"),
            "runs": [
                run.model_dump(mode="json"),
                {**run.model_dump(mode="json"), "run_id": "repeat"},
            ],
        }
    )
    assert _target_observation_is_evaluable(repeated, ("/runs/0/label",)) is False


def _historical_result(
    state: MutationResultState,
    diagnostic: str | None,
    basis: EvidenceEvaluationBasis = EvidenceEvaluationBasis.deterministic,
) -> AssuranceMutationResult:
    # This is a local schema-validation fixture, never an assertion that any
    # operator ran. The explicit legacy evaluator identity is fixture data.
    descriptor = registered_operators()[0].descriptor
    limitations = ("Synthetic historical result used only for prerequisite projection.",)
    basis_limitation = _basis_sufficiency_limitation(basis)
    if basis_limitation is not None:
        limitations += (basis_limitation,)
    has_mutation = state is MutationResultState.survived
    return AssuranceMutationResult.build(
        source_digest=_A,
        mutated_digest=_B if has_mutation else None,
        operator_id=descriptor.operator_id,
        operator_version=descriptor.operator_version,
        operator_digest=descriptor.operator_digest,
        implementation_digest=descriptor.implementation_digest,
        expected_detection_contract_digest=descriptor.expected_detection_contract.contract_digest,
        expected_finding_target_digest=_C if has_mutation else None,
        evaluator_method_id="synthetic-historical-inspection",
        evaluator_implementation_digest=_C,
        evaluator_implementation_version="0.6.6",
        evaluator_evaluation_basis=basis,
        evaluator_protocol_digest=_B if basis_limitation is not None else None,
        evaluator_population_id="synthetic-fixture",
        gate_profile_id="inspection",
        gate_profile_digest=_A,
        waiver_set_digest=_B,
        evaluation_date="2026-07-20",
        seed=0,
        changed_paths=("/labels/0",) if has_mutation else (),
        observed_findings=(),
        matched_finding_ids=(),
        state=state,
        provenance=descriptor.provenance,
        independence_class=descriptor.independence_class,
        diagnostic_code=diagnostic,
        limitations=limitations,
    )


@pytest.mark.parametrize(
    ("state", "diagnostic", "expected"),
    [
        (MutationResultState.survived, None, ("satisfied",) * 4),
        (
            MutationResultState.invalid_subject,
            "invalid_source",
            ("unmet", "satisfied", "not_evaluated", "not_evaluated"),
        ),
        (
            MutationResultState.invalid_operator,
            "unknown_operator",
            ("not_evaluated", "unmet", "not_evaluated", "not_evaluated"),
        ),
        (
            MutationResultState.invalid_operator,
            "operator_output_noop",
            ("satisfied", "unmet", "satisfied", "not_evaluated"),
        ),
        (
            MutationResultState.invalid_operator,
            "invalid_operator",
            ("satisfied", "unmet", "not_evaluated", "not_evaluated"),
        ),
        (
            MutationResultState.inapplicable,
            "no_target",
            ("satisfied", "satisfied", "unmet", "not_evaluated"),
        ),
        (
            MutationResultState.execution_error,
            "catalog_integrity_error",
            ("not_evaluated", "unmet", "not_evaluated", "unmet"),
        ),
        (
            MutationResultState.execution_error,
            "candidate_evaluation_error",
            ("satisfied", "satisfied", "satisfied", "unmet"),
        ),
        (
            MutationResultState.execution_error,
            "source_evaluation_error",
            ("satisfied", "satisfied", "not_evaluated", "unmet"),
        ),
    ],
)
def test_prerequisite_projection_retains_non_evaluated_states(
    state: MutationResultState, diagnostic: str | None, expected: tuple[str, ...]
) -> None:
    checks = _prerequisite_checks(_historical_result(state, diagnostic))
    assert tuple(check.check_id for check in checks) == (
        "subject-valid",
        "operator-valid",
        "operator-applicable",
        "mutation-execution-completed",
    )
    assert tuple(check.state.value for check in checks) == expected
    for check in checks:
        assert check.reason_codes == (
            (ReasonCode.NOT_EVALUATED,) if check.state is PrerequisiteState.not_evaluated else ()
        )


@pytest.mark.parametrize(
    ("basis", "check_id", "limitation"),
    [
        (
            EvidenceEvaluationBasis.stochastic,
            STOCHASTIC_SUFFICIENCY_CHECK_ID,
            STOCHASTIC_SUFFICIENCY_LIMITATION,
        ),
        (
            EvidenceEvaluationBasis.human_reviewed,
            HUMAN_REVIEW_SUFFICIENCY_CHECK_ID,
            HUMAN_REVIEW_SUFFICIENCY_LIMITATION,
        ),
    ],
)
def test_non_deterministic_prerequisite_is_not_a_verdict(
    basis: EvidenceEvaluationBasis, check_id: str, limitation: str
) -> None:
    assert _basis_sufficiency_limitation(basis) == limitation
    for result_state, expected_state in (
        (MutationResultState.survived, PrerequisiteState.unmet),
        (MutationResultState.inapplicable, PrerequisiteState.not_evaluated),
    ):
        result = _historical_result(result_state, None, basis)
        check = _prerequisite_checks(result)[-1]
        assert limitation in result.limitations
        assert check.check_id == check_id
        assert check.state is expected_state
        assert check.reason_codes == (
            (ReasonCode.NOT_EVALUATED,) if expected_state is PrerequisiteState.not_evaluated else ()
        )


def test_core_catalog_rejects_empty_duplicate_and_nonstable_metadata() -> None:
    operators = registered_operators()
    with pytest.raises(ValueError, match="cannot be empty"):
        build_core_catalog(())
    with pytest.raises(ValueError, match="duplicate operator IDs"):
        build_core_catalog((*operators, operators[0]))
    with pytest.raises(ValueError, match="non-stable operator"):
        build_core_catalog((replace(operators[0], stable=False), *operators[1:]))


def test_catalog_filters_reject_unknown_duplicate_and_empty_intersections() -> None:
    operators = registered_operators()
    catalog = build_core_catalog(operators)
    first = operators[0]
    other = next(item for item in operators if item.invariant_family != first.invariant_family)
    first_id = first.descriptor.operator_id
    for field, values, message in (
        ("operator_ids", ("unknown-inspection",), "unknown mutation operator filter"),
        ("invariant_families", ("unknown-inspection",), "unknown invariant-family filter"),
        ("threat_ids", ("unknown-inspection",), "unknown threat-ID filter"),
        ("operator_ids", (first_id, first_id), "operator filters must be unique"),
    ):
        filters: dict[str, tuple[str, ...]] = {
            "operator_ids": (),
            "invariant_families": (),
            "threat_ids": (),
        }
        filters[field] = values
        with pytest.raises(ValueError, match=message):
            _select_operators(operators, catalog, **filters)
    with pytest.raises(ValueError, match="selected no operators"):
        _select_operators(
            operators,
            catalog,
            operator_ids=(first_id,),
            invariant_families=(other.invariant_family,),
            threat_ids=(),
        )
    assert _select_operators(
        operators,
        catalog,
        operator_ids=(first_id,),
        invariant_families=(first.invariant_family,),
        threat_ids=first.threat_source_references,
    ) == (first,)


@pytest.mark.parametrize("payload", [{"label": ("blue",)}, {"label": {1: "blue"}}, {"n": 1.25}])
def test_campaign_source_inspection_rejects_non_strict_json(payload: dict[str, object]) -> None:
    with pytest.raises(RuntimeError, match="source changed during isolated execution"):
        _require_unchanged_campaign_source(payload, expected_digest=_A)


def test_campaign_source_inspection_detects_digest_change() -> None:
    source = {"labels": ["blue"], "active": False, "count": 1, "note": None}
    digest = sha256_hexdigest(source)
    _require_unchanged_campaign_source(source, expected_digest=digest)
    with pytest.raises(RuntimeError, match="source changed during isolated execution"):
        _require_unchanged_campaign_source({**source, "count": 2}, expected_digest=digest)


def _component(component_id: str, path: str) -> dict[str, str]:
    return {"component_id": component_id, "relative_path": path, "sha256": _A}


@pytest.mark.parametrize(
    ("source", "message"),
    [
        (b"[]", "root is not an object"),
        (b"{}", "no authored introduction snapshot"),
        (b'{"inspection": []}', "no authored introduction snapshot"),
        (b'{"inspection": [1]}', "component is not an object"),
        (b'{"inspection": [{}]}', "invalid field set"),
        (
            b'{"inspection": [{"component_id": 1, "relative_path": "x", "sha256": "y"}]}',
            "fields must be strings",
        ),
        (b'{"inspection": [], "inspection": []}', "duplicate key"),
        (b"{", "snapshot is invalid"),
    ],
)
def test_introduction_snapshot_reader_rejects_malformed_source(source: bytes, message: str) -> None:
    with pytest.raises(CatalogIntegrityError, match=message):
        introduction_components_from_source("inspection", source)


def test_introduction_snapshot_reader_checks_order_and_bijective_component_identity() -> None:
    first = _component("sample.a", "agent_assure/sample_a.py")
    second = _component("sample.b", "agent_assure/sample_b.py")
    same_id = _component("sample.a", "agent_assure/sample_b.py")
    same_path = _component("sample.b", "agent_assure/sample_a.py")
    for components, message in (
        ([second, first], "canonically sorted"),
        ([first, first], "not unique"),
        ([first, same_id], "IDs are not unique"),
        ([first, same_path], "paths are not unique"),
    ):
        source = json.dumps({"inspection": components}).encode()
        with pytest.raises(CatalogIntegrityError, match=message):
            introduction_components_from_source("inspection", source)
    parsed = introduction_components_from_source(
        "inspection", json.dumps({"inspection": [first, second]}).encode()
    )
    assert [component.model_dump(mode="json") for component in parsed] == [first, second]
