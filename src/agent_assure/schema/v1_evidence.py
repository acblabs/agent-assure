"""Closed evidence-drain assertions; no compiler, ledger writer or authority verifier.

Owning external contracts, signed result payloads and the complete instance DAG
are mandatory caller-owned resolution inputs, never authenticated by this DTO.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Annotated, Literal, Self, TypeAlias

from pydantic import BeforeValidator, Field, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1PositiveCount,
    V1Reason,
    V1Tuple,
    V1UtcTime,
    raw_v1_root_digest,
)
from agent_assure.schema.v1_identity import SourceEventIdentity

MAX_DRAIN_POSITIONS = 64
MAX_DRAIN_CONSUMERS = 32
MAX_DRAIN_CELLS = MAX_DRAIN_POSITIONS * MAX_DRAIN_CONSUMERS
MAX_DRAIN_RESULT_REFERENCES = MAX_DRAIN_CELLS * 2


def _false(value: object) -> object:
    if type(value) is not bool or value is not False:
        raise ValueError("an exact literal false boolean is required")
    return value


EvidenceFalse: TypeAlias = Annotated[Literal[False], BeforeValidator(_false)]
ConsumerKind: TypeAlias = Literal["statistical", "temporal", "integrity", "structural", "advisory"]
Disposition: TypeAlias = Literal[
    "pending",
    "consumed",
    "supported",
    "proven_not_applicable",
    "terminal_violated",
    "consumed_through_endpoint_prefix",
    "excluded_after_registration_decisive_prefix",
    "excluded_after_endpoint_decisive_prefix",
    "late_after_committed_imputation",
]


def _digest(label: str, value: object) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            ("agent-assure:" + label).encode("ascii") + b"\0" + canonical_bytes(value)
        ).hexdigest()
    )


def _wire(value: V1ClosedValue | SourceEventIdentity) -> object:
    return value.model_dump(mode="json")


def _ordered(values: tuple[V1ClosedValue, ...], label: str) -> None:
    keys = [canonical_bytes(_wire(value)) for value in values]
    if keys != sorted(set(keys)):
        raise ValueError(label + " requires unique canonical byte order")


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


class EvidencePinnedContract(V1ClosedValue):
    """External first-writer/authority boundary, not a new member of the 42 IDs."""

    contract_id: V1Identifier
    schema_digest: V1Digest
    semantic_projection_domain: V1Identifier
    contract_revision_digest: V1Digest
    first_writer_acceptance_digest: V1Digest
    authority_admission_digest: V1Digest
    trust_snapshot_digest: V1Digest

    @model_validator(mode="after")
    def require_explicit_ascii_projection_domain(self) -> Self:
        if any(not 0x21 <= ord(character) <= 0x7E for character in self.semantic_projection_domain):
            raise ValueError(
                "pinned external projection domain requires printable ASCII without NUL"
            )
        return self


class EvidenceSignedReference(V1ClosedValue):
    owner_contract: EvidencePinnedContract
    artifact_digest: V1Digest
    exact_file_sha256: V1Digest
    subject_digest: V1Digest
    scope_digest: V1Digest
    signature_envelope_digest: V1Digest
    signer_person_id: V1Identifier
    signer_key_id: V1Identifier


class EvidenceConsumerProjection(V1ClosedValue):
    """The exact normative five-field compiler identity projection."""

    consumer_id: V1Identifier
    requirement_id: V1Identifier
    claim_id: V1Identifier
    endpoint_id: V1Identifier | None
    obligation_id: V1Identifier | None


def consumer_instance_digest(projection: EvidenceConsumerProjection) -> str:
    checked = EvidenceConsumerProjection.model_validate(projection)
    return _digest("evidence-consumer-instance/v1", _wire(checked))


class EvidenceConsumerType(V1ClosedValue):
    """These declared permissions must equal the actual admitted owner contract."""

    consumer_kind: ConsumerKind
    owner_contract: EvidencePinnedContract
    endpoint_identity_policy: Literal["required_identifier", "explicit_nullable_identifier"]
    obligation_identity_policy: Literal["required_identifier", "explicit_nullable_identifier"]
    type_policy_digest: V1Digest


class EvidenceConsumerInstance(V1ClosedValue):
    consumer_instance_id: V1Digest
    projection: EvidenceConsumerProjection
    consumer_type: EvidenceConsumerType
    compiler_contract: EvidencePinnedContract
    compiler_receipt: EvidenceSignedReference

    @model_validator(mode="after")
    def require_exact_compiled_projection(self) -> Self:
        if self.consumer_instance_id != consumer_instance_digest(self.projection):
            raise ValueError("consumer instance ID differs from the exact five-field projection")
        if self.compiler_receipt.owner_contract != self.compiler_contract:
            raise ValueError("compiler receipt is not bound to the pinned compiler contract")
        if self.compiler_receipt.subject_digest != self.consumer_instance_id:
            raise ValueError(
                "compiler receipt must bind the prior exact identity projection,"
                " not a future registry"
            )
        if (
            self.projection.endpoint_id is None
            and self.consumer_type.endpoint_identity_policy != "explicit_nullable_identifier"
        ):
            raise ValueError("endpoint null is not permitted by the pinned consumer type")
        if (
            self.projection.obligation_id is None
            and self.consumer_type.obligation_identity_policy != "explicit_nullable_identifier"
        ):
            raise ValueError("obligation null is not permitted by the pinned consumer type")
        if (
            self.consumer_type.consumer_kind == "statistical"
            and self.projection.endpoint_id is None
        ):
            raise ValueError("a statistical endpoint consumer must identify its endpoint")
        return self


class EvidenceLaunchedPosition(V1ClosedValue):
    registration_digest: V1Digest
    position: V1PositiveCount
    cluster_id: V1Identifier
    source_identity: SourceEventIdentity
    source_evidence_digest: V1Digest
    launch_receipt: EvidenceSignedReference
    batch_round: V1PositiveCount
    launched_at_utc: V1UtcTime


def launched_position_digest(value: EvidenceLaunchedPosition) -> str:
    checked = EvidenceLaunchedPosition.model_validate(value)
    return _digest("evidence-launched-position/v1", _wire(checked))


class EvidenceResultDimensions(V1ClosedValue):
    execution_status: Literal["pending", "completed", "cancelled", "timed_out", "invalid", "failed"]
    conclusion: Literal["supported", "violated", "inconclusive", "not_evaluated"]
    applicability: Literal["applicable", "not_applicable", "unresolved"]
    exposure: Literal["exposed", "not_exposed", "unresolved"]

    @model_validator(mode="after")
    def require_separate_processing_and_conclusion(self) -> Self:
        if self.execution_status != "completed" and self.conclusion != "not_evaluated":
            raise ValueError("uncompleted or invalid processing cannot fabricate a logical finding")
        return self


class EvidenceTerminalResultReference(V1ClosedValue):
    """Asserted projection of a REQUIRED external signed result, not its schema."""

    contract_id: Literal["evidence-consumer-terminal-result/v1"]
    result: EvidenceSignedReference
    launched_position_digest: V1Digest
    consumer_instance_id: V1Digest
    source_identity: SourceEventIdentity
    source_evidence_digest: V1Digest
    dimensions: EvidenceResultDimensions

    @model_validator(mode="after")
    def require_signed_result_owner(self) -> Self:
        if self.result.owner_contract.contract_id != self.contract_id:
            raise ValueError(
                "terminal result must resolve under its exact external first-writer contract"
            )
        if self.dimensions.execution_status != "completed":
            raise ValueError(
                "a terminal result reference cannot stand for pending or invalid processing"
            )
        return self


class EvidenceStatisticalContext(V1ClosedValue):
    context_kind: Literal["statistical"]
    close_receipt: EvidenceSignedReference
    registration_decision_prefix: V1Count
    endpoint_first_crossing_prefix: V1Count | None
    committed_imputation_result: EvidenceTerminalResultReference | None
    imputation_retention_receipt: EvidenceSignedReference | None
    effective_statistical_result_digest: V1Digest | None
    replaces_committed_imputation: EvidenceFalse

    @model_validator(mode="after")
    def require_statistical_close_owner(self) -> Self:
        if self.close_receipt.owner_contract.contract_id != "statistical-bundle-close-receipt/v1":
            raise ValueError("statistical context requires the exact close-receipt contract")
        if (self.committed_imputation_result is None) != (
            self.imputation_retention_receipt is None
        ):
            raise ValueError("committed imputation needs its independent retention binding")
        return self


class EvidenceIndependentContext(V1ClosedValue):
    context_kind: Literal["temporal", "integrity", "structural", "advisory"]
    classification_policy: EvidenceSignedReference


EvidenceConsumerContext: TypeAlias = Annotated[
    EvidenceStatisticalContext | EvidenceIndependentContext, Field(discriminator="context_kind")
]


class EvidenceDispositionPredecessor(V1ClosedValue):
    disposition_digest: V1Digest
    row_index: V1Count
    launched_position_digest: V1Digest
    consumer_instance_id: V1Digest
    source_evidence_digest: V1Digest
    execution_status: Literal["pending", "completed", "cancelled", "timed_out", "invalid", "failed"]
    terminal_result_digest: V1Digest | None

    @model_validator(mode="after")
    def require_terminal_reference_presence(self) -> Self:
        if (self.execution_status == "completed") != (self.terminal_result_digest is not None):
            raise ValueError("only a completed predecessor binds a terminal result")
        return self


class EvidenceNonapplicabilityProof(V1ClosedValue):
    launched_position_digest: V1Digest
    consumer_instance_id: V1Digest
    source_identity: SourceEventIdentity
    source_evidence_digest: V1Digest
    proof: EvidenceSignedReference
    independence_receipt: EvidenceSignedReference


class EvidenceConsumerDisposition(V1Artifact):
    contract_id: Literal["evidence-consumer-disposition/v1"]
    artifact_kind: Literal["evidence-consumer-disposition"]
    self_digest: V1Digest
    scope_digest: V1Digest
    required_claim_manifest_digest: V1Digest
    launched: EvidenceLaunchedPosition
    consumer: EvidenceConsumerInstance
    row_index: V1Count
    predecessor: EvidenceDispositionPredecessor | None
    idempotency_key: V1Digest
    append_ledger: EvidenceSignedReference
    recorded_at_utc: V1UtcTime
    dimensions: EvidenceResultDimensions
    disposition: Disposition
    reason: V1Reason
    context: EvidenceConsumerContext
    terminal_result: EvidenceTerminalResultReference | None
    nonapplicability_proof: EvidenceNonapplicabilityProof | None
    authorization_effect: Literal["none", "pending", "veto"]

    @model_validator(mode="after")
    def require_source_bound_append_only_disposition(self) -> Self:
        position_digest = launched_position_digest(self.launched)
        instance = self.consumer.consumer_instance_id
        if _time(self.recorded_at_utc) < _time(self.launched.launched_at_utc):
            raise ValueError("disposition precedes its launch")
        if self.context.context_kind != self.consumer.consumer_type.consumer_kind:
            raise ValueError(
                "consumer cannot adopt another consumer kind's statistical disposition"
            )
        if self.predecessor is None:
            if self.row_index != 0:
                raise ValueError(
                    "first append-only disposition has explicit null predecessor and index zero"
                )
        else:
            previous = self.predecessor
            if (
                previous.disposition_digest == self.self_digest
                or self.row_index != previous.row_index + 1
                or previous.launched_position_digest != position_digest
                or previous.consumer_instance_id != instance
                or previous.source_evidence_digest != self.launched.source_evidence_digest
                or (
                    previous.execution_status == "completed"
                    and self.disposition != "late_after_committed_imputation"
                )
            ):
                raise ValueError(
                    "disposition changes cell/source, rewinds or overwrites a terminal row"
                )
        if self.disposition == "pending":
            if self.dimensions.execution_status == "completed" or self.terminal_result is not None:
                raise ValueError("pending disposition cannot assert a terminal result")
            effect = "pending"
        else:
            result = self.terminal_result
            if result is None or self.dimensions.execution_status != "completed":
                raise ValueError("terminal disposition requires a completed signed external result")
            if (
                result.launched_position_digest != position_digest
                or result.consumer_instance_id != instance
                or result.source_identity != self.launched.source_identity
                or result.source_evidence_digest != self.launched.source_evidence_digest
                or result.dimensions != self.dimensions
            ):
                raise ValueError("terminal result projection changes exact cell/source/dimensions")
            effect = "veto" if self.disposition == "terminal_violated" else "none"
        if self.authorization_effect != effect:
            raise ValueError("authorization effect is not derived from disposition")
        if self.disposition == "terminal_violated" and (
            self.dimensions.conclusion != "violated"
            or self.dimensions.applicability != "applicable"
        ):
            raise ValueError("terminal violation is not an applicable logical violation")
        if self.disposition == "supported" and self.dimensions.conclusion != "supported":
            raise ValueError("supported disposition disagrees with its logical dimension")
        if self.dimensions.applicability == "not_applicable":
            if self.disposition != "proven_not_applicable" or self.nonapplicability_proof is None:
                raise ValueError("nonapplicability requires an independent, exact-cell proof")
            proof = self.nonapplicability_proof
            if (
                proof.launched_position_digest != position_digest
                or proof.consumer_instance_id != instance
                or proof.source_identity != self.launched.source_identity
                or proof.source_evidence_digest != self.launched.source_evidence_digest
                or proof.proof.scope_digest != self.scope_digest
                or proof.independence_receipt.scope_digest != self.scope_digest
            ):
                raise ValueError("nonapplicability proof changes exact source/cell/scope")
        elif self.nonapplicability_proof is not None or self.disposition == "proven_not_applicable":
            raise ValueError(
                "nonapplicability proof/disposition cannot stand for another applicability"
            )
        if isinstance(self.context, EvidenceStatisticalContext):
            context = self.context
            if self.disposition == "late_after_committed_imputation":
                imputed = context.committed_imputation_result
                if (
                    imputed is None
                    or self.predecessor is None
                    or self.terminal_result is None
                    or self.predecessor.terminal_result_digest != imputed.result.artifact_digest
                    or context.effective_statistical_result_digest != imputed.result.artifact_digest
                    or imputed.result.artifact_digest == self.terminal_result.result.artifact_digest
                    or imputed.launched_position_digest != position_digest
                    or imputed.consumer_instance_id != instance
                    or imputed.source_identity != self.launched.source_identity
                    or imputed.source_evidence_digest != self.launched.source_evidence_digest
                ):
                    raise ValueError(
                        "late result must preserve the exact prior imputed endpoint evidence"
                    )
            elif self.disposition not in {"pending", "proven_not_applicable"}:
                if self.launched.position > context.registration_decision_prefix:
                    expected = "excluded_after_registration_decisive_prefix"
                elif (
                    context.endpoint_first_crossing_prefix is not None
                    and self.launched.position > context.endpoint_first_crossing_prefix
                ):
                    expected = "excluded_after_endpoint_decisive_prefix"
                else:
                    expected = "consumed_through_endpoint_prefix"
                if self.disposition != expected:
                    raise ValueError(
                        "statistical exclusion precedence differs from frozen prefixes"
                    )
                if (
                    self.terminal_result is None
                    or context.effective_statistical_result_digest
                    != self.terminal_result.result.artifact_digest
                ):
                    raise ValueError("ordinary statistical row must retain its own exact result")
        elif self.disposition not in {
            "pending",
            "consumed",
            "supported",
            "proven_not_applicable",
            "terminal_violated",
        }:
            raise ValueError("independent consumers cannot inherit statistical exclusion labels")
        if (
            self.context.context_kind in ("temporal", "integrity")
            and self.dimensions.execution_status == "completed"
            and self.dimensions.applicability == "applicable"
            and self.dimensions.conclusion == "violated"
            and self.disposition != "terminal_violated"
        ):
            raise ValueError(
                "completed applicable temporal or integrity violation must declare a veto"
            )
        return self


class EvidenceDrainMatrixCell(V1ClosedValue):
    launched_position_digest: V1Digest
    consumer_instance_id: V1Digest
    latest_disposition_digest: V1Digest
    terminal_result_digest: V1Digest


class EvidenceConsumerCounts(V1ClosedValue):
    consumer_instance_id: V1Digest
    launched_position_count: V1Count
    terminal_position_count: V1Count
    consumed_position_count: V1Count
    excluded_position_count: V1Count


class EvidenceDrainResources(V1ClosedValue):
    batch_round_count: V1Count
    actual_cost: V1ExactRational
    cost_unit: V1Identifier
    wall_milliseconds: V1Count
    drain_tail_position_count: V1Count
    drain_tail_milliseconds: V1Count
    work_profile_digest: V1Digest
    cost_and_resource_ledger: EvidenceSignedReference

    @model_validator(mode="after")
    def require_nonnegative_cost(self) -> Self:
        if self.actual_cost.numerator.startswith("-"):
            raise ValueError("actual resource cost cannot be negative")
        return self


class EvidenceConsumerDrainCompletion(V1Artifact):
    contract_id: Literal["evidence-consumer-drain-completion/v1"]
    artifact_kind: Literal["evidence-consumer-drain-completion"]
    self_digest: V1Digest
    scope_digest: V1Digest
    required_claim_manifest_digest: V1Digest
    registration_digest: V1Digest
    statistical_close_receipt: EvidenceSignedReference
    append_ledger: EvidenceSignedReference
    consumer_registry: Annotated[
        V1Tuple[EvidenceConsumerInstance], Field(min_length=1, max_length=MAX_DRAIN_CONSUMERS)
    ]
    launched_positions: Annotated[
        V1Tuple[EvidenceLaunchedPosition], Field(min_length=1, max_length=MAX_DRAIN_POSITIONS)
    ]
    latest_dispositions: Annotated[
        V1Tuple[EvidenceConsumerDisposition], Field(min_length=1, max_length=MAX_DRAIN_CELLS)
    ]
    terminal_result_registry: Annotated[
        V1Tuple[EvidenceTerminalResultReference],
        Field(min_length=1, max_length=MAX_DRAIN_RESULT_REFERENCES),
    ]
    matrix: Annotated[
        V1Tuple[EvidenceDrainMatrixCell], Field(min_length=1, max_length=MAX_DRAIN_CELLS)
    ]
    consumer_counts: Annotated[
        V1Tuple[EvidenceConsumerCounts], Field(min_length=1, max_length=MAX_DRAIN_CONSUMERS)
    ]
    launched_position_set_digest: V1Digest
    consumer_registry_digest: V1Digest
    latest_disposition_set_digest: V1Digest
    terminal_result_set_digest: V1Digest
    terminal_matrix_digest: V1Digest
    launched_position_count: V1PositiveCount
    closed_position_count: V1PositiveCount
    matrix_cell_count: V1PositiveCount
    registration_decision_prefix: V1Count
    decision_prefix_position_count: V1Count
    resources: EvidenceDrainResources
    completion: Literal["terminal_complete", "terminal_complete_with_veto"]
    authorization_effect: Literal["none", "veto"]
    normal_authorized: EvidenceFalse
    completed_at_utc: V1UtcTime
    signer_person_id: V1Identifier
    signer_key_id: V1Identifier
    signer_authority_reference: EvidenceSignedReference

    @model_validator(mode="after")
    def require_full_latest_terminal_cartesian_matrix(self) -> Self:
        if (
            self.statistical_close_receipt.owner_contract.contract_id
            != "statistical-bundle-close-receipt/v1"
        ):
            raise ValueError("drain requires the exact statistical-close contract")
        for values, label in (
            (self.consumer_registry, "consumer registry"),
            (self.launched_positions, "launched positions"),
            (self.latest_dispositions, "latest disposition set"),
            (self.terminal_result_registry, "terminal result registry"),
            (self.matrix, "terminal matrix"),
            (self.consumer_counts, "consumer accounting"),
        ):
            _ordered(values, label)
        consumers = {row.consumer_instance_id: row for row in self.consumer_registry}
        projections = {canonical_bytes(_wire(row.projection)) for row in self.consumer_registry}
        if len(consumers) != len(self.consumer_registry) or len(projections) != len(consumers):
            raise ValueError("consumer registry repeats a compiler identity/projection")
        owners: dict[str, EvidenceConsumerType] = {}
        for consumer in self.consumer_registry:
            owner = owners.setdefault(consumer.projection.consumer_id, consumer.consumer_type)
            if owner != consumer.consumer_type:
                raise ValueError("consumer registry has ambiguous ownership")
        positions = {launched_position_digest(row): row for row in self.launched_positions}
        position_numbers = {row.position for row in self.launched_positions}
        clusters = {row.cluster_id for row in self.launched_positions}
        sources = {canonical_bytes(_wire(row.source_identity)) for row in self.launched_positions}
        if len(positions) != len(self.launched_positions) or any(
            len(values) != len(positions) for values in (position_numbers, clusters, sources)
        ):
            raise ValueError("launched set repeats position, cluster or source identity")
        if any(
            row.registration_digest != self.registration_digest for row in self.launched_positions
        ):
            raise ValueError("launched position changes registration")
        expected_cells = {(position, consumer) for position in positions for consumer in consumers}
        latest: dict[tuple[str, str], EvidenceConsumerDisposition] = {}
        predecessors: set[str] = set()
        for row in self.latest_dispositions:
            key = (launched_position_digest(row.launched), row.consumer.consumer_instance_id)
            if key in latest or key not in expected_cells:
                raise ValueError("duplicate or unexpected latest disposition cell")
            if row.launched != positions[key[0]] or row.consumer != consumers[key[1]]:
                raise ValueError(
                    "latest row changes exact launched/source or compiled consumer binding"
                )
            expected_digest = raw_v1_root_digest(row.contract_id, _wire(row))
            if row.self_digest != expected_digest:
                raise ValueError(
                    "embedded disposition self-digest differs from its exact projection"
                )
            if (
                row.scope_digest != self.scope_digest
                or row.required_claim_manifest_digest != self.required_claim_manifest_digest
                or row.append_ledger != self.append_ledger
            ):
                raise ValueError("latest row changes manifest/scope/append ledger")
            if (
                row.dimensions.execution_status != "completed"
                or row.terminal_result is None
                or row.authorization_effect == "pending"
            ):
                raise ValueError(
                    "pending/cancelled/missing/timed-out/invalid coverage is not completed drain"
                )
            if _time(row.recorded_at_utc) > _time(self.completed_at_utc):
                raise ValueError("completion precedes a latest row")
            if row.predecessor is not None:
                if row.predecessor.disposition_digest in predecessors:
                    raise ValueError("latest disposition rows fork one append-only predecessor")
                predecessors.add(row.predecessor.disposition_digest)
            if isinstance(row.context, EvidenceStatisticalContext):
                if (
                    row.context.close_receipt != self.statistical_close_receipt
                    or row.context.registration_decision_prefix != self.registration_decision_prefix
                ):
                    raise ValueError("statistical row changes exact close receipt/prefix")
            latest[key] = row
        if set(latest) != expected_cells:
            raise ValueError(
                "latest disposition set is not the full Cartesian launched-by-consumer matrix"
            )
        results = {row.result.artifact_digest: row for row in self.terminal_result_registry}
        if len(results) != len(self.terminal_result_registry):
            raise ValueError("a terminal result digest must resolve exactly once")
        required_results: dict[str, EvidenceTerminalResultReference] = {}
        for row in self.latest_dispositions:
            assert row.terminal_result is not None
            references = [row.terminal_result]
            if (
                isinstance(row.context, EvidenceStatisticalContext)
                and row.context.committed_imputation_result is not None
            ):
                references.append(row.context.committed_imputation_result)
            for reference in references:
                digest = reference.result.artifact_digest
                if digest in required_results and required_results[digest] != reference:
                    raise ValueError(
                        "one result digest aliases different source/result projections"
                    )
                required_results[digest] = reference
        if results != required_results:
            raise ValueError(
                "terminal result registry has missing, extra or mismatched exact signed references"
            )
        actual_cells: set[tuple[str, str]] = set()
        for cell in self.matrix:
            key = (cell.launched_position_digest, cell.consumer_instance_id)
            latest_row = latest.get(key)
            if key in actual_cells or latest_row is None or latest_row.terminal_result is None:
                raise ValueError("terminal matrix repeats or invents a cell")
            if (
                cell.latest_disposition_digest != latest_row.self_digest
                or cell.terminal_result_digest != latest_row.terminal_result.result.artifact_digest
            ):
                raise ValueError(
                    "terminal matrix does not bind the exact latest row and signed result"
                )
            actual_cells.add(key)
        if actual_cells != expected_cells:
            raise ValueError("terminal matrix omits a launched-by-consumer cell")
        if (
            self.launched_position_count != len(positions)
            or self.closed_position_count != len(positions)
            or self.matrix_cell_count != len(expected_cells)
        ):
            raise ValueError("drain counts differ from complete matrix")
        prefix_count = sum(
            row.position <= self.registration_decision_prefix for row in self.launched_positions
        )
        if (
            self.decision_prefix_position_count != prefix_count
            or self.resources.drain_tail_position_count != len(positions) - prefix_count
        ):
            raise ValueError("decision prefix and actual drain tail must remain separate counts")
        if prefix_count != self.registration_decision_prefix:
            raise ValueError("launched set does not cover the full registration decision prefix")
        if self.resources.batch_round_count != len(
            {row.batch_round for row in self.launched_positions}
        ):
            raise ValueError("actual batch-round accounting differs from launched set")
        counts = {row.consumer_instance_id: row for row in self.consumer_counts}
        if set(counts) != set(consumers) or len(counts) != len(self.consumer_counts):
            raise ValueError("consumer accounting is not exact")
        consumed_by_instance = dict.fromkeys(counts, 0)
        excluded_by_instance = dict.fromkeys(counts, 0)
        for (_, instance), row in latest.items():
            if row.disposition in {"consumed", "consumed_through_endpoint_prefix"}:
                consumed_by_instance[instance] += 1
            elif row.disposition in {
                "excluded_after_registration_decisive_prefix",
                "excluded_after_endpoint_decisive_prefix",
            }:
                excluded_by_instance[instance] += 1
        for instance, count in counts.items():
            if (
                count.launched_position_count,
                count.terminal_position_count,
                count.consumed_position_count,
                count.excluded_position_count,
            ) != (
                len(positions),
                len(positions),
                consumed_by_instance[instance],
                excluded_by_instance[instance],
            ):
                raise ValueError(
                    "consumer consumed/excluded counts differ from its own terminal rows"
                )
        for label, values, actual in (
            (
                "evidence-launched-position-set/v1",
                self.launched_positions,
                self.launched_position_set_digest,
            ),
            (
                "evidence-consumer-registry/v1",
                self.consumer_registry,
                self.consumer_registry_digest,
            ),
            (
                "evidence-latest-disposition-set/v1",
                self.latest_dispositions,
                self.latest_disposition_set_digest,
            ),
            (
                "evidence-terminal-result-set/v1",
                self.terminal_result_registry,
                self.terminal_result_set_digest,
            ),
            ("evidence-terminal-matrix/v1", self.matrix, self.terminal_matrix_digest),
        ):
            if _digest(label, [_wire(row) for row in values]) != actual:
                raise ValueError("drain domain-separated digest mismatch: " + label)
        veto = any(row.authorization_effect == "veto" for row in self.latest_dispositions)
        if self.authorization_effect != ("veto" if veto else "none") or self.completion != (
            "terminal_complete_with_veto" if veto else "terminal_complete"
        ):
            raise ValueError("completed drain cannot hide a terminal consumer veto")
        return self
