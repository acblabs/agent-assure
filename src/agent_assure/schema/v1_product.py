"""Closed D wire proposal; no controller, evaluator, writer or authority behavior."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Annotated, Literal, TypeAlias

from pydantic import BeforeValidator, Field, model_validator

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

ProductGatePurpose: TypeAlias = Literal["pilot_start", "ga_ship", "optional_train_start"]
ProductControllerState: TypeAlias = Literal["OPEN", "CONSUMED", "ABORTED"]


def _required_true(value: object) -> object:
    if type(value) is not bool or not value:
        raise ValueError("required true field rejects integer and false substitutes")
    return value


ProductRequiredTrue: TypeAlias = Annotated[Literal[True], BeforeValidator(_required_true)]

ProductOverallResult: TypeAlias = Literal[
    "SATISFIED", "INSUFFICIENT_EXPOSURE", "INSUFFICIENT_EVIDENCE", "THRESHOLD_MISS", "INVALID"
]


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _unique_ordered(values: tuple[str, ...], *, label: str) -> None:
    if values != tuple(sorted(set(values), key=lambda value: value.encode("utf-8"))):
        raise ValueError(label + " must be unique and UTF-8 canonically ordered")


def _elapsed_microseconds(start: str, cutoff: str) -> int:
    delta = _instant(cutoff) - _instant(start)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


class ProductTarget(V1ClosedValue):
    target_sprint: V1Identifier
    target_train: V1Identifier


class ProductSequenceKey(V1ClosedValue):
    gate_purpose: ProductGatePurpose
    decision_subject_digest: V1Digest
    target_sprint: V1Identifier
    target_train: V1Identifier


class ProductArtifactBinding(V1ClosedValue):
    """Typed expected immutable dependency; actual resolution remains a D/TRUST gate."""

    contract_id: Literal[
        "product-threshold-definition/v1",
        "product-evidence-snapshot/v1",
        "product-exposure-floor-evaluation/v1",
        "optional-train-start-threshold-evaluation/v1",
        "product-gate-record/v1",
        "product-gate-generation/v1",
        "product-gate-series-controller/v1",
        "product-gate-sequence-head/v1",
        "product-gate-trusted-time-order/v1",
        "product-gate-producer-consumer-binding/v1",
        "assurance-release-head/v1",
        "assurance-head-commit-proof/v1",
        "release-candidate-manifest/v1",
        "qualification-bundle/v1",
        "pilot-bundle/v1",
        "preview-publication/v1",
    ]
    artifact_digest: V1Digest
    schema_digest: V1Digest
    projection_digest: V1Digest
    exact_source_sha256: V1Digest
    subject_digest: V1Digest
    scope_digest: V1Digest


class ProductTimeOrderDefinitionBinding(V1ClosedValue):
    contract_id: Literal["product-gate-trusted-time-order/v1"]
    contract_definition_digest: V1Digest
    schema_digest: V1Digest
    projection_digest: V1Digest
    clock_format: Literal["RFC3339_UTC"]
    authority_policy_digest: V1Digest
    exact_source_sha256: V1Digest


class ProductEvidenceBinding(V1ClosedValue):
    """Closed supporting evidence identity, never a producer verified=true assertion."""

    evidence_kind: Literal[
        "consent",
        "reconstruction",
        "trusted_time",
        "signature",
        "acceptance",
        "source_ledger",
        "source_metric",
        "assumption",
        "policy",
        "atomic_commit",
        "readback",
        "incident",
        "rehearsal",
        "threshold_signature",
        "observation_bundle",
    ]
    evidence_digest: V1Digest
    exact_source_sha256: V1Digest
    schema_digest: V1Digest
    subject_digest: V1Digest
    scope_digest: V1Digest
    issuer_id: V1Identifier
    issuer_role: V1Identifier
    trust_snapshot_digest: V1Digest
    signature_envelope_digest: V1Digest


class ProductDetachedSignatureBinding(V1ClosedValue):
    signature_envelope_field: Literal["signature_envelope"]
    signature_profile: Literal["signature-envelope/v1"]
    authority_domain: Literal[
        "observation",
        "approval",
        "candidate",
        "qualification",
        "pilot",
        "channel",
        "aggregate_approval",
        "release_head",
    ]


class ProductSigningAuthority(V1ClosedValue):
    """Declared signer policy coordinates; authenticity is resolved independently."""

    issuer_id: V1Identifier
    issuer_role: V1Identifier
    competence_scope: V1Identifier
    authority_profile: V1Identifier
    roster_digest: V1Digest
    trust_snapshot_digest: V1Digest
    detached_signature: ProductDetachedSignatureBinding


class ProductAuthority(ProductSigningAuthority):
    issuer_role: Literal["release_policy_owner"]
    competence_scope: Literal["product_go_no_go"]
    authority_profile: Literal["product-go-no-go-authority/v1"]


class ProductIssueExpiry(V1ClosedValue):
    issued_at: V1UtcTime
    expires_at: V1UtcTime

    @model_validator(mode="after")
    def _ordered(self) -> ProductIssueExpiry:
        if _instant(self.issued_at) >= _instant(self.expires_at):
            raise ValueError("product issue must precede expiry")
        return self


class ProductPublishedBasis(V1ClosedValue):
    basis_assurance_head: ProductArtifactBinding
    external_commit_proof: ProductArtifactBinding
    trusted_commit_or_readback_at: V1UtcTime
    trusted_time_evidence: ProductEvidenceBinding

    @model_validator(mode="after")
    def _kinds(self) -> ProductPublishedBasis:
        if self.basis_assurance_head.contract_id != "assurance-release-head/v1":
            raise ValueError("published basis needs the exact predecessor assurance head")
        if self.external_commit_proof.contract_id != "assurance-head-commit-proof/v1":
            raise ValueError("published basis needs external post-CAS proof")
        return self


class ProductMinimumWindowPolicy(V1ClosedValue):
    policy_id: V1Identifier
    definition_digest: V1Digest
    floor_seconds: V1Count


class ProductMetricDefinition(V1ClosedValue):
    metric_id: V1Identifier
    metric_definition_digest: V1Digest
    numerator_definition_digest: V1Digest
    denominator_definition_digest: V1Digest
    unit_id: V1Identifier
    required_segment_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=256)]
    eligibility_policy_digest: V1Digest
    censoring_policy_digest: V1Digest

    @model_validator(mode="after")
    def _segments(self) -> ProductMetricDefinition:
        _unique_ordered(self.required_segment_ids, label="metric segments")
        return self


class ProductHardThreshold(V1ClosedValue):
    criterion_id: V1Identifier
    metric: ProductMetricDefinition
    comparison: Literal["at_least", "at_most", "strictly_greater", "strictly_less", "equal"]
    threshold: V1ExactRational
    required: ProductRequiredTrue


class ProductRationalEnclosure(V1ClosedValue):
    lower: V1ExactRational
    upper: V1ExactRational
    certificate_digest: V1Digest
    method_id: V1Identifier
    method_version: V1Identifier
    arithmetic_profile_digest: V1Digest
    precision_bits: V1PositiveCount
    rounding_policy_id: V1Identifier
    source_subject_digest: V1Digest

    @model_validator(mode="after")
    def _ordered_bounds(self) -> ProductRationalEnclosure:
        if int(self.lower.numerator) * int(self.upper.denominator) > int(
            self.upper.numerator
        ) * int(self.lower.denominator):
            raise ValueError("numeric enclosure lower bound exceeds upper bound")
        return self


class ProductCriterionResult(V1ClosedValue):
    criterion_id: V1Identifier
    metric_definition_digest: V1Digest
    numerator: V1Count
    denominator: V1Count
    exact_value: V1ExactRational | None
    result_assurance: Literal["exact", "certified_enclosure", "diagnostic"]
    certified_enclosure: ProductRationalEnclosure | None
    arithmetic_profile_digest: V1Digest
    result: ProductOverallResult
    reasons: Annotated[V1Tuple[V1Reason], Field(min_length=0, max_length=64)]
    source_ledger_digest: V1Digest

    @model_validator(mode="after")
    def _availability(self) -> ProductCriterionResult:
        if self.denominator == 0 and (self.exact_value is not None or self.result == "SATISFIED"):
            raise ValueError("zero denominator cannot assert a passing or available rate")
        if (
            self.exact_value is not None
            and self.denominator > 0
            and (
                int(self.exact_value.numerator) * self.denominator
                != self.numerator * int(self.exact_value.denominator)
            )
        ):
            raise ValueError("exact metric value disagrees with its declared numerator/denominator")
        if self.certified_enclosure is not None and self.denominator > 0:
            lower, upper = self.certified_enclosure.lower, self.certified_enclosure.upper
            if int(lower.numerator) * self.denominator > self.numerator * int(
                lower.denominator
            ) or int(upper.numerator) * self.denominator < self.numerator * int(upper.denominator):
                raise ValueError("certified enclosure excludes the declared numerator/denominator")
        if self.result_assurance == "exact" and self.certified_enclosure is not None:
            raise ValueError("exact result cannot carry an alternative enclosure assurance")
        if self.result_assurance == "certified_enclosure" and self.certified_enclosure is None:
            raise ValueError("certified assurance needs typed enclosure and certificate identity")
        if self.result == "SATISFIED" and (
            self.result_assurance == "diagnostic"
            or (self.result_assurance == "exact" and self.exact_value is None)
        ):
            raise ValueError(
                "satisfied criterion requires exact or certified evidence, never diagnostics"
            )
        if self.result != "SATISFIED" and not self.reasons:
            raise ValueError("unsatisfied criterion needs an explicit reason")
        return self


def _establishes_hard_threshold(
    result: ProductCriterionResult, requirement: ProductHardThreshold
) -> bool:
    if result.result_assurance == "exact" and result.exact_value is not None:
        lower = upper = result.exact_value
    elif (
        result.result_assurance == "certified_enclosure" and result.certified_enclosure is not None
    ):
        lower = result.certified_enclosure.lower
        upper = result.certified_enclosure.upper
    else:
        return False

    threshold = requirement.threshold
    threshold_numerator = int(threshold.numerator)
    threshold_denominator = int(threshold.denominator)
    lower_delta = int(lower.numerator) * threshold_denominator - threshold_numerator * int(
        lower.denominator
    )
    upper_delta = int(upper.numerator) * threshold_denominator - threshold_numerator * int(
        upper.denominator
    )
    if requirement.comparison == "at_least":
        return lower_delta >= 0
    if requirement.comparison == "at_most":
        return upper_delta <= 0
    if requirement.comparison == "strictly_greater":
        return lower_delta > 0
    if requirement.comparison == "strictly_less":
        return upper_delta < 0
    return lower_delta == upper_delta == 0


class ProductElapsedWindow(V1ClosedValue):
    start: V1UtcTime
    cutoff: V1UtcTime
    elapsed_seconds: V1ExactRational
    trusted_start_evidence: ProductEvidenceBinding
    trusted_cutoff_evidence: ProductEvidenceBinding

    @model_validator(mode="after")
    def _elapsed(self) -> ProductElapsedWindow:
        microseconds = _elapsed_microseconds(self.start, self.cutoff)
        if microseconds < 0:
            raise ValueError("product cutoff precedes start")
        # Bounded cross-multiplication checks representation, not a statistical method.
        if int(self.elapsed_seconds.numerator) * 1_000_000 != (
            microseconds * int(self.elapsed_seconds.denominator)
        ):
            raise ValueError("elapsed seconds disagree with the exact UTC interval")
        return self


class ProductSourceObservation(V1ClosedValue):
    work_unit_id: V1Identifier
    ledger_position: V1Count
    source_run_id: V1Identifier
    canonical_operation_id: V1Identifier
    operation_origin: Literal["partner_end_to_end", "fixture", "ci", "download", "install", "other"]
    execution_status: Literal["completed", "failed", "not_executed"]
    processing_status: Literal["valid", "invalid", "prerequisites_unmet"]
    eligibility_policy_digest: V1Digest
    packet_digest: V1Digest
    candidate_digest: V1Digest | None
    profile_instance_id: V1Identifier | None
    partner_id: V1Identifier
    organization_id: V1Identifier
    context_id: V1Identifier
    observed_at: V1UtcTime
    disposition: Literal["eligible", "failed", "ineligible", "censored"]
    conclusion: Literal["supported", "violated", "inconclusive", "not_evaluated"]
    reasons: Annotated[V1Tuple[V1Reason], Field(min_length=0, max_length=64)]
    support_seconds: V1Count
    incident_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=0, max_length=64)]
    source_evidence: ProductEvidenceBinding

    @model_validator(mode="after")
    def _eligible_origin(self) -> ProductSourceObservation:
        if self.source_evidence.evidence_kind != "source_ledger":
            raise ValueError("source observation needs typed ledger evidence")
        if self.disposition == "eligible" and (
            self.operation_origin != "partner_end_to_end"
            or self.execution_status != "completed"
            or self.processing_status != "valid"
        ):
            raise ValueError(
                "excluded origin or unsuccessful processing cannot inflate eligible exposure"
            )
        if self.disposition != "eligible" and not self.reasons:
            raise ValueError("retained noneligible observation needs an explicit reason")
        return self


class ProductLedger(V1ClosedValue):
    namespace_digest: V1Digest
    ledger_digest: V1Digest
    provenance_digest: V1Digest
    observations: Annotated[V1Tuple[ProductSourceObservation], Field(min_length=0, max_length=4096)]
    total_count: V1Count
    eligible_count: V1Count
    failed_count: V1Count
    ineligible_count: V1Count
    censored_count: V1Count

    @model_validator(mode="after")
    def _counts(self) -> ProductLedger:
        ids = tuple(row.work_unit_id for row in self.observations)
        if len(set(ids)) != len(ids):
            raise ValueError("ledger work-unit IDs must be unique")
        positions = tuple(row.ledger_position for row in self.observations)
        if positions != tuple(sorted(set(positions))):
            raise ValueError(
                "append-only ledger positions must preserve strictly increasing source order"
            )
        source_keys = tuple(
            (row.profile_instance_id, row.source_run_id, row.packet_digest)
            for row in self.observations
        )
        if len(set(source_keys)) != len(source_keys):
            raise ValueError("source operation cannot be counted twice under renamed work-unit IDs")
        operation_keys = tuple(
            (row.profile_instance_id, row.canonical_operation_id) for row in self.observations
        )
        if len(set(operation_keys)) != len(operation_keys):
            raise ValueError("renamed run/packet cannot duplicate its canonical operation")
        counts = Counter(row.disposition for row in self.observations)
        if (
            self.total_count != len(self.observations)
            or self.eligible_count != counts["eligible"]
            or self.failed_count != counts["failed"]
            or self.ineligible_count != counts["ineligible"]
            or self.censored_count != counts["censored"]
        ):
            raise ValueError("supplied ledger totals disagree with retained distinct observations")
        return self


class ProductFreshHostRehearsal(V1ClosedValue):
    rehearsal_id: V1Identifier
    partner_id: V1Identifier
    own_agent_identity_digest: V1Digest
    fresh_host_identity_digest: V1Digest
    candidate_or_decision_subject_digest: V1Digest
    completed_at: V1UtcTime
    result: Literal["completed", "failed", "inconclusive"]
    receipt: ProductEvidenceBinding

    @model_validator(mode="after")
    def _receipt_kind(self) -> ProductFreshHostRehearsal:
        if self.receipt.evidence_kind != "rehearsal":
            raise ValueError("fresh-host rehearsal needs typed rehearsal receipt")
        return self


class ProductPartner(V1ClosedValue):
    partner_id: V1Identifier
    organization_id: V1Identifier
    context_id: V1Identifier
    consent_receipt: ProductEvidenceBinding
    consent_validity: ProductIssueExpiry
    named_and_enrolled: ProductRequiredTrue

    @model_validator(mode="after")
    def _consent_kind(self) -> ProductPartner:
        if self.consent_receipt.evidence_kind != "consent":
            raise ValueError("partner needs typed consent evidence")
        return self


class ProductPartnerCount(V1ClosedValue):
    partner_id: V1Identifier
    eligible_work_unit_count: V1Count


class ProductWorkUnitCounts(V1ClosedValue):
    work_units: Annotated[V1Tuple[ProductSourceObservation], Field(min_length=0, max_length=4096)]
    per_partner_counts: Annotated[V1Tuple[ProductPartnerCount], Field(min_length=0, max_length=256)]
    total_eligible_count: V1Count

    @model_validator(mode="after")
    def _counts(self) -> ProductWorkUnitCounts:
        _unique_ordered(
            tuple(row.work_unit_id for row in self.work_units), label="exposure work units"
        )
        _unique_ordered(
            tuple(row.partner_id for row in self.per_partner_counts), label="partner counts"
        )
        if any(row.disposition != "eligible" for row in self.work_units):
            raise ValueError("exposure numerator cannot include ineligible work units")
        source_keys = tuple(
            (row.profile_instance_id, row.source_run_id, row.packet_digest)
            for row in self.work_units
        )
        if len(set(source_keys)) != len(source_keys):
            raise ValueError("retried source operation cannot inflate exposure")
        operation_keys = tuple(
            (row.profile_instance_id, row.canonical_operation_id) for row in self.work_units
        )
        if len(set(operation_keys)) != len(operation_keys):
            raise ValueError(
                "canonical operation cannot inflate exposure after run/packet renaming"
            )
        counts = Counter(row.partner_id for row in self.work_units)
        supplied = {row.partner_id: row.eligible_work_unit_count for row in self.per_partner_counts}
        if dict(counts) != supplied or self.total_eligible_count != len(self.work_units):
            raise ValueError("exposure counts disagree with distinct eligible work units")
        return self


class ProductReconstruction(V1ClosedValue):
    attempt_id: V1Identifier
    reviewer_id: V1Identifier
    evidence_producer_id: V1Identifier
    candidate_or_decision_subject_digest: V1Digest
    receipt: ProductEvidenceBinding
    result: Literal["completed", "failed", "inconclusive"]
    reasons: Annotated[V1Tuple[V1Reason], Field(min_length=0, max_length=64)]

    @model_validator(mode="after")
    def _independence(self) -> ProductReconstruction:
        if self.reviewer_id == self.evidence_producer_id:
            raise ValueError("reconstruction reviewer must differ from evidence producer")
        if self.receipt.evidence_kind != "reconstruction":
            raise ValueError("reconstruction needs typed reconstruction evidence")
        if self.result != "completed" and not self.reasons:
            raise ValueError("adverse reconstruction attempt needs explicit reasons")
        return self


def _reconstruction_bindings(
    rows: tuple[ProductReconstruction, ...], *, producer: str, subject: str
) -> None:
    ids = tuple(row.attempt_id for row in rows)
    if len(set(ids)) != len(ids):
        raise ValueError("reconstruction attempt IDs must be unique")
    if any(
        row.evidence_producer_id != producer
        or row.candidate_or_decision_subject_digest != subject
        or row.reviewer_id == producer
        for row in rows
    ):
        raise ValueError(
            "reconstruction is not independent of the owning evidence producer/subject"
        )


class ProductSupportBurden(V1ClosedValue):
    support_seconds: V1Count
    support_cap_seconds: V1Count
    resource_profile_digest: V1Digest
    incident_evidence: Annotated[
        V1Tuple[ProductEvidenceBinding], Field(min_length=0, max_length=256)
    ]
    limitations: Annotated[V1Tuple[V1Reason], Field(min_length=0, max_length=256)]


class ProductAlternative(V1ClosedValue):
    alternative_id: V1Identifier
    demand_metric_definition_digest: V1Digest
    exact_qualified_demand: V1ExactRational | None
    evidence: Annotated[V1Tuple[ProductEvidenceBinding], Field(min_length=0, max_length=256)]
    unavailable_reason: V1Reason | None

    @model_validator(mode="after")
    def _availability(self) -> ProductAlternative:
        if self.exact_qualified_demand is None:
            if self.unavailable_reason is None:
                raise ValueError("unavailable alternative demand needs an explicit reason")
        elif self.unavailable_reason is not None or not self.evidence:
            raise ValueError(
                "available exact alternative demand needs evidence and no unavailable marker"
            )
        return self


class _ProductScopedArtifact(V1Artifact):
    self_digest: V1Digest
    signature_envelope: V1Digest
    gate_purpose: ProductGatePurpose
    decision_subject_digest: V1Digest
    target_sprint_and_train: ProductTarget
    scope_digest: V1Digest


class ProductThresholdDefinition(_ProductScopedArtifact):
    contract_id: Literal["product-threshold-definition/v1"]
    artifact_kind: Literal["product-threshold-definition"]
    authorization_effect: Literal["none"]
    basis_assurance_head_and_external_commit_proof_digests: ProductPublishedBasis | None
    metric_and_denominator_definition_digests: Annotated[
        V1Tuple[ProductMetricDefinition], Field(min_length=1, max_length=256)
    ]
    hard_thresholds: Annotated[V1Tuple[ProductHardThreshold], Field(min_length=1, max_length=256)]
    minimum_observation_window_policy_id_and_floor_seconds: ProductMinimumWindowPolicy
    minimum_observation_window_seconds: V1Count
    source_ledger_namespace_digest: V1Digest
    signed_at: V1UtcTime
    issuer_authority_and_signature: ProductSigningAuthority
    evidence_producer_identity: V1Identifier
    change_control_identity: V1Identifier
    change_control_policy_digest: V1Digest

    @model_validator(mode="after")
    def _threshold_binding(self) -> ProductThresholdDefinition:
        _unique_ordered(
            tuple(row.metric_id for row in self.metric_and_denominator_definition_digests),
            label="metric definitions",
        )
        _unique_ordered(
            tuple(row.criterion_id for row in self.hard_thresholds), label="hard thresholds"
        )
        metrics = self.metric_and_denominator_definition_digests
        if len({row.metric_definition_digest for row in metrics}) != len(metrics):
            raise ValueError("distinct metric IDs cannot alias a definition digest")
        if any(row.metric not in metrics for row in self.hard_thresholds):
            raise ValueError("threshold metric is absent from exact definitions")
        if self.issuer_authority_and_signature.issuer_id == self.evidence_producer_identity:
            raise ValueError("threshold authority must differ from evidence producer")
        if (
            self.minimum_observation_window_seconds
            < self.minimum_observation_window_policy_id_and_floor_seconds.floor_seconds
        ):
            raise ValueError("chosen observation window is below its governed floor")
        if self.gate_purpose == "optional_train_start":
            authority = self.issuer_authority_and_signature
            if (authority.issuer_role, authority.competence_scope, authority.authority_profile) != (
                "release_policy_owner",
                "product_go_no_go",
                "product-go-no-go-authority/v1",
            ) or authority.issuer_id == self.evidence_producer_identity:
                raise ValueError(
                    "optional threshold requires independent exact product-policy-owner authority"
                )
            basis = self.basis_assurance_head_and_external_commit_proof_digests
            if basis is None:
                raise ValueError("optional threshold needs published predecessor basis")
            if (
                self.minimum_observation_window_policy_id_and_floor_seconds.policy_id
                != "optional-train-start-minimum-observation-window/v1"
                or self.minimum_observation_window_policy_id_and_floor_seconds.floor_seconds
                != 1_209_600
            ):
                raise ValueError("optional threshold has the wrong governed window policy")
            if _instant(basis.trusted_commit_or_readback_at) > _instant(self.signed_at):
                raise ValueError(
                    "optional threshold embeds a predecessor observation after signing"
                )
        return self


class ProductPilotSnapshotBindings(V1ClosedValue):
    gate_purpose: Literal["pilot_start"]
    post_publication_observation_bundle_digest: ProductEvidenceBinding | None
    exposure_floor_evaluation_digest: ProductArtifactBinding | None


class ProductGaSnapshotBindings(V1ClosedValue):
    gate_purpose: Literal["ga_ship"]
    candidate_manifest_qualification_and_pilot_digests: Annotated[
        V1Tuple[ProductArtifactBinding], Field(min_length=3, max_length=3)
    ]
    exposure_floor_evaluation_digest: ProductArtifactBinding | None

    @model_validator(mode="after")
    def _exact_candidate_inputs(self) -> ProductGaSnapshotBindings:
        if tuple(
            row.contract_id for row in self.candidate_manifest_qualification_and_pilot_digests
        ) != ("release-candidate-manifest/v1", "qualification-bundle/v1", "pilot-bundle/v1"):
            raise ValueError(
                "GA snapshot requires exact ordered candidate, qualification and pilot bindings"
            )
        return self


class ProductOptionalSnapshotBindings(V1ClosedValue):
    gate_purpose: Literal["optional_train_start"]
    basis_assurance_head_and_external_commit_proof_digests: ProductPublishedBasis
    threshold_definition_digest: ProductArtifactBinding
    threshold_evaluation_digest: ProductArtifactBinding | None


ProductSnapshotPurposeBindings: TypeAlias = Annotated[
    ProductPilotSnapshotBindings | ProductGaSnapshotBindings | ProductOptionalSnapshotBindings,
    Field(discriminator="gate_purpose"),
]


class ProductEvidenceSnapshot(_ProductScopedArtifact):
    contract_id: Literal["product-evidence-snapshot/v1"]
    artifact_kind: Literal["product-evidence-snapshot"]
    authorization_effect: Literal["none"]
    snapshot_role: Literal["preregistration", "gate_evidence"]
    basis_sprint_release_assurance_head_and_external_commit_proof_when_optional: (
        ProductPublishedBasis | None
    )
    intended_users_and_use_cases: Annotated[V1Tuple[V1Reason], Field(min_length=1, max_length=256)]
    preregistered_metric_thresholds: ProductArtifactBinding
    threshold_signed_at: V1UtcTime
    reviewer_reconstruction: Annotated[
        V1Tuple[ProductReconstruction], Field(min_length=0, max_length=256)
    ]
    operational_and_support_burden: ProductSupportBurden
    alternatives: Annotated[V1Tuple[ProductAlternative], Field(min_length=1, max_length=256)]
    evidence_cutoff: V1UtcTime
    snapshot_signed_at: V1UtcTime
    trusted_time_order_contract_digest: ProductTimeOrderDefinitionBinding
    source_metric_and_assumption_digests: Annotated[
        V1Tuple[ProductEvidenceBinding], Field(min_length=1, max_length=4096)
    ]
    evidence_producer_identity: V1Identifier
    evidence_producer_signature: ProductDetachedSignatureBinding
    source_ledger: ProductLedger
    purpose_bindings: ProductSnapshotPurposeBindings

    @model_validator(mode="after")
    def _snapshot_consistency(self) -> ProductEvidenceSnapshot:
        if self.gate_purpose != self.purpose_bindings.gate_purpose:
            raise ValueError("snapshot purpose binding mismatch")
        cutoff = _instant(self.evidence_cutoff)
        snapshot_signed_at = _instant(self.snapshot_signed_at)
        if cutoff > snapshot_signed_at:
            raise ValueError("snapshot cannot sign before its cutoff")
        threshold_signed_at = _instant(self.threshold_signed_at)
        eligible_from = threshold_signed_at
        if self.preregistered_metric_thresholds.contract_id != "product-threshold-definition/v1":
            raise ValueError("snapshot must bind exact prospectively frozen threshold definition")
        if (
            self.trusted_time_order_contract_digest.contract_id
            != "product-gate-trusted-time-order/v1"
        ):
            raise ValueError("snapshot requires typed trusted-time order binding")
        if self.gate_purpose == "optional_train_start":
            optional = self.purpose_bindings
            if (
                not isinstance(optional, ProductOptionalSnapshotBindings)
                or self.basis_sprint_release_assurance_head_and_external_commit_proof_when_optional
                != optional.basis_assurance_head_and_external_commit_proof_digests
            ):
                raise ValueError("optional snapshot predecessor basis mismatch")
            if optional.threshold_definition_digest != self.preregistered_metric_thresholds:
                raise ValueError("optional snapshot binds different frozen threshold definitions")
            basis_observed_at = _instant(
                optional.basis_assurance_head_and_external_commit_proof_digests.trusted_commit_or_readback_at
            )
            if basis_observed_at > snapshot_signed_at:
                raise ValueError("optional snapshot embeds a predecessor observation after signing")
            eligible_from = max(threshold_signed_at, basis_observed_at)
            evaluation = optional.threshold_evaluation_digest
        else:
            if (
                self.basis_sprint_release_assurance_head_and_external_commit_proof_when_optional
                is not None
            ):
                raise ValueError("pilot/GA snapshot cannot claim optional predecessor basis")
            bindings = self.purpose_bindings
            if not isinstance(bindings, (ProductPilotSnapshotBindings, ProductGaSnapshotBindings)):
                raise ValueError("pilot/GA snapshot requires its exact purpose bindings")
            evaluation = bindings.exposure_floor_evaluation_digest
        if isinstance(self.purpose_bindings, ProductPilotSnapshotBindings):
            publication_bundle = self.purpose_bindings.post_publication_observation_bundle_digest
            if self.snapshot_role == "gate_evidence" and publication_bundle is None:
                raise ValueError(
                    "pilot gate evidence needs the completed post-publication observation bundle"
                )
            if self.snapshot_role == "preregistration" and publication_bundle is not None:
                raise ValueError(
                    "input preregistration snapshot cannot bind its future"
                    " post-publication completion bundle"
                )
        if self.snapshot_role == "gate_evidence" and evaluation is None:
            raise ValueError("gate-evidence snapshot requires applicable evaluation")
        if self.snapshot_role == "preregistration" and evaluation is not None:
            raise ValueError("input snapshot cannot bind its future evaluation")
        if evaluation is not None:
            expected_evaluation = (
                "optional-train-start-threshold-evaluation/v1"
                if self.gate_purpose == "optional_train_start"
                else "product-exposure-floor-evaluation/v1"
            )
            if evaluation.contract_id != expected_evaluation:
                raise ValueError("snapshot evaluation has the wrong contract for its purpose")
        _reconstruction_bindings(
            self.reviewer_reconstruction,
            producer=self.evidence_producer_identity,
            subject=self.decision_subject_digest,
        )
        if any(
            row.disposition == "eligible" and _instant(row.observed_at) < eligible_from
            for row in self.source_ledger.observations
        ):
            raise ValueError("eligible observation precedes the applicable observation start")
        if threshold_signed_at > cutoff:
            raise ValueError("snapshot cannot bind a future threshold signature")
        if any(_instant(row.observed_at) > cutoff for row in self.source_ledger.observations):
            raise ValueError("snapshot cannot hide future observations behind its cutoff")
        return self


class ProductInitialProfileSet(V1ClosedValue):
    initial_profile_instance_ids: Annotated[
        V1Tuple[V1Identifier], Field(min_length=1, max_length=256)
    ]
    set_digest: V1Digest

    @model_validator(mode="after")
    def _set(self) -> ProductInitialProfileSet:
        _unique_ordered(self.initial_profile_instance_ids, label="initial profile instances")
        return self


class ProductFloorProfile(V1ClosedValue):
    profile_id: Literal[
        "stable-pilot-start-floor/v1", "stable-ga-floor/v1", "optional-profile-ga-floor/v1"
    ]
    definition_digest: V1Digest
    minimum_elapsed_seconds: V1Count
    minimum_partners: V1Count
    minimum_organizations: V1Count
    minimum_contexts: V1Count
    minimum_work_units: V1Count
    minimum_work_units_per_partner: V1Count
    minimum_fresh_host_rehearsals: V1Count
    minimum_independent_reconstructions: V1Count

    @model_validator(mode="after")
    def _governed_minima(self) -> ProductFloorProfile:
        minima = {
            "stable-pilot-start-floor/v1": (604_800, 3, 2, 2, 0, 0, 2, 1),
            "stable-ga-floor/v1": (1_209_600, 3, 2, 2, 30, 10, 0, 2),
            "optional-profile-ga-floor/v1": (1_209_600, 2, 2, 2, 20, 10, 0, 2),
        }[self.profile_id]
        declared = (
            self.minimum_elapsed_seconds,
            self.minimum_partners,
            self.minimum_organizations,
            self.minimum_contexts,
            self.minimum_work_units,
            self.minimum_work_units_per_partner,
            self.minimum_fresh_host_rehearsals,
            self.minimum_independent_reconstructions,
        )
        if any(actual < required for actual, required in zip(declared, minima, strict=True)):
            raise ValueError("declared product floor weakens a governed minimum")
        return self


class ProductInitialProfileFloor(V1ClosedValue):
    profile_instance_id: V1Identifier
    candidate_digest: V1Digest
    window: ProductElapsedWindow
    floor_profile: ProductFloorProfile
    partner_rows: Annotated[V1Tuple[ProductPartner], Field(min_length=0, max_length=256)]
    work_units: ProductWorkUnitCounts
    reconstructions: Annotated[V1Tuple[ProductReconstruction], Field(min_length=0, max_length=256)]
    criterion_results: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]
    overall_result: ProductOverallResult

    @model_validator(mode="after")
    def _profile_scope(self) -> ProductInitialProfileFloor:
        if self.floor_profile.profile_id != "optional-profile-ga-floor/v1":
            raise ValueError("initial-profile floor requires the optional per-profile definition")
        if any(
            row.profile_instance_id != self.profile_instance_id
            or row.candidate_digest != self.candidate_digest
            for row in self.work_units.work_units
        ):
            raise ValueError("initial-profile exposure contains a different profile or candidate")
        partners = {row.partner_id: row for row in self.partner_rows}
        _unique_ordered(
            tuple(row.partner_id for row in self.partner_rows), label="initial-profile partners"
        )
        if any(
            row.partner_id not in partners
            or row.organization_id != partners[row.partner_id].organization_id
            or row.context_id != partners[row.partner_id].context_id
            or not (
                _instant(partners[row.partner_id].consent_validity.issued_at)
                <= _instant(row.observed_at)
                < _instant(partners[row.partner_id].consent_validity.expires_at)
            )
            for row in self.work_units.work_units
        ):
            raise ValueError(
                "initial profile work unit lacks exact partner/consent context at observation"
            )
        if any(
            not (
                _instant(self.window.start)
                <= _instant(row.observed_at)
                <= _instant(self.window.cutoff)
            )
            for row in self.work_units.work_units
        ):
            raise ValueError("initial profile eligible exposure lies outside its exact window")
        if self.work_units.work_units and _instant(self.window.start) != min(
            _instant(row.observed_at) for row in self.work_units.work_units
        ):
            raise ValueError(
                "initial profile start is not its first eligible exact-candidate exercise"
            )
        if self.overall_result == "SATISFIED" and (
            len(partners) < self.floor_profile.minimum_partners
            or len(
                {
                    partners[row.partner_id].organization_id
                    for row in self.work_units.per_partner_counts
                    if row.eligible_work_unit_count
                    >= self.floor_profile.minimum_work_units_per_partner
                }
            )
            < self.floor_profile.minimum_organizations
            or len(
                {
                    partners[row.partner_id].context_id
                    for row in self.work_units.per_partner_counts
                    if row.eligible_work_unit_count
                    >= self.floor_profile.minimum_work_units_per_partner
                }
            )
            < self.floor_profile.minimum_contexts
            or len(
                {
                    row.partner_id
                    for row in self.work_units.per_partner_counts
                    if row.eligible_work_unit_count
                    >= self.floor_profile.minimum_work_units_per_partner
                }
            )
            < self.floor_profile.minimum_partners
            or len({row.reviewer_id for row in self.reconstructions})
            < self.floor_profile.minimum_independent_reconstructions
            or any(row.result != "SATISFIED" for row in self.criterion_results)
            or _elapsed_microseconds(self.window.start, self.window.cutoff)
            < self.floor_profile.minimum_elapsed_seconds * 1_000_000
            or self.work_units.total_eligible_count < self.floor_profile.minimum_work_units
        ):
            raise ValueError("satisfied initial-profile floor contradicts its retained evidence")
        return self


class ProductEvaluationSignoff(V1ClosedValue):
    criterion_results: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]
    overall_result: ProductOverallResult
    signer: ProductSigningAuthority

    @model_validator(mode="after")
    def _overall(self) -> ProductEvaluationSignoff:
        _unique_ordered(
            tuple(row.criterion_id for row in self.criterion_results), label="criterion results"
        )
        if self.overall_result == "SATISFIED" and any(
            row.result != "SATISFIED" for row in self.criterion_results
        ):
            raise ValueError("overall satisfied cannot hide an unsatisfied criterion")
        return self


class ProductPreviewStartBasis(V1ClosedValue):
    preview_publication: ProductArtifactBinding
    trusted_readback_at: V1UtcTime
    trusted_readback_evidence: ProductEvidenceBinding

    @model_validator(mode="after")
    def _readback(self) -> ProductPreviewStartBasis:
        if self.preview_publication.contract_id != "preview-publication/v1":
            raise ValueError("pilot window starts from exact preview-publication receipt")
        if self.trusted_readback_evidence.evidence_kind != "readback":
            raise ValueError("pilot start needs authenticated readback evidence")
        return self


class ProductExposureFloorEvaluation(_ProductScopedArtifact):
    contract_id: Literal["product-exposure-floor-evaluation/v1"]
    artifact_kind: Literal["product-exposure-floor-evaluation"]
    exposure_floor_profile_id_and_definition_digest: ProductFloorProfile
    evidence_producer_identity: V1Identifier
    pilot_preview_start_basis: ProductPreviewStartBasis | None
    threshold_definition: ProductArtifactBinding
    input_snapshot: ProductArtifactBinding
    input_snapshot_role: Literal["preregistration"]
    exact_candidate_or_decision_subject_digest: V1Digest
    canonical_utc_start_and_cutoff_with_trusted_timestamp_provenance: ProductElapsedWindow
    append_only_source_ledger_and_provenance_digest: ProductLedger
    partner_rows_with_consent_receipt_organization_and_context_ids: Annotated[
        V1Tuple[ProductPartner], Field(min_length=0, max_length=256)
    ]
    deduplicated_eligible_work_units_and_per_partner_counts: ProductWorkUnitCounts
    exact_initial_profile_instance_set_and_digest_when_optional: ProductInitialProfileSet | None
    per_initial_profile_start_cutoff_elapsed_seconds_and_floor_results_when_optional: Annotated[
        V1Tuple[ProductInitialProfileFloor], Field(min_length=0, max_length=256)
    ]
    reconstruction_receipts_and_distinct_reviewer_identities: Annotated[
        V1Tuple[ProductReconstruction], Field(min_length=0, max_length=256)
    ]
    fresh_host_rehearsal_receipts: Annotated[
        V1Tuple[ProductFreshHostRehearsal], Field(min_length=0, max_length=256)
    ]
    all_failed_ineligible_censored_attempts_support_and_incidents: ProductLedger
    criterion_results_overall_result_signer_and_record_digest: ProductEvaluationSignoff

    @model_validator(mode="after")
    def _exposure_consistency(self) -> ProductExposureFloorEvaluation:
        if (
            self.threshold_definition.contract_id != "product-threshold-definition/v1"
            or self.input_snapshot.contract_id != "product-evidence-snapshot/v1"
        ):
            raise ValueError("floor evaluation needs typed threshold and earlier input snapshot")
        profile = self.exposure_floor_profile_id_and_definition_digest
        if (profile.profile_id == "stable-pilot-start-floor/v1") != (
            self.gate_purpose == "pilot_start"
        ) or self.gate_purpose not in {"pilot_start", "ga_ship"}:
            raise ValueError("exposure floor profile is incompatible with its gate purpose")
        if self.exact_candidate_or_decision_subject_digest != self.decision_subject_digest:
            raise ValueError("floor exact subject differs from immutable decision subject")
        ledger = self.append_only_source_ledger_and_provenance_digest
        retained = self.all_failed_ineligible_censored_attempts_support_and_incidents
        if retained != ledger:
            raise ValueError("floor evaluation must retain the complete same source ledger")
        units = self.deduplicated_eligible_work_units_and_per_partner_counts
        eligible_rows = tuple(
            sorted(
                (row for row in ledger.observations if row.disposition == "eligible"),
                key=lambda row: row.work_unit_id.encode("utf-8"),
            )
        )
        if units.work_units != eligible_rows:
            raise ValueError("exposure work units differ from eligible retained ledger rows")
        partners = self.partner_rows_with_consent_receipt_organization_and_context_ids
        _unique_ordered(tuple(row.partner_id for row in partners), label="exposure partners")
        partner_map = {row.partner_id: row for row in partners}
        if any(
            row.partner_id not in partner_map
            or row.organization_id != partner_map[row.partner_id].organization_id
            or row.context_id != partner_map[row.partner_id].context_id
            for row in units.work_units
        ):
            raise ValueError(
                "work unit does not match exact consented partner organization/context"
            )
        window = self.canonical_utc_start_and_cutoff_with_trusted_timestamp_provenance
        if any(
            not (_instant(window.start) <= _instant(row.observed_at) <= _instant(window.cutoff))
            for row in units.work_units
        ):
            raise ValueError("eligible numerator contains prewindow or postcutoff work units")
        if any(_instant(row.observed_at) > _instant(window.cutoff) for row in ledger.observations):
            raise ValueError("retained ledger cannot include future postcutoff observations")
        if any(
            not (
                _instant(partner_map[row.partner_id].consent_validity.issued_at)
                <= _instant(row.observed_at)
                < _instant(partner_map[row.partner_id].consent_validity.expires_at)
            )
            for row in units.work_units
        ):
            raise ValueError("eligible exposure lacks effective consent at its observation time")
        if self.gate_purpose == "ga_ship":
            if self.pilot_preview_start_basis is not None:
                raise ValueError(
                    "GA floor cannot substitute preview time for exact-candidate start"
                )
            if any(
                row.candidate_digest != self.decision_subject_digest for row in units.work_units
            ):
                raise ValueError("GA eligible exposure is not exact-candidate bound")
            if units.work_units and _instant(window.start) != min(
                _instant(row.observed_at) for row in units.work_units
            ):
                raise ValueError("GA window start is not first eligible exact-candidate run")
        elif self.pilot_preview_start_basis is None or _instant(window.start) != _instant(
            self.pilot_preview_start_basis.trusted_readback_at
        ):
            raise ValueError("pilot window start is not exact preview trusted readback")
        _reconstruction_bindings(
            self.reconstruction_receipts_and_distinct_reviewer_identities,
            producer=self.evidence_producer_identity,
            subject=self.decision_subject_digest,
        )
        initial = self.exact_initial_profile_instance_set_and_digest_when_optional
        floors = (
            self.per_initial_profile_start_cutoff_elapsed_seconds_and_floor_results_when_optional
        )
        if (
            self.exposure_floor_profile_id_and_definition_digest.profile_id
            == "optional-profile-ga-floor/v1"
        ):
            if (
                initial is None
                or tuple(row.profile_instance_id for row in floors)
                != initial.initial_profile_instance_ids
            ):
                raise ValueError(
                    "optional exposure needs exactly every canonical initial profile floor"
                )
            if any(
                row.profile_instance_id not in initial.initial_profile_instance_ids
                for row in units.work_units
            ):
                raise ValueError("optional exposure contains an unadmitted initial profile")
            for floor in floors:
                expected_rows = tuple(
                    row
                    for row in units.work_units
                    if row.profile_instance_id == floor.profile_instance_id
                )
                if (
                    floor.candidate_digest != self.decision_subject_digest
                    or floor.work_units.work_units != expected_rows
                ):
                    raise ValueError(
                        "per-profile evidence differs from complete retained exact-candidate subset"
                    )
                if any(partner_map.get(row.partner_id) != row for row in floor.partner_rows):
                    raise ValueError(
                        "per-profile partner/consent rows differ from retained parent rows"
                    )
                if _instant(floor.window.cutoff) != _instant(window.cutoff):
                    raise ValueError("per-profile cutoff must equal the bound evaluation cutoff")
                _reconstruction_bindings(
                    floor.reconstructions,
                    producer=self.evidence_producer_identity,
                    subject=self.decision_subject_digest,
                )
        elif initial is not None or floors:
            raise ValueError("stable floor cannot masquerade as optional per-profile exposure")
        rehearsals = self.fresh_host_rehearsal_receipts
        _unique_ordered(
            tuple(row.rehearsal_id for row in rehearsals), label="fresh-host rehearsals"
        )
        if any(
            row.partner_id not in partner_map
            or row.candidate_or_decision_subject_digest != self.decision_subject_digest
            or not (_instant(window.start) <= _instant(row.completed_at) <= _instant(window.cutoff))
            or not (
                _instant(partner_map[row.partner_id].consent_validity.issued_at)
                <= _instant(row.completed_at)
                < _instant(partner_map[row.partner_id].consent_validity.expires_at)
            )
            for row in rehearsals
        ):
            raise ValueError(
                "fresh-host rehearsal lacks exact enrolled subject/window/consent binding"
            )
        signoff = self.criterion_results_overall_result_signer_and_record_digest
        if any(
            row.source_ledger_digest != ledger.ledger_digest for row in signoff.criterion_results
        ) or any(
            row.source_ledger_digest != ledger.ledger_digest
            for floor in floors
            for row in floor.criterion_results
        ):
            raise ValueError("floor criterion binds another source ledger")
        profile = self.exposure_floor_profile_id_and_definition_digest
        if signoff.overall_result == "SATISFIED":
            completing_ids = (
                set(partner_map)
                if profile.minimum_work_units_per_partner == 0
                else {
                    row.partner_id
                    for row in units.per_partner_counts
                    if row.eligible_work_unit_count >= profile.minimum_work_units_per_partner
                }
            )
            if (
                _elapsed_microseconds(window.start, window.cutoff)
                < profile.minimum_elapsed_seconds * 1_000_000
                or len(partners) < profile.minimum_partners
                or len({partner_map[partner_id].organization_id for partner_id in completing_ids})
                < profile.minimum_organizations
                or len({partner_map[partner_id].context_id for partner_id in completing_ids})
                < profile.minimum_contexts
                or units.total_eligible_count < profile.minimum_work_units
            ):
                raise ValueError(
                    "satisfied exposure contradicts minimum elapsed/partner/work-unit floors"
                )
            if (
                len(
                    {
                        row.partner_id
                        for row in self.fresh_host_rehearsal_receipts
                        if row.result == "completed"
                    }
                )
                < profile.minimum_fresh_host_rehearsals
                or len(
                    {
                        row.reviewer_id
                        for row in self.reconstruction_receipts_and_distinct_reviewer_identities
                    }
                )
                < profile.minimum_independent_reconstructions
                or any(row.overall_result != "SATISFIED" for row in floors)
            ):
                raise ValueError(
                    "satisfied exposure lacks required fresh"
                    " rehearsals/reconstruction/profile floors"
                )
        return self


class ProductThresholdSignatureBinding(V1ClosedValue):
    threshold_definition_digest: ProductArtifactBinding
    signature_receipt: ProductEvidenceBinding
    signed_at: V1UtcTime


class ProductDemandComparison(V1ClosedValue):
    comparison_policy_digest: V1Digest
    selected_profile_comparison: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]
    portfolio_alternative_comparison: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]


class ProductExposureRequirement(V1ClosedValue):
    applicability: Literal["required", "not_applicable"]
    selection_policy_digest: V1Digest
    selection_evidence: ProductEvidenceBinding

    @model_validator(mode="after")
    def _policy(self) -> ProductExposureRequirement:
        if self.selection_evidence.evidence_kind != "policy":
            raise ValueError("floor applicability requires explicit policy-selection evidence")
        return self


class OptionalTrainStartThresholdEvaluation(_ProductScopedArtifact):
    contract_id: Literal["optional-train-start-threshold-evaluation/v1"]
    artifact_kind: Literal["optional-train-start-threshold-evaluation"]
    gate_purpose: Literal["optional_train_start"]
    basis_assurance_head_and_external_commit_proof_digests: ProductPublishedBasis
    threshold_definition_digest_and_signature_receipt: ProductThresholdSignatureBinding
    input_snapshot: ProductArtifactBinding
    input_snapshot_role: Literal["preregistration"]
    exposure_floor_evaluation: ProductArtifactBinding | None
    exposure_floor_requirement: ProductExposureRequirement
    trusted_threshold_freeze_time: V1UtcTime
    observation_window_start: V1UtcTime
    minimum_observation_window_seconds: V1Count
    metric_and_denominator_definition_digests: Annotated[
        V1Tuple[ProductMetricDefinition], Field(min_length=1, max_length=256)
    ]
    hard_thresholds: Annotated[V1Tuple[ProductHardThreshold], Field(min_length=1, max_length=256)]
    qualified_demand: ProductDemandComparison
    adoption_and_repeated_use: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]
    portfolio_alternatives: Annotated[
        V1Tuple[ProductAlternative], Field(min_length=1, max_length=256)
    ]
    source_ledger_digest: ProductLedger
    evidence_cutoff: V1UtcTime
    criterion_results: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]
    overall_result: ProductOverallResult

    @model_validator(mode="after")
    def _window_and_result(self) -> OptionalTrainStartThresholdEvaluation:
        if (
            self.input_snapshot.contract_id != "product-evidence-snapshot/v1"
            or (
                self.threshold_definition_digest_and_signature_receipt.threshold_definition_digest
            ).contract_id
            != "product-threshold-definition/v1"
        ):
            raise ValueError("optional evaluation dependency type mismatch")
        floor = self.exposure_floor_evaluation
        if (self.exposure_floor_requirement.applicability == "required") != (floor is not None):
            raise ValueError("optional exposure presence disagrees with explicit selected policy")
        if floor is not None and floor.contract_id != "product-exposure-floor-evaluation/v1":
            raise ValueError("optional selected exposure has wrong contract")
        metrics = self.metric_and_denominator_definition_digests
        _unique_ordered(
            tuple(row.metric_id for row in metrics), label="optional metric definitions"
        )
        _unique_ordered(
            tuple(row.criterion_id for row in self.hard_thresholds),
            label="optional frozen hard thresholds",
        )
        _unique_ordered(
            tuple(row.criterion_id for row in self.criterion_results),
            label="optional criterion results",
        )
        if {row.criterion_id for row in self.criterion_results} != {
            row.criterion_id for row in self.hard_thresholds
        }:
            raise ValueError("optional results omit or add a frozen hard threshold")
        if any(row.metric not in metrics for row in self.hard_thresholds):
            raise ValueError("optional threshold differs from exact metric/denominator projection")
        by_criterion = {row.criterion_id: row for row in self.hard_thresholds}
        if any(
            row.metric_definition_digest
            != by_criterion[row.criterion_id].metric.metric_definition_digest
            for row in self.criterion_results
        ):
            raise ValueError("optional criterion result substitutes another frozen metric")
        metric_digests = {row.metric_definition_digest for row in metrics}
        all_results = (
            *self.criterion_results,
            *self.adoption_and_repeated_use,
            *self.qualified_demand.selected_profile_comparison,
            *self.qualified_demand.portfolio_alternative_comparison,
        )
        if any(
            row.metric_definition_digest not in metric_digests
            or row.source_ledger_digest != self.source_ledger_digest.ledger_digest
            for row in all_results
        ):
            raise ValueError(
                "optional metric result binds unknown definition or another source ledger"
            )
        if (
            self.threshold_definition_digest_and_signature_receipt.signature_receipt.evidence_kind
            != "threshold_signature"
        ):
            raise ValueError("optional threshold freeze needs typed signature evidence")
        if _instant(self.trusted_threshold_freeze_time) != _instant(
            self.threshold_definition_digest_and_signature_receipt.signed_at
        ):
            raise ValueError("threshold freeze time differs from signed definition")
        expected = max(
            _instant(
                self.basis_assurance_head_and_external_commit_proof_digests.trusted_commit_or_readback_at
            ),
            _instant(self.trusted_threshold_freeze_time),
        )
        if (
            _instant(self.observation_window_start) != expected
            or _instant(self.evidence_cutoff) < expected
        ):
            raise ValueError(
                "optional observation start is not the exact later-of trusted"
                " basis and threshold times"
            )
        if any(
            _instant(row.observed_at) > _instant(self.evidence_cutoff)
            or (row.disposition == "eligible" and _instant(row.observed_at) < expected)
            for row in self.source_ledger_digest.observations
        ):
            raise ValueError("optional future/prewindow eligible row contradicts bound window")
        if self.minimum_observation_window_seconds < 1_209_600:
            raise ValueError("optional observation window weakens the governed fourteen-day floor")
        if self.overall_result == "SATISFIED" and (
            _elapsed_microseconds(self.observation_window_start, self.evidence_cutoff)
            < self.minimum_observation_window_seconds * 1_000_000
            or any(row.result != "SATISFIED" for row in self.criterion_results)
            or any(
                row.result != "SATISFIED"
                for row in self.qualified_demand.selected_profile_comparison
            )
            or any(
                row.result != "SATISFIED"
                for row in self.qualified_demand.portfolio_alternative_comparison
            )
            or any(row.result != "SATISFIED" for row in self.adoption_and_repeated_use)
        ):
            raise ValueError(
                "optional satisfied result contradicts duration or either demand comparison"
            )
        if any(
            row.result == "SATISFIED"
            and not _establishes_hard_threshold(row, by_criterion[row.criterion_id])
            for row in self.criterion_results
        ):
            raise ValueError(
                "optional satisfied criterion does not establish its declared hard threshold"
            )
        return self


class ProductGateTrustedTimeOrder(_ProductScopedArtifact):
    contract_id: Literal["product-gate-trusted-time-order/v1"]
    artifact_kind: Literal["product-gate-trusted-time-order"]
    contract_definition: ProductTimeOrderDefinitionBinding
    clock_format: Literal["RFC3339_UTC"]
    threshold_definition: ProductArtifactBinding
    threshold_signed_at: V1UtcTime
    threshold_signature_evidence: ProductEvidenceBinding
    already_committed_predecessor_basis: ProductPublishedBasis | None
    applicable_evidence_window_start: V1UtcTime
    evidence_cutoff: V1UtcTime
    snapshot_signed_at: V1UtcTime
    gate_issued_at: V1UtcTime
    gate_expires_at: V1UtcTime
    minimum_duration_seconds: V1Count
    maximum_record_age_seconds: V1Count
    maximum_evidence_cutoff_age_seconds: V1Count
    clock_proof: ProductEvidenceBinding

    @model_validator(mode="after")
    def _time_order(self) -> ProductGateTrustedTimeOrder:
        start, cutoff, snapshot, issued, expires = map(
            _instant,
            (
                self.applicable_evidence_window_start,
                self.evidence_cutoff,
                self.snapshot_signed_at,
                self.gate_issued_at,
                self.gate_expires_at,
            ),
        )
        if not (start <= cutoff <= snapshot <= issued < expires):
            raise ValueError("product time order is invalid")
        if _instant(self.threshold_signed_at) > start:
            raise ValueError("threshold signature postdates the applicable observation start")
        if (
            self.threshold_definition.contract_id != "product-threshold-definition/v1"
            or self.threshold_signature_evidence.evidence_kind != "threshold_signature"
            or self.clock_proof.evidence_kind != "trusted_time"
        ):
            raise ValueError("time order requires exact typed threshold/signature/clock evidence")
        if (
            self.gate_purpose != "optional_train_start"
            and self.already_committed_predecessor_basis is not None
        ):
            raise ValueError("pilot/GA time order cannot substitute optional predecessor basis")
        maximum = 259_200 if self.gate_purpose == "ga_ship" else 604_800
        if (
            self.maximum_record_age_seconds != maximum
            or self.maximum_evidence_cutoff_age_seconds != maximum
        ):
            raise ValueError("product freshness profile differs from its exact governed maxima")
        if self.gate_purpose == "optional_train_start":
            if self.already_committed_predecessor_basis is None:
                raise ValueError("optional time order needs already committed predecessor basis")
            expected = max(
                _instant(self.threshold_signed_at),
                _instant(self.already_committed_predecessor_basis.trusted_commit_or_readback_at),
            )
            if start != expected or self.minimum_duration_seconds < 1_209_600:
                raise ValueError("optional time order has wrong later-of start or minimum duration")
        if (
            _elapsed_microseconds(self.applicable_evidence_window_start, self.evidence_cutoff)
            < self.minimum_duration_seconds * 1_000_000
        ):
            raise ValueError("time-order observation interval is shorter than its declared floor")
        return self


class ProductWorkLocation(V1ClosedValue):
    ticket_id: V1Identifier
    work_package_id: V1Identifier
    sprint: V1Identifier
    train: V1Identifier


class ProductSnapshotProducerFields(V1ClosedValue):
    snapshot_signed_at: V1UtcTime
    trusted_time_order_contract_digest: ProductTimeOrderDefinitionBinding


class ProductSnapshotConsumerFields(V1ClosedValue):
    snapshot_signed_at_binding: V1UtcTime
    trusted_time_order_contract_digest_binding: ProductTimeOrderDefinitionBinding


class ProductAtomicTransactionDescriptor(V1ClosedValue):
    """Immutable transaction subject, not a claim that commit already succeeded."""

    transaction_id: V1Identifier
    sequence_key: ProductSequenceKey
    expected_controller_basis_digest: V1Digest
    target_generation: V1Count
    operation: Literal["publish_generation", "consume", "abort"]
    idempotent_command_digest: V1Digest
    authorization_effect: Literal["none"]


class ProductGateProducerFields(V1ClosedValue):
    trusted_time_order_contract_digest: ProductTimeOrderDefinitionBinding
    gate_series_controller_digest: V1Digest
    controller_owned_sequence_head_atomic_commit: ProductAtomicTransactionDescriptor


class ProductAtomicConsumptionRequirement(V1ClosedValue):
    """Future consuming CAS is a checkpoint obligation, never a preregistered result."""

    sequence_key: ProductSequenceKey
    target_generation: V1Count
    operation: Literal["consume"]
    expected_controller_selection: Literal["same_authenticated_committed_revision_at_checkpoint"]
    command_identity_policy_digest: V1Digest
    required_acceptance: Literal["exactly_one_independent_gate_generation_head_acceptance"]
    authorization_effect: Literal["none"]


class ProductGateConsumerFields(V1ClosedValue):
    trusted_time_order_contract_digest_binding: ProductTimeOrderDefinitionBinding
    gate_series_controller_digest_binding: V1Digest
    controller_owned_sequence_head_atomic_consumption: ProductAtomicConsumptionRequirement


class ProductOptionalProducerFields(V1ClosedValue):
    product_threshold_definition_digest: ProductArtifactBinding
    optional_train_start_threshold_evaluation_digest: ProductArtifactBinding


class ProductOptionalConsumerFields(V1ClosedValue):
    product_threshold_definition_digest_binding: ProductArtifactBinding
    optional_train_start_threshold_evaluation_digest_binding: ProductArtifactBinding


class ProductConsumerRegistration(V1ClosedValue):
    registration_id: V1Identifier
    producer: ProductWorkLocation
    consumer: ProductWorkLocation
    gate_purpose: ProductGatePurpose
    decision_subject_digest: V1Digest
    source_subject_digest: V1Digest
    authority_profile: Literal["product-go-no-go-authority/v1"]


class ProductGateProducerConsumerBinding(_ProductScopedArtifact):
    contract_id: Literal["product-gate-producer-consumer-binding/v1"]
    artifact_kind: Literal["product-gate-producer-consumer-binding"]
    producer: ProductWorkLocation
    consumer: ProductWorkLocation
    source_subject_digest: V1Digest
    authority_profile: Literal["product-go-no-go-authority/v1"]
    evidence_producer_identity: V1Identifier
    decision_signer_identity: V1Identifier
    snapshot_producer_required_fields: ProductSnapshotProducerFields
    snapshot_consumer_required_fields: ProductSnapshotConsumerFields
    gate_producer_required_fields: ProductGateProducerFields
    gate_consumer_required_fields: ProductGateConsumerFields
    optional_train_producer_required_fields: ProductOptionalProducerFields | None
    optional_train_consumer_required_fields: ProductOptionalConsumerFields | None
    wrong_missing_or_cross_purpose_binding_disposition: Literal["invalid"]
    consumer_registry_digest: V1Digest
    consumer_registry: Annotated[
        V1Tuple[ProductConsumerRegistration], Field(min_length=1, max_length=4096)
    ]

    @model_validator(mode="after")
    def _producer_consumer(self) -> ProductGateProducerConsumerBinding:
        if self.evidence_producer_identity == self.decision_signer_identity:
            raise ValueError("product evidence producer cannot sign its own decision")
        _unique_ordered(
            tuple(row.registration_id for row in self.consumer_registry),
            label="product consumer registry",
        )
        if not any(
            row.producer == self.producer
            and row.consumer == self.consumer
            and row.gate_purpose == self.gate_purpose
            and row.decision_subject_digest == self.decision_subject_digest
            and row.source_subject_digest == self.source_subject_digest
            and row.authority_profile == self.authority_profile
            for row in self.consumer_registry
        ):
            raise ValueError("unknown or cross-purpose producer/consumer pair is invalid")
        if (
            self.snapshot_producer_required_fields.snapshot_signed_at
            != self.snapshot_consumer_required_fields.snapshot_signed_at_binding
            or self.snapshot_producer_required_fields.trusted_time_order_contract_digest
            != self.snapshot_consumer_required_fields.trusted_time_order_contract_digest_binding
        ):
            raise ValueError("snapshot producer/consumer bindings differ")
        producer, consumer = self.gate_producer_required_fields, self.gate_consumer_required_fields
        if (
            producer.trusted_time_order_contract_digest
            != consumer.trusted_time_order_contract_digest_binding
            or producer.gate_series_controller_digest
            != consumer.gate_series_controller_digest_binding
        ):
            raise ValueError("gate producer/consumer bindings differ")
        publication = producer.controller_owned_sequence_head_atomic_commit
        consumption = consumer.controller_owned_sequence_head_atomic_consumption
        expected_key = ProductSequenceKey(
            gate_purpose=self.gate_purpose,
            decision_subject_digest=self.decision_subject_digest,
            target_sprint=self.target_sprint_and_train.target_sprint,
            target_train=self.target_sprint_and_train.target_train,
        )
        if (
            publication.sequence_key != expected_key
            or consumption.sequence_key != expected_key
            or publication.operation != "publish_generation"
            or consumption.operation != "consume"
            or publication.target_generation != consumption.target_generation
            or publication.expected_controller_basis_digest
            != producer.gate_series_controller_digest
        ):
            raise ValueError(
                "producer/consumer descriptors have wrong scope, operation, or generation"
            )
        if self.gate_purpose == "optional_train_start":
            if (
                self.optional_train_producer_required_fields is None
                or self.optional_train_consumer_required_fields is None
            ):
                raise ValueError("optional train needs both explicit producer/consumer bindings")
            if (
                self.optional_train_producer_required_fields.product_threshold_definition_digest
                != (
                    self.optional_train_consumer_required_fields
                ).product_threshold_definition_digest_binding
                or (
                    self.optional_train_producer_required_fields
                ).optional_train_start_threshold_evaluation_digest
                != (
                    self.optional_train_consumer_required_fields
                ).optional_train_start_threshold_evaluation_digest_binding
            ):
                raise ValueError("optional producer/consumer threshold bindings differ")
        elif (
            self.optional_train_producer_required_fields is not None
            or self.optional_train_consumer_required_fields is not None
        ):
            raise ValueError("cross-purpose optional binding is invalid")
        return self


class ProductBootstrapControllerConfiguration(V1ClosedValue):
    """Nonauthorizing immutable G0 proposal; it is never an EMPTY/OPEN state."""

    basis_kind: Literal["bootstrap_configuration"]
    bootstrap_configuration_digest: V1Digest
    series_id: V1Identifier
    sequence_key: ProductSequenceKey
    controller_authority: ProductSigningAuthority
    backend_descriptor_digest: V1Digest
    atomic_generation_zero_transaction_id: V1Identifier
    authorization_effect: Literal["none"]


class ProductCommittedControllerProjection(V1ClosedValue):
    controller_digest: V1Digest
    series_id: V1Identifier
    sequence_key: ProductSequenceKey
    controller_revision: V1Count
    generation: V1Count
    gate_digest: V1Digest
    state: ProductControllerState


class ProductPriorCommittedController(ProductCommittedControllerProjection):
    basis_kind: Literal["prior_committed_controller"]
    state: Literal["OPEN"]
    authenticated_controller_readback: ProductEvidenceBinding


ProductControllerBasis: TypeAlias = Annotated[
    ProductBootstrapControllerConfiguration | ProductPriorCommittedController,
    Field(discriminator="basis_kind"),
]


class ProductGenerationIdentity(V1ClosedValue):
    generation: V1Count
    generation_digest: V1Digest
    gate_digest: V1Digest
    controller_digest: V1Digest


class ProductGateAcceptanceRequirement(V1ClosedValue):
    """Detached receipt subject declaration; no future receipt digest is an input."""

    receipt_type: Literal["product_gate_acceptance"]
    cardinality: Literal["exactly_one"]
    required_subjects: Literal["exact_gate_generation_and_sequence_head"]
    independent_reviewer_role: V1Identifier
    evidence_producer_identity: V1Identifier
    decision_signer_identity: V1Identifier
    required_reviewer_identity: V1Identifier
    acceptance_policy_digest: V1Digest

    @model_validator(mode="after")
    def _distinct(self) -> ProductGateAcceptanceRequirement:
        if (
            len(
                {
                    self.evidence_producer_identity,
                    self.decision_signer_identity,
                    self.required_reviewer_identity,
                }
            )
            != 3
        ):
            raise ValueError(
                "product acceptance reviewer, producer and gate signer must be distinct"
            )
        return self


class ProductGateGeneration(_ProductScopedArtifact):
    contract_id: Literal["product-gate-generation/v1"]
    artifact_kind: Literal["product-gate-generation"]
    series_id: V1Identifier
    generation: V1Count
    parent_generation: ProductGenerationIdentity | None
    gate_record: ProductArtifactBinding
    recomputed_snapshot: ProductArtifactBinding
    recomputed_applicable_evaluation: ProductArtifactBinding
    fresh_evidence_cutoff: V1UtcTime
    recomputation_evidence: ProductEvidenceBinding
    gate_signature_envelope_digest: V1Digest
    independent_acceptance_requirement: ProductGateAcceptanceRequirement
    controller_basis: ProductControllerBasis
    atomic_publication_transaction: ProductAtomicTransactionDescriptor
    accepted_status: Literal["accepted"]
    supersession: Literal["current", "superseded"]
    subject_work_package_id: V1Identifier

    @model_validator(mode="after")
    def _generation_chain(self) -> ProductGateGeneration:
        if (
            self.gate_record.contract_id != "product-gate-record/v1"
            or self.recomputed_snapshot.contract_id != "product-evidence-snapshot/v1"
        ):
            raise ValueError("generation has wrong gate/snapshot contract")
        expected_evaluation = (
            "optional-train-start-threshold-evaluation/v1"
            if self.gate_purpose == "optional_train_start"
            else "product-exposure-floor-evaluation/v1"
        )
        if self.recomputed_applicable_evaluation.contract_id != expected_evaluation:
            raise ValueError("generation applicable evaluation has wrong contract for its purpose")
        if self.generation == 0:
            if self.parent_generation is not None or not isinstance(
                self.controller_basis, ProductBootstrapControllerConfiguration
            ):
                raise ValueError(
                    "generation zero needs explicit null parent and immutable"
                    " bootstrap configuration"
                )
            basis_digest = self.controller_basis.bootstrap_configuration_digest
            if (
                self.atomic_publication_transaction.transaction_id
                != self.controller_basis.atomic_generation_zero_transaction_id
            ):
                raise ValueError("G0 transaction does not match bootstrap proposal")
        else:
            if self.parent_generation is None or not isinstance(
                self.controller_basis, ProductPriorCommittedController
            ):
                raise ValueError(
                    "successor needs exact parent generation and prior committed OPEN controller"
                )
            if (
                self.generation != self.parent_generation.generation + 1
                or self.controller_basis.generation != self.parent_generation.generation
                or self.controller_basis.gate_digest != self.parent_generation.gate_digest
                or self.controller_basis.controller_digest
                != self.parent_generation.controller_digest
            ):
                raise ValueError("generation has a gap or wrong committed predecessor")
            basis_digest = self.controller_basis.controller_digest
        key = self.controller_basis.sequence_key
        if (key.gate_purpose, key.decision_subject_digest, key.target_sprint, key.target_train) != (
            self.gate_purpose,
            self.decision_subject_digest,
            self.target_sprint_and_train.target_sprint,
            self.target_sprint_and_train.target_train,
        ) or self.atomic_publication_transaction.sequence_key != key:
            raise ValueError("generation transaction/basis immutable scope mismatch")
        if (
            self.controller_basis.series_id != self.series_id
            or self.atomic_publication_transaction.expected_controller_basis_digest != basis_digest
            or self.atomic_publication_transaction.target_generation != self.generation
            or self.atomic_publication_transaction.operation != "publish_generation"
        ):
            raise ValueError("generation controller/atomic transaction mismatch")
        return self


class ProductControllerCoPublicationRequirement(V1ClosedValue):
    sequence_head_relationship: Literal["same_committed_controller_revision"]
    independent_acceptance: Literal["exactly_one_detached_product_gate_acceptance"]
    transaction_visibility: Literal["all_or_nothing"]
    idempotency: Literal["same_id_same_bytes_same_result_changed_bytes_invalid"]


class ProductGateSeriesController(_ProductScopedArtifact):
    contract_id: Literal["product-gate-series-controller/v1"]
    artifact_kind: Literal["product-gate-series-controller"]
    series_id: V1Identifier
    sequence_key: ProductSequenceKey
    controller_revision: V1Count
    state: ProductControllerState
    generation: V1Count
    accepted_generation: ProductArtifactBinding
    gate_digest: V1Digest
    expected_predecessor: ProductPriorCommittedController | None
    bootstrap_configuration: ProductBootstrapControllerConfiguration | None
    controller_authority: ProductSigningAuthority
    append_only_cas_backend_descriptor_digest: V1Digest
    committed_transaction: ProductAtomicTransactionDescriptor
    co_publication_requirement: ProductControllerCoPublicationRequirement

    @model_validator(mode="after")
    def _controller_revision(self) -> ProductGateSeriesController:
        if self.accepted_generation.contract_id != "product-gate-generation/v1":
            raise ValueError("controller must bind exact accepted generation")
        if self.expected_predecessor is None:
            if (
                self.bootstrap_configuration is None
                or self.controller_revision != 0
                or self.generation != 0
                or self.state != "OPEN"
            ):
                raise ValueError(
                    "genesis commits OPEN(0) with immutable bootstrap basis, never an EMPTY state"
                )
            if (
                self.committed_transaction.transaction_id
                != self.bootstrap_configuration.atomic_generation_zero_transaction_id
            ):
                raise ValueError("G0 controller transaction does not match bootstrap proposal")
            expected = self.bootstrap_configuration.bootstrap_configuration_digest
        else:
            if (
                self.bootstrap_configuration is not None
                or self.controller_revision <= self.expected_predecessor.controller_revision
            ):
                raise ValueError(
                    "controller successor needs strictly earlier committed predecessor"
                )
            expected = self.expected_predecessor.controller_digest
            if self.state == "OPEN" and self.generation != self.expected_predecessor.generation + 1:
                raise ValueError("OPEN successor must advance exactly one accepted generation")
            if self.state in {"CONSUMED", "ABORTED"} and (
                self.generation != self.expected_predecessor.generation
                or self.gate_digest != self.expected_predecessor.gate_digest
            ):
                raise ValueError(
                    "terminal controller transition must retain the exact open generation"
                )
        if (
            self.committed_transaction.expected_controller_basis_digest != expected
            or self.committed_transaction.target_generation != self.generation
        ):
            raise ValueError("controller transaction expected basis/generation mismatch")
        expected_operation = {
            "OPEN": "publish_generation",
            "CONSUMED": "consume",
            "ABORTED": "abort",
        }[self.state]
        if self.committed_transaction.operation != expected_operation:
            raise ValueError("controller transaction operation differs from terminal/open state")
        if self.committed_transaction.sequence_key != self.sequence_key:
            raise ValueError("controller transaction sequence key differs")
        predecessor_basis = (
            self.expected_predecessor
            if self.expected_predecessor is not None
            else self.bootstrap_configuration
        )
        if (
            predecessor_basis is None
            or predecessor_basis.sequence_key != self.sequence_key
            or predecessor_basis.series_id != self.series_id
        ):
            raise ValueError("controller predecessor/bootstrap immutable series scope differs")
        key = self.sequence_key
        if (key.gate_purpose, key.decision_subject_digest, key.target_sprint, key.target_train) != (
            self.gate_purpose,
            self.decision_subject_digest,
            self.target_sprint_and_train.target_sprint,
            self.target_sprint_and_train.target_train,
        ):
            raise ValueError("controller sequence key differs from immutable scope")
        return self


class ProductGateSequenceHead(V1Artifact):
    contract_id: Literal["product-gate-sequence-head/v1"]
    artifact_kind: Literal["product-gate-sequence-head"]
    self_digest: V1Digest
    signature_envelope: V1Digest
    sequence_key: ProductSequenceKey
    scope_digest: V1Digest
    controller_digest: V1Digest
    controller_revision: V1Count
    generation: V1Count
    generation_binding: ProductArtifactBinding
    gate_digest: V1Digest
    predecessor_gate_digest: V1Digest | None
    state: ProductControllerState
    authenticated_controller_projection: ProductCommittedControllerProjection

    @model_validator(mode="after")
    def _same_committed_projection(self) -> ProductGateSequenceHead:
        projection = self.authenticated_controller_projection
        if (
            projection.controller_digest,
            projection.controller_revision,
            projection.generation,
            projection.gate_digest,
            projection.sequence_key,
            projection.state,
        ) != (
            self.controller_digest,
            self.controller_revision,
            self.generation,
            self.gate_digest,
            self.sequence_key,
            self.state,
        ):
            raise ValueError(
                "sequence head must project the same authenticated controller revision"
            )
        if self.generation_binding.contract_id != "product-gate-generation/v1":
            raise ValueError("sequence head must bind exact generation")
        if (self.generation == 0) != (self.predecessor_gate_digest is None):
            raise ValueError(
                "head genesis predecessor must be explicit null and later heads require predecessor"
            )
        return self


class ProductPilotGateBasis(V1ClosedValue):
    gate_purpose: Literal["pilot_start"]
    required_source: Literal["exact_preview_publication_receipt_and_stable_pilot_scope"]
    preview_publication: ProductArtifactBinding
    stable_pilot_scope_digest: V1Digest
    source_subject_digest: V1Digest


class ProductGaGateBasis(V1ClosedValue):
    gate_purpose: Literal["ga_ship"]
    required_source: Literal["exact_candidate_manifest_qualification_and_pilot_bundle"]
    candidate_manifest: ProductArtifactBinding
    qualification: ProductArtifactBinding
    pilot_bundle: ProductArtifactBinding
    source_subject_digest: V1Digest


class ProductOptionalGateBasis(V1ClosedValue):
    gate_purpose: Literal["optional_train_start"]
    required_source: Literal["published_predecessor_GA_release_head_and_external_commit_proof"]
    published_predecessor: ProductPublishedBasis
    source_subject_digest: V1Digest


ProductGateBasis: TypeAlias = Annotated[
    ProductPilotGateBasis | ProductGaGateBasis | ProductOptionalGateBasis,
    Field(discriminator="gate_purpose"),
]


class ProductGateSnapshotBinding(V1ClosedValue):
    snapshot: ProductArtifactBinding
    snapshot_role: Literal["gate_evidence"]
    evidence_cutoff: V1UtcTime
    snapshot_signed_at: V1UtcTime
    evidence_producer_identity: V1Identifier
    threshold_definition: ProductArtifactBinding
    trusted_time_order_contract_digest: ProductTimeOrderDefinitionBinding


class ProductApplicableEvaluation(V1ClosedValue):
    evaluation: ProductArtifactBinding
    threshold_definition: ProductArtifactBinding
    overall_result: ProductOverallResult
    criterion_results: Annotated[
        V1Tuple[ProductCriterionResult], Field(min_length=1, max_length=256)
    ]


class ProductSeriesGeneration(V1ClosedValue):
    gate_series_id: V1Identifier
    generation: V1Count
    predecessor_gate_digest: V1Digest | None

    @model_validator(mode="after")
    def _predecessor(self) -> ProductSeriesGeneration:
        if (self.generation == 0) != (self.predecessor_gate_digest is None):
            raise ValueError(
                "G0 predecessor must be explicit null; later gate requires predecessor"
            )
        return self


class ProductDecisionAuthority(V1ClosedValue):
    authority: ProductAuthority
    evidence_producer_identity: V1Identifier

    @model_validator(mode="after")
    def _separate(self) -> ProductDecisionAuthority:
        if self.authority.issuer_id == self.evidence_producer_identity:
            raise ValueError("evidence producer cannot be product decision signer")
        return self


class ProductDecisionAndReason(V1ClosedValue):
    decision: Literal["proceed", "defer", "reorder", "retire"]
    reason_codes: Annotated[V1Tuple[V1Identifier], Field(min_length=0, max_length=64)]
    reasons: Annotated[V1Tuple[V1Reason], Field(min_length=0, max_length=64)]
    signed_train_amendment: ProductEvidenceBinding | None

    @model_validator(mode="after")
    def _reasons(self) -> ProductDecisionAndReason:
        if self.decision != "proceed" and (not self.reason_codes or not self.reasons):
            raise ValueError(
                "non-proceed product decision needs explicit reason codes and explanations"
            )
        return self


class ProductInvalidatorBinding(V1ClosedValue):
    invalidator: Literal[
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
    ]
    bound_state_digest: V1Digest
    invalidation_policy_digest: V1Digest


class ProductGateRecord(_ProductScopedArtifact):
    contract_id: Literal["product-gate-record/v1"]
    artifact_kind: Literal["product-gate-record"]
    basis_mode_and_source_subject_digest: ProductGateBasis
    evidence_snapshot_digest_and_cutoff: ProductGateSnapshotBinding
    applicable_exposure_floor_or_threshold_evaluation_digest: ProductApplicableEvaluation
    threshold_definition: ProductArtifactBinding
    producer_consumer_binding: ProductArtifactBinding
    trusted_time_order_contract_digest: ProductTimeOrderDefinitionBinding
    trusted_time_order_observation: ProductGateTrustedTimeOrder
    gate_series_controller_digest: V1Digest
    controller_basis: ProductControllerBasis
    controller_owned_sequence_head_atomic_commit: ProductAtomicTransactionDescriptor
    issue_and_expiry: ProductIssueExpiry
    gate_series_id_generation_and_predecessor_gate_digest: ProductSeriesGeneration
    issuer_role_competence_signature_and_identity_separation: ProductDecisionAuthority
    stable_pilot_post_publication_observation_bundle_digest_when_applicable: (
        ProductEvidenceBinding | None
    )
    decision_and_reason: ProductDecisionAndReason
    invalidators: Annotated[V1Tuple[ProductInvalidatorBinding], Field(min_length=12, max_length=12)]

    @model_validator(mode="after")
    def _gate_consistency(self) -> ProductGateRecord:
        basis = self.basis_mode_and_source_subject_digest
        if basis.gate_purpose != self.gate_purpose:
            raise ValueError("gate basis has a different purpose")
        if (
            isinstance(basis, ProductPilotGateBasis)
            and basis.preview_publication.contract_id != "preview-publication/v1"
        ):
            raise ValueError("pilot gate must bind exact preview-publication receipt")
        if isinstance(basis, ProductGaGateBasis) and (
            basis.candidate_manifest.contract_id,
            basis.qualification.contract_id,
            basis.pilot_bundle.contract_id,
        ) != ("release-candidate-manifest/v1", "qualification-bundle/v1", "pilot-bundle/v1"):
            raise ValueError("GA gate requires exact candidate/qualification/pilot bindings")
        snapshot = self.evidence_snapshot_digest_and_cutoff
        evaluation = self.applicable_exposure_floor_or_threshold_evaluation_digest
        if (
            snapshot.snapshot.contract_id != "product-evidence-snapshot/v1"
            or self.threshold_definition.contract_id != "product-threshold-definition/v1"
            or self.producer_consumer_binding.contract_id
            != "product-gate-producer-consumer-binding/v1"
        ):
            raise ValueError("gate dependency contract mismatch")
        if (
            snapshot.threshold_definition != self.threshold_definition
            or evaluation.threshold_definition != self.threshold_definition
        ):
            raise ValueError("gate, snapshot and evaluation bind different threshold definitions")
        expected_evaluation = (
            "optional-train-start-threshold-evaluation/v1"
            if self.gate_purpose == "optional_train_start"
            else "product-exposure-floor-evaluation/v1"
        )
        if evaluation.evaluation.contract_id != expected_evaluation:
            raise ValueError("gate evaluation is wrong for its purpose")
        decision = self.decision_and_reason
        if self.gate_purpose != "optional_train_start" and decision.decision not in {
            "proceed",
            "defer",
        }:
            raise ValueError("pilot/GA gate cannot reorder or retire")
        if decision.decision == "proceed" and (
            evaluation.overall_result != "SATISFIED"
            or any(row.result != "SATISFIED" for row in evaluation.criterion_results)
        ):
            raise ValueError("proceed requires satisfied evidence and every criterion")
        if evaluation.overall_result == "INSUFFICIENT_EXPOSURE" and (
            decision.decision != "defer" or "INSUFFICIENT_EXPOSURE" not in decision.reason_codes
        ):
            raise ValueError("missing exposure requires defer/INSUFFICIENT_EXPOSURE")
        if evaluation.overall_result == "THRESHOLD_MISS" and (
            decision.decision != "defer" or "THRESHOLD_MISS" not in decision.reason_codes
        ):
            raise ValueError("threshold miss requires defer/THRESHOLD_MISS")
        authority = self.issuer_role_competence_signature_and_identity_separation
        if authority.evidence_producer_identity != snapshot.evidence_producer_identity:
            raise ValueError("gate signer separation binds a different evidence producer")
        if self.gate_purpose == "pilot_start":
            if self.stable_pilot_post_publication_observation_bundle_digest_when_applicable is None:
                raise ValueError("pilot gate needs post-publication observation bundle")
        elif (
            self.stable_pilot_post_publication_observation_bundle_digest_when_applicable is not None
        ):
            raise ValueError("nonpilot gate cannot reuse pilot observation bundle")
        times = self.trusted_time_order_observation
        expected_time_digest = raw_v1_root_digest(
            times.contract_id, times.model_dump(mode="json", by_alias=True)
        )
        if times.self_digest != expected_time_digest:
            raise ValueError("embedded trusted time order self-digest differs from its projection")
        if (
            times.contract_definition != self.trusted_time_order_contract_digest
            or snapshot.trusted_time_order_contract_digest
            != self.trusted_time_order_contract_digest
        ):
            raise ValueError(
                "snapshot, gate and observed time order bind different immutable"
                " contract definitions"
            )
        if times.threshold_definition != self.threshold_definition:
            raise ValueError("gate trusted-time record binds a different threshold definition")
        if (
            times.gate_purpose != self.gate_purpose
            or times.decision_subject_digest != self.decision_subject_digest
            or times.target_sprint_and_train != self.target_sprint_and_train
            or times.scope_digest != self.scope_digest
            or times.evidence_cutoff != snapshot.evidence_cutoff
            or times.snapshot_signed_at != snapshot.snapshot_signed_at
            or times.gate_issued_at != self.issue_and_expiry.issued_at
            or times.gate_expires_at != self.issue_and_expiry.expires_at
        ):
            raise ValueError("gate/evidence/time-order bindings differ")
        if isinstance(basis, ProductOptionalGateBasis) and (
            times.already_committed_predecessor_basis != basis.published_predecessor
        ):
            raise ValueError(
                "optional gate and trusted time order bind different published predecessors"
            )
        maximum = 259_200 if self.gate_purpose == "ga_ship" else 604_800
        if (
            _elapsed_microseconds(self.issue_and_expiry.issued_at, self.issue_and_expiry.expires_at)
            > maximum * 1_000_000
            or _elapsed_microseconds(snapshot.evidence_cutoff, self.issue_and_expiry.expires_at)
            > maximum * 1_000_000
        ):
            raise ValueError("expiry cannot extend record or cutoff freshness maximum")
        series = self.gate_series_id_generation_and_predecessor_gate_digest
        if self.controller_basis.series_id != series.gate_series_id:
            raise ValueError("gate controller series differs")
        if isinstance(self.controller_basis, ProductBootstrapControllerConfiguration):
            expected = self.controller_basis.bootstrap_configuration_digest
            if series.generation != 0:
                raise ValueError("bootstrap configuration can be basis only for G0")
            if (
                self.controller_owned_sequence_head_atomic_commit.transaction_id
                != self.controller_basis.atomic_generation_zero_transaction_id
            ):
                raise ValueError("G0 gate transaction does not match bootstrap proposal")
        else:
            expected = self.controller_basis.controller_digest
            if (
                series.generation != self.controller_basis.generation + 1
                or series.predecessor_gate_digest != self.controller_basis.gate_digest
            ):
                raise ValueError(
                    "gate successor must bind exact prior committed controller generation"
                )
        key = self.controller_basis.sequence_key
        if (key.gate_purpose, key.decision_subject_digest, key.target_sprint, key.target_train) != (
            self.gate_purpose,
            self.decision_subject_digest,
            self.target_sprint_and_train.target_sprint,
            self.target_sprint_and_train.target_train,
        ):
            raise ValueError("gate controller immutable scope differs")
        transaction = self.controller_owned_sequence_head_atomic_commit
        if transaction.sequence_key != key:
            raise ValueError("gate transaction sequence key differs")
        if (
            self.gate_series_controller_digest != expected
            or transaction.expected_controller_basis_digest != expected
            or transaction.target_generation != series.generation
            or transaction.operation != "publish_generation"
        ):
            raise ValueError("gate controller basis/transaction mismatch")
        expected_invalidators = {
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
        }
        kinds = tuple(row.invalidator for row in self.invalidators)
        _unique_ordered(kinds, label="product invalidators")
        if set(kinds) != expected_invalidators:
            raise ValueError("gate omitted a required immediate invalidator")
        return self
