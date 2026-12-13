"""Closed bounded production dispatch context data; no generator or work-start authority."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Annotated, Literal, Protocol, Self, TypeAlias

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    StrictBool,
    StringConstraints,
    model_validator,
)

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1PositiveCount,
    V1Reason,
    V1Tuple,
    V1UtcTime,
    raw_v1_root_digest,
)
from agent_assure.schema.v1_digest_graph import V1DigestGraph, V1ExternalReference

DISPATCH_MAX_BYTES = 2_097_152
DISPATCH_MAX_SLICES = 256
DISPATCH_MAX_SLICE_BYTES = 262_144
DISPATCH_MAX_RECEIPTS = 512
DISPATCH_MAX_FILES = 256
DISPATCH_MAX_COMMANDS = 64
DISPATCH_MAX_STOPS = 128


def _dispatch_false(value: object) -> object:
    if type(value) is not bool or value is not False:
        raise ValueError("dispatch command transport requires actual boolean false")
    return value


def _portable_path(value: str) -> str:
    if any(part in {"", ".", ".."} or part.endswith((".", " ")) for part in value.split("/")):
        raise ValueError("dispatch paths require canonical nonempty relative components")
    if "\\" in value or ":" in value or not value.isascii():
        raise ValueError("dispatch paths require the declared portable ASCII profile")
    for part in value.split("/"):
        base = part.split(".", 1)[0].upper()
        if base in {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
        }:
            raise ValueError("dispatch path contains a platform alias")
    return value


DispatchPath: TypeAlias = Annotated[
    V1Identifier,
    StringConstraints(pattern=r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$"),
    AfterValidator(_portable_path),
]
SourceCommit: TypeAlias = Annotated[
    str, StringConstraints(strict=True, min_length=40, max_length=40, pattern=r"^[0-9a-f]{40}$")
]
DispatchArgument: TypeAlias = Annotated[str, StringConstraints(strict=True, max_length=8192)]


def _external_role(reference: V1ExternalReference, *roles: str) -> None:
    if reference.dependency_kind not in roles:
        raise ValueError("dispatch reference has the wrong exact dependency role")


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


class DispatchSource(V1ClosedValue):
    path: DispatchPath
    revision: V1Identifier
    sha256: V1Digest
    size_bytes: V1PositiveCount
    exact_source_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_source_identity(self) -> Self:
        _external_role(self.exact_source_reference, "source-ledger", "build")
        if self.exact_source_reference.digest_basis != "exact-file-bytes" or (
            self.exact_source_reference.digest != self.sha256
        ):
            raise ValueError("dispatch full-source reference differs from original bytes")
        return self


class DispatchSourceSlice(V1ClosedValue):
    slice_id: V1Identifier
    source_path: DispatchPath
    normative_section_id: V1Identifier
    start_byte: V1Count
    end_byte_exclusive: V1Count
    length_bytes: Annotated[int, Field(strict=True, ge=1, le=DISPATCH_MAX_SLICE_BYTES)]
    sha256: V1Digest
    utf8: Annotated[
        str, StringConstraints(strict=True, min_length=1, max_length=DISPATCH_MAX_SLICE_BYTES)
    ]

    @model_validator(mode="after")
    def require_original_exact_slice_bytes(self) -> Self:
        raw = self.utf8.encode("utf-8")
        if len(raw) != self.length_bytes or len(raw) > DISPATCH_MAX_SLICE_BYTES:
            raise ValueError("DISPATCH_CONTEXT_LIMIT_EXCEEDED or wrong slice byte count")
        if self.end_byte_exclusive != self.start_byte + self.length_bytes:
            raise ValueError("dispatch source offsets and length differ")
        if self.sha256 != "sha256:" + hashlib.sha256(raw).hexdigest():
            raise ValueError("dispatch source slice digest differs")
        return self


def _require_consistent_overlapping_slices(rows: tuple[DispatchSourceSlice, ...]) -> None:
    # The prior slice with greatest end covers every overlap with the next start.
    covered_start = covered_end = 0
    covered = memoryview(b"")
    for row in sorted(rows, key=lambda item: item.start_byte):
        body = memoryview(row.utf8.encode("utf-8"))
        if row.start_byte < covered_end:
            start = row.start_byte - covered_start
            overlap = min(row.end_byte_exclusive, covered_end) - row.start_byte
            if covered[start : start + overlap] != body[:overlap]:
                raise ValueError("overlapping dispatch source slices disagree on original bytes")
        if row.end_byte_exclusive > covered_end:
            covered_start, covered_end = row.start_byte, row.end_byte_exclusive
            covered = body
        del body


class DispatchOccurrence(V1ClosedValue):
    ticket_id: V1Identifier
    sprint: V1Identifier
    release: V1Identifier
    profile_id: V1Identifier
    candidate_id: V1Identifier
    profile_instance_id: V1Identifier
    independently_adopted_expectation_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_actual_production_occurrence(self) -> Self:
        _external_role(self.independently_adopted_expectation_reference, "policy")
        return self


class DispatchReceiptReference(V1ClosedValue):
    receipt_id: V1Identifier
    prerequisite_id: V1Identifier
    purpose: V1Identifier
    subject_id: V1Identifier
    subject_digest: V1Digest
    issuer_person_id: V1Identifier
    issuer_role: V1Identifier
    competence_scope: V1Identifier
    valid_from_utc: V1UtcTime
    valid_until_utc: V1UtcTime
    receipt_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_finite_receipt_interval(self) -> Self:
        _external_role(self.receipt_reference, "policy", "trust")
        if _time(self.valid_from_utc) >= _time(self.valid_until_utc):
            raise ValueError("dispatch prerequisite validity is empty or reversed")
        return self


class DispatchAllowedFile(V1ClosedValue):
    path: DispatchPath
    operation: Literal["create", "modify"]
    baseline_sha256: V1Digest | None
    baseline_size_bytes: V1Count | None
    purpose: V1Reason
    generated_resource: StrictBool
    frozen_resource: StrictBool
    resource_review_reference: V1ExternalReference | None

    @model_validator(mode="after")
    def require_explicit_file_baseline(self) -> Self:
        present = self.baseline_sha256 is not None and self.baseline_size_bytes is not None
        absent = self.baseline_sha256 is None and self.baseline_size_bytes is None
        if (self.operation == "modify" and not present) or (
            self.operation == "create" and not absent
        ):
            raise ValueError("file operation needs its exact baseline or explicit create nulls")
        if self.frozen_resource and self.resource_review_reference is None:
            raise ValueError("freezing a generated resource needs its exact reviewed bytes")
        if self.resource_review_reference is not None:
            _external_role(self.resource_review_reference, "policy", "source-ledger")
        return self


class DispatchCommand(V1ClosedValue):
    command_id: V1Identifier
    executable_reference: V1ExternalReference
    argv: Annotated[V1Tuple[DispatchArgument], Field(min_length=1, max_length=256)]
    shell: Annotated[Literal[False], BeforeValidator(_dispatch_false)]
    candidate_code: StrictBool
    privilege_policy_reference: V1ExternalReference
    work_profile_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_command_profile(self) -> Self:
        _external_role(self.executable_reference, "build", "method")
        _external_role(self.privilege_policy_reference, "policy")
        _external_role(self.work_profile_reference, "policy")
        if any(len(value.encode("utf-8")) > 8192 for value in self.argv):
            raise ValueError("dispatch command argument exceeds its UTF-8 byte bound")
        return self


class DispatchWorkLimits(V1ClosedValue):
    memory_bytes: V1PositiveCount
    wall_seconds: V1PositiveCount
    owned_output_bytes: V1PositiveCount
    operations: V1PositiveCount
    implementation_streams: V1PositiveCount
    top_level_test_processes: V1PositiveCount
    approved_profile_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_actual_limit_profile(self) -> Self:
        _external_role(self.approved_profile_reference, "policy")
        return self


class DispatchStopCondition(V1ClosedValue):
    stop_id: V1Identifier
    source_slice_ids: Annotated[
        V1Tuple[V1Identifier], Field(min_length=1, max_length=DISPATCH_MAX_SLICES)
    ]
    exact_rule: V1Reason

    @model_validator(mode="after")
    def require_unique_slice_set(self) -> Self:
        if self.source_slice_ids != tuple(
            sorted(set(self.source_slice_ids), key=lambda value: value.encode("utf-8"))
        ):
            raise ValueError("stop-condition slice set requires unique UTF-8 byte order")
        return self


class DispatchLazyRetrieval(V1ClosedValue):
    material_id: V1Identifier
    source_path: DispatchPath
    start_byte: V1Count
    length_bytes: V1PositiveCount
    sha256: V1Digest
    required_before_operation: V1Identifier
    exact_source_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_retrieval_binding(self) -> Self:
        _external_role(self.exact_source_reference, "source-ledger", "build")
        if self.exact_source_reference.digest_basis != "exact-file-bytes":
            raise ValueError("lazy retrieval requires an exact original-source byte binding")
        return self


class DispatchAccountability(V1ClosedValue):
    owner_person_id: V1Identifier
    implementation_agents: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=16)]
    reviewer_person_id: V1Identifier
    reviewer_competence_reference: V1ExternalReference
    approval_mode: V1Identifier
    assignment_capacity_reference: V1ExternalReference
    conflict_reference: V1ExternalReference
    assigned_checkout_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_actual_accountability_bindings(self) -> Self:
        for reference in (
            self.reviewer_competence_reference,
            self.assignment_capacity_reference,
            self.conflict_reference,
            self.assigned_checkout_reference,
        ):
            _external_role(reference, "policy", "trust", "source-ledger")
        if len(set(self.implementation_agents)) != len(self.implementation_agents):
            raise ValueError("dispatch repeats an implementation agent identity")
        return self


class DispatchContext(V1Artifact):
    """Verified projection input data; it does not issue or verify an editing authorization."""

    contract_id: Literal["dispatch-context/v1"]
    artifact_kind: Literal["dispatch-context"]
    dispatch_id: V1Identifier
    self_digest: V1Digest
    scope_digest: V1Digest
    source: DispatchSource
    implementation_source_commit: SourceCommit
    occurrence: DispatchOccurrence
    dispatch_kind: V1Identifier
    work_package_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=256)]
    global_invariant_slice_ids: Annotated[
        V1Tuple[V1Identifier], Field(min_length=1, max_length=256)
    ]
    normative_slices: Annotated[
        V1Tuple[DispatchSourceSlice], Field(min_length=1, max_length=DISPATCH_MAX_SLICES)
    ]
    accepted_adr_references: Annotated[
        V1Tuple[V1ExternalReference], Field(min_length=1, max_length=256)
    ]
    direct_prerequisite_ids: Annotated[
        V1Tuple[V1Identifier], Field(max_length=DISPATCH_MAX_RECEIPTS)
    ]
    transitive_prerequisite_ids: Annotated[
        V1Tuple[V1Identifier], Field(max_length=DISPATCH_MAX_RECEIPTS)
    ]
    prerequisite_receipts: Annotated[
        V1Tuple[DispatchReceiptReference], Field(max_length=DISPATCH_MAX_RECEIPTS)
    ]
    semantic_seed_slice_ids: Annotated[V1Tuple[V1Identifier], Field(max_length=DISPATCH_MAX_SLICES)]
    allowed_files: Annotated[
        V1Tuple[DispatchAllowedFile], Field(min_length=1, max_length=DISPATCH_MAX_FILES)
    ]
    commands: Annotated[
        V1Tuple[DispatchCommand], Field(min_length=1, max_length=DISPATCH_MAX_COMMANDS)
    ]
    work_limits: DispatchWorkLimits
    stop_conditions: Annotated[
        V1Tuple[DispatchStopCondition], Field(min_length=1, max_length=DISPATCH_MAX_STOPS)
    ]
    lazy_retrieval_manifest: Annotated[V1Tuple[DispatchLazyRetrieval], Field(max_length=256)]
    generator_id: V1Identifier
    generator_version: V1Identifier
    generator_reference: V1ExternalReference
    accountability: DispatchAccountability
    issued_at_utc: V1UtcTime
    valid_until_utc: V1UtcTime
    signature_profile: Literal["signature-envelope/v1"]
    signature_policy_reference: V1ExternalReference
    dependency_graph: V1DigestGraph

    @model_validator(mode="after")
    def require_bounded_complete_declared_context(self) -> Self:
        self.dependency_graph.assert_subject(
            contract_id=self.contract_id,
            instance_id=self.dispatch_id,
            scope_digest=self.scope_digest,
        )
        _external_role(self.generator_reference, "build", "method")
        _external_role(self.signature_policy_reference, "policy")
        for reference in self.accepted_adr_references:
            _external_role(reference, "policy", "source-ledger")
        registered = {
            canonical_bytes(node.reference.model_dump(mode="json"))
            for node in self.dependency_graph.nodes
        }
        direct = {
            canonical_bytes(row.target.model_dump(mode="json"))
            for row in self.dependency_graph.subject.dependencies
        }
        pending: list[object] = [
            value
            for key, value in self.__dict__.items()
            if key not in {"self_digest", "dependency_graph"}
        ]
        while pending:
            value = pending.pop()
            if isinstance(value, V1ExternalReference):
                key = canonical_bytes(value.model_dump(mode="json"))
                if key not in registered or key not in direct:
                    raise ValueError("dispatch reference lacks its exact direct graph dependency")
            elif isinstance(value, V1ClosedValue):
                pending.extend(value.__dict__.values())
            elif type(value) is tuple:
                pending.extend(value)
        if _time(self.issued_at_utc) >= _time(self.valid_until_utc):
            raise ValueError("dispatch validity is empty or reversed")
        if any(
            _time(receipt.valid_from_utc) > _time(self.issued_at_utc)
            or _time(receipt.valid_until_utc) < _time(self.valid_until_utc)
            for receipt in self.prerequisite_receipts
        ):
            raise ValueError("dispatch validity exceeds a required prerequisite")
        slices = {row.slice_id: row for row in self.normative_slices}
        if len(slices) != len(self.normative_slices):
            raise ValueError("dispatch repeats a source-slice identity")
        for row in self.normative_slices:
            if (
                row.source_path != self.source.path
                or row.end_byte_exclusive > self.source.size_bytes
            ):
                raise ValueError("dispatch source slice is outside its exact original source")
        _require_consistent_overlapping_slices(self.normative_slices)
        referenced = set(self.global_invariant_slice_ids) | set(self.semantic_seed_slice_ids)
        referenced.update(key for stop in self.stop_conditions for key in stop.source_slice_ids)
        if not referenced <= set(slices):
            raise ValueError("dispatch references a missing normative slice")
        for values in (
            self.work_package_ids,
            self.global_invariant_slice_ids,
            self.direct_prerequisite_ids,
            self.transitive_prerequisite_ids,
            self.semantic_seed_slice_ids,
        ):
            if values != tuple(sorted(set(values), key=lambda value: value.encode("utf-8"))):
                raise ValueError("dispatch identity sets require unique UTF-8 byte order")
        if not set(self.direct_prerequisite_ids) <= set(self.transitive_prerequisite_ids):
            raise ValueError("dispatch transitive closure omits a direct prerequisite")
        if set(self.transitive_prerequisite_ids) != {
            receipt.prerequisite_id for receipt in self.prerequisite_receipts
        }:
            raise ValueError("dispatch closure and exact required receipt identities differ")
        for identities in (
            tuple(row.path for row in self.allowed_files),
            tuple(row.command_id for row in self.commands),
            tuple(row.receipt_id for row in self.prerequisite_receipts),
            tuple(row.stop_id for row in self.stop_conditions),
        ):
            if len(identities) != len(set(identities)):
                raise ValueError("dispatch repeats a file, command, receipt or stop identity")
        for retrieval in self.lazy_retrieval_manifest:
            if (
                retrieval.source_path != self.source.path
                or retrieval.start_byte + retrieval.length_bytes > self.source.size_bytes
            ):
                raise ValueError("lazy retrieval exceeds its exact source boundary")
            if retrieval.exact_source_reference != self.source.exact_source_reference:
                raise ValueError("lazy retrieval binds a different original source")
        payload = self.model_dump(mode="json")
        if len(canonical_bytes(payload)) > DISPATCH_MAX_BYTES:
            raise ValueError("DISPATCH_CONTEXT_LIMIT_EXCEEDED")
        expected = raw_v1_root_digest(self.contract_id, payload)
        if self.self_digest != expected:
            raise ValueError("dispatch digest differs from its exact canonical projection")
        return self

    def require_verified_source(self, verifier: DispatchSourceVerifier) -> None:
        """Actual source/expectation/receipt/authority checks are mandatory before dispatch."""
        if verifier.verify_exact_source_projection(self) is not None:
            raise ValueError("dispatch verifier must raise on failure, never return a flag")


class DispatchSourceVerifier(Protocol):
    """No implementation here: context must be bound to verified complete original bytes."""

    def verify_exact_source_projection(self, packet: DispatchContext) -> object: ...
