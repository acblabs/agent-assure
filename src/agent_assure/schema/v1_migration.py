"""Immutable, inspection-only migration values outside the compatibility matrix.

No recipe below is a registered compatibility migration or an authorization
writer. Source bytes stay exact; target projections explicitly describe only
what the selected local recipe retains. Existing replay dispatch and resources
remain the single source of schema compatibility.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol

from jsonschema import ValidationError as JsonSchemaValidationError

import agent_assure
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.io_limits import load_json_bytes_bounded
from agent_assure.schema.base import validate_rfc8785_safe_integers
from agent_assure.schema.v1_base import (
    MAX_V1_WIRE_COLLECTION,
    MAX_V1_WIRE_DEPTH,
    MAX_V1_WIRE_NODES,
    MAX_V1_WIRE_TEXT_BYTES,
    V1_DEVELOPMENT_PACKAGE_VERSION,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1Reason,
    V1Tuple,
)
from agent_assure.schema.v1_compatibility import (
    ArtifactKind,
    CompatibilityDisposition,
    ExactVersion,
    ExactWriterVersion,
)
from agent_assure.schema.v1_ordering import OrderingBasis
from agent_assure.schema.v1_package_identity import ALPHA_PACKAGE_VERSION
from agent_assure.schema.validation import (
    FROZEN_ROOT_VALIDATION_POLICY,
    FrozenRootValidationPolicy,
    _validate_legacy_frozen_schema,
    inspect_installed_reader_compatibility,
    validate_loaded_artifact_payload,
)

MAX_MIGRATION_BYTES = MAX_V1_WIRE_TEXT_BYTES
MAX_MIGRATION_TREE_NODES = MAX_V1_WIRE_NODES
MAX_MIGRATION_TREE_DEPTH = MAX_V1_WIRE_DEPTH
MAX_MIGRATION_COLLECTION = MAX_V1_WIRE_COLLECTION
MAX_MIGRATION_TEXT_BYTES = MAX_V1_WIRE_TEXT_BYTES
MAX_MIGRATION_DIAGNOSTIC_PATH_BYTES = MAX_V1_WIRE_TEXT_BYTES
MIGRATION_INVENTED_SEMANTICS_REJECTED: Final = "MIGRATION_INVENTED_SEMANTICS_REJECTED"
MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED = (
    "MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED"
)
DerivedRecipe = Literal["preserve-original/v1", "metadata-only/v1"]
_DERIVED_IDENTITY_DOMAIN = b"agent-assure:inspection-migration-derived-identity/v1\x00"


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _preflight_legacy_tree(payload: dict[str, Any]) -> None:
    """Bound the parsed tree before legacy validators build diagnostic paths.

    Count key/value nodes, bound container fan-out/depth and aggregate scalar
    UTF-8. Estimate total diagnostic path characters without constructing any
    paths, charging four bytes per possible resident Unicode codepoint. This
    limits the old path-walker expansion even for compact raw JSON containing
    long parent keys and many descendants. Finite historical floats remain
    valid; the integer-only new v1 wire preflight is intentionally not reused.
    """
    pending: list[tuple[object, int, int]] = [(payload, 0, 4)]
    nodes = 0
    text_bytes = 0
    diagnostic_bytes = 0

    def charge_text(value: str) -> None:
        nonlocal text_bytes
        try:
            text_bytes += len(value.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise ValueError("migration JSON strings require Unicode scalar values") from exc
        if text_bytes > MAX_MIGRATION_TEXT_BYTES:
            raise ValueError("migration aggregate JSON text byte bound exceeded")

    while pending:
        item, depth, path_bytes = pending.pop()
        nodes += 1
        diagnostic_bytes += path_bytes
        if nodes > MAX_MIGRATION_TREE_NODES or depth > MAX_MIGRATION_TREE_DEPTH:
            raise ValueError("migration parsed-tree node or depth bound exceeded")
        if diagnostic_bytes > MAX_MIGRATION_DIAGNOSTIC_PATH_BYTES:
            raise ValueError("migration diagnostic path byte bound exceeded")
        if type(item) is str:
            charge_text(item)
        elif type(item) is float:
            if not math.isfinite(item):
                raise ValueError("migration historical numeric value must be finite")
        elif type(item) is dict:
            # Count keys as nodes as well as their values, and check work before
            # extending a fan-out onto the stack.
            length = len(item)
            if length > MAX_MIGRATION_COLLECTION:
                raise ValueError("migration collection bound exceeded")
            if nodes + len(pending) + 2 * length > MAX_MIGRATION_TREE_NODES:
                raise ValueError("migration parsed-tree node bound exceeded")
            nodes += length
            for key, child in item.items():
                if type(key) is not str:
                    raise ValueError("migration JSON object requires string keys")
                charge_text(key)
                pending.append((child, depth + 1, path_bytes + 4 * (1 + len(key))))
        elif type(item) is list:
            length = len(item)
            if length > MAX_MIGRATION_COLLECTION:
                raise ValueError("migration collection bound exceeded")
            if nodes + len(pending) + length > MAX_MIGRATION_TREE_NODES:
                raise ValueError("migration parsed-tree node bound exceeded")
            for index, child in enumerate(item):
                pending.append((child, depth + 1, path_bytes + 4 * (2 + len(str(index)))))
        elif item is not None and type(item) not in {bool, int}:
            raise ValueError("migration source requires plain JSON values")


def _read_original(raw: bytes, expected_digest: str) -> dict[str, Any]:
    if type(raw) is not bytes:
        raise TypeError("migration source must be exact immutable bytes")
    if len(raw) > MAX_MIGRATION_BYTES:
        raise ValueError("migration source byte bound exceeded")
    if _digest(raw) != expected_digest:
        raise ValueError("migration source exact-file digest differs")
    payload = load_json_bytes_bounded(
        raw, max_bytes=MAX_MIGRATION_BYTES, label="migration source JSON"
    )
    _preflight_legacy_tree(payload)
    validate_rfc8785_safe_integers(payload, owner="migration source")
    return payload


class HistoricalSourceReference(V1ClosedValue):
    source_digest: V1Digest
    producer_package_version: ExactVersion
    writer_schema_version: ExactWriterVersion
    artifact_kind: ArtifactKind
    expected_matrix_digest: V1Digest


class LossClassification(V1ClosedValue):
    """Verifier-owned classification of exact validated source bytes, not a caller flag."""

    source: HistoricalSourceReference
    source_reader_disposition: CompatibilityDisposition
    classification: Literal["authorization_bearing", "nonauthorization", "unknown"]
    policy_digest: V1Digest
    verification_evidence_digest: V1Digest


class LossClassificationResolver(Protocol):
    """A trusted verifier must independently classify exact source provenance."""

    def __call__(
        self, source: HistoricalSourceReference, disposition: CompatibilityDisposition, /
    ) -> LossClassification | None: ...


class TransportOnlyFacts(V1ClosedValue):
    """Retained historical seed shape; never claims a qualified source record."""

    authoritative_source_sequence: None
    happens_before: tuple[()]
    producer_terminal_count: None
    transport_ordinal: V1Count


class TransportMigrationAttempt(V1ClosedValue):
    declare_terminal_closure: bool
    derive_authoritative_sequence_from_transport: bool
    target_reader_disposition: CompatibilityDisposition


class TransportInspectionProjection(V1ClosedValue):
    transport_ordinal: V1Count
    basis: OrderingBasis
    authoritative_source_sequence: None
    happens_before: tuple[()]
    producer_terminal_count: None
    authorization_semantics_eligible: Literal[False] = False


class HistoricalInspectionProjection(V1ClosedValue):
    source: HistoricalSourceReference
    source_reader_disposition: CompatibilityDisposition
    retained_representation: Literal["exact_original_bytes", "metadata_only"]
    authorization_semantics_eligible: Literal[False] = False
    # A historical privacy profile is never supplied by a current migration.
    historical_privacy_profile_inferred: Literal[False] = False


class RepresentationDefault(V1ClosedValue):
    field: V1Identifier
    representation: V1Reason


class MigrationLoss(V1ClosedValue):
    field: V1Identifier
    reason: Literal["omitted_from_metadata_target_original_retained"]


class MigrationBinding(V1ClosedValue):
    source_digest: V1Digest
    source_identity: V1Digest
    migration_identity: V1Identifier
    migration_version: Literal["1"]
    target_schema_identity: V1Identifier
    target_schema_version: Literal["v1"]
    target_schema_digest: V1Digest
    target_projection_digest: V1Digest
    applied_defaults: V1Tuple[RepresentationDefault]
    losses: V1Tuple[MigrationLoss]
    loss_classification: LossClassification | None
    reader_disposition: Literal["shape_and_integrity_only"] = "shape_and_integrity_only"
    authorization_semantics_eligible: Literal[False] = False
    authorization_effect: Literal["none"] = "none"
    registered_matrix_migration: Literal[False] = False
    reason: Literal["MIGRATION_INVENTED_SEMANTICS_REJECTED"] | None

    @property
    def derived_identity(self) -> str:
        return _digest(_DERIVED_IDENTITY_DOMAIN + canonical_bytes(self.model_dump(mode="json")))


@dataclass(frozen=True, slots=True)
class MigrationInspection:
    """Exact original bytes and immutable derived projection; not an artifact writer."""

    original_bytes: bytes
    target_projection: bytes
    binding: MigrationBinding

    @property
    def derived_identity(self) -> str:
        return self.binding.derived_identity


def _result(
    raw: bytes,
    projection: V1ClosedValue,
    *,
    recipe: str,
    target: str,
    defaults: tuple[RepresentationDefault, ...],
    losses: tuple[MigrationLoss, ...] = (),
    loss_classification: LossClassification | None = None,
    reason: Literal["MIGRATION_INVENTED_SEMANTICS_REJECTED"] | None = None,
) -> MigrationInspection:
    projection_bytes = canonical_bytes(projection.model_dump(mode="json"))
    if len(projection_bytes) > MAX_MIGRATION_BYTES:
        raise ValueError("migration target projection exceeds byte bound")
    digest = _digest(raw)
    binding = MigrationBinding(
        source_digest=digest,
        source_identity=digest,
        migration_identity=recipe,
        migration_version="1",
        target_schema_identity=target,
        target_schema_version="v1",
        target_schema_digest=_digest(canonical_bytes(type(projection).model_json_schema())),
        target_projection_digest=_digest(projection_bytes),
        applied_defaults=defaults,
        losses=losses,
        loss_classification=loss_classification,
        reason=reason,
    )
    return MigrationInspection(raw, projection_bytes, binding)


def inspect_transport_migration(
    raw: bytes, *, expected_source_digest: str, attempt: TransportMigrationAttempt
) -> MigrationInspection:
    """Execute SCHEMA-002's bounded local transport-only inspection adapter.

    The rejected *attempt* never affects the projection apart from a recorded
    reason. No source sequence, happens-before, closure or authorization can be
    invented from an ordinal. This is not a compatibility registry entry.
    """
    payload = _read_original(raw, expected_source_digest)
    if type(payload.get("happens_before")) is list and payload["happens_before"] == []:
        payload["happens_before"] = ()
    facts = TransportOnlyFacts.model_validate(payload)
    requested = TransportMigrationAttempt.model_validate(attempt)
    invented = (
        requested.declare_terminal_closure
        or requested.derive_authoritative_sequence_from_transport
        or requested.target_reader_disposition != "shape_and_integrity_only"
    )
    projection = TransportInspectionProjection(
        transport_ordinal=facts.transport_ordinal,
        basis="transport_only",
        authoritative_source_sequence=None,
        happens_before=(),
        producer_terminal_count=None,
    )
    return _result(
        raw,
        projection,
        recipe="transport-only-inspection/v1",
        target="method-local:transport-inspection/v1",
        defaults=(
            RepresentationDefault(field="basis", representation="transport_only"),
            RepresentationDefault(field="authorization_semantics_eligible", representation="false"),
        ),
        reason=MIGRATION_INVENTED_SEMANTICS_REJECTED if invented else None,
    )


def _source_disposition(
    payload: dict[str, Any], source: HistoricalSourceReference
) -> CompatibilityDisposition:
    if payload.get("schema_version") != source.writer_schema_version or (
        "artifact_kind" in payload and payload["artifact_kind"] != source.artifact_kind
    ):
        raise ValueError("source does not match the exact trusted kind and writer version")
    decision = inspect_installed_reader_compatibility(
        producer_package_version=source.producer_package_version,
        writer_schema_version=source.writer_schema_version,
        artifact_kind=source.artifact_kind,
        expected_matrix_digest=source.expected_matrix_digest,
    )
    reader_version = (
        ALPHA_PACKAGE_VERSION
        if agent_assure.__version__ == ALPHA_PACKAGE_VERSION
        else V1_DEVELOPMENT_PACKAGE_VERSION
    )
    if decision.key.as_tuple() != (
        source.producer_package_version,
        source.writer_schema_version,
        source.artifact_kind,
        reader_version,
    ):
        raise ValueError("compatibility decision does not bind the exact source key")
    if decision.disposition == "unsupported":
        raise ValueError(f"historical source compatibility is unsupported: {decision.reason}")
    policy = FROZEN_ROOT_VALIDATION_POLICY.get((source.artifact_kind, source.writer_schema_version))
    if policy is None:
        raise ValueError("source is not an exact historical frozen-root contract")
    if decision.disposition == "semantic_replay_and_authorization_eligible":
        validate_loaded_artifact_payload(payload, source.artifact_kind)
    elif policy is FrozenRootValidationPolicy.archival_only:
        # Reuse the existing frozen-root schema check. It cannot provide semantic
        # acceptance and must never be substituted for the semantic validator.
        try:
            validated = _validate_legacy_frozen_schema(payload, source.artifact_kind)
        except JsonSchemaValidationError as exc:
            raise ValueError("historical source failed frozen shape validation") from exc
        if validated is None:
            raise ValueError("historical source frozen shape validation unavailable")
    else:
        # A shape-limited cell need not carry a complete semantic replay. We
        # conservatively require the existing validator for nonarchival kinds.
        validate_loaded_artifact_payload(payload, source.artifact_kind)
    return decision.disposition


def inspect_historical_migration(
    raw: bytes,
    *,
    source: HistoricalSourceReference,
    recipe: DerivedRecipe,
    loss_classifier: LossClassificationResolver | None = None,
) -> MigrationInspection:
    """Read one exact historical artifact and make a bounded local inspection.

    The trusted source reference must come from independently established
    provenance. Neither root fields nor caller assertions classify authority.
    Installed matrix/resources must resolve exactly, including null migration
    identities. New recipes are local and do not alter those matrix cells.
    """
    reference = HistoricalSourceReference.model_validate(source)
    if recipe not in {"preserve-original/v1", "metadata-only/v1"}:
        raise ValueError("unsupported inspection recipe")
    payload = _read_original(raw, reference.source_digest)
    disposition = _source_disposition(payload, reference)
    losses: tuple[MigrationLoss, ...] = ()
    classification: LossClassification | None = None
    if recipe == "metadata-only/v1":
        omitted = sorted(key for key in payload if key not in {"artifact_kind", "schema_version"})
        if omitted:
            result = None if loss_classifier is None else loss_classifier(reference, disposition)
            if not isinstance(result, LossClassification):
                raise ValueError(MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED)
            classification = LossClassification.model_validate(result)
            if (
                classification.source != reference
                or classification.source_reader_disposition != disposition
                or classification.classification != "nonauthorization"
            ):
                raise ValueError(MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED)
        losses = tuple(
            MigrationLoss(field=field, reason="omitted_from_metadata_target_original_retained")
            for field in omitted
        )
    projection = HistoricalInspectionProjection(
        source=reference,
        source_reader_disposition=disposition,
        retained_representation="metadata_only"
        if recipe == "metadata-only/v1"
        else "exact_original_bytes",
    )
    return _result(
        raw,
        projection,
        recipe=recipe,
        target="method-local:historical-inspection/v1",
        defaults=(
            RepresentationDefault(field="authorization_semantics_eligible", representation="false"),
            RepresentationDefault(
                field="historical_privacy_profile_inferred", representation="false"
            ),
        ),
        losses=losses,
        loss_classification=classification,
    )


def verify_transport_inspection(
    candidate: MigrationInspection,
    *,
    raw: bytes,
    expected_source_digest: str,
    attempt: TransportMigrationAttempt,
) -> None:
    """Check every binding from the separately supplied original and recipe."""
    expected = inspect_transport_migration(
        raw, expected_source_digest=expected_source_digest, attempt=attempt
    )
    if candidate != expected:
        raise ValueError("derived inspection differs from exact original and recipe")


def verify_historical_inspection(
    candidate: MigrationInspection,
    *,
    raw: bytes,
    source: HistoricalSourceReference,
    recipe: DerivedRecipe,
    loss_classifier: LossClassificationResolver | None = None,
) -> None:
    """Recompute rather than trust candidate defaults, losses or derived digest."""
    expected = inspect_historical_migration(
        raw, source=source, recipe=recipe, loss_classifier=loss_classifier
    )
    if candidate != expected:
        raise ValueError("derived inspection differs from exact original and recipe")
