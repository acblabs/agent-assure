"""Exact bounded projections and specified matching digests; no authority."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import import_module
from types import MappingProxyType
from typing import Final, cast

from pydantic import BaseModel, TypeAdapter

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema import v1_release as release_wire
from agent_assure.schema.v1_authorization import (
    AuthorizationProofBundleProjection,
    CompletePairUniverseProjection,
    MatchingGraphProjection,
    MatchingHistoryProjection,
    MatchingWitnessCandidateSetProjection,
)
from agent_assure.schema.v1_base import (
    MAX_V1_WIRE_DEPTH,
    MAX_V1_WIRE_NODES,
    MAX_V1_WIRE_TEXT_BYTES,
    V1Digest,
    parse_v1_original_integer,
    raw_v1_root_projection_bytes,
    require_bounded_wire_value,
)
from agent_assure.schema.v1_digest_graph import (
    V1ContractReference,
    V1DigestGraph,
    V1ExternalReference,
    V1ProjectionReference,
)
from agent_assure.schema.v1_identity import ModelIdentity, SignatureEnvelope, SourceEventIdentity

_SOURCE_IDENTITY_FIELDS = (
    "identity_contract_id",
    "run_id",
    "producer_id",
    "producer_epoch",
    "event_id",
)


def source_event_identity_projection_bytes(value: object) -> bytes:
    """Validate a bounded plain JSON object and return its exact RFC 8785 bytes.

    ADR-V1-EVIDENCE and ADR-V1-SCHEMA require these five original fields without
    normalization or delimiter concatenation. These are projection bytes only;
    this function does not choose a digest domain or grant artifact eligibility.
    """
    if type(value) is not dict or len(value) != len(_SOURCE_IDENTITY_FIELDS):
        raise ValueError("source identity requires an exact five-field plain object")
    if any(type(key) is not str for key in value) or set(value) != set(_SOURCE_IDENTITY_FIELDS):
        raise ValueError("source identity contains missing or unknown field names")
    payload: dict[str, str] = {}
    for field in _SOURCE_IDENTITY_FIELDS:
        component = value[field]
        if type(component) is not str or not 1 <= len(component) <= 512:
            raise ValueError("source identity fields must be bounded nonempty plain strings")
        if any(0xD800 <= ord(character) <= 0xDFFF for character in component):
            raise ValueError("source identity contains invalid Unicode scalar values")
        payload[field] = component
    identity = SourceEventIdentity.model_validate(payload)
    return canonical_bytes(identity.model_dump(mode="json"))


def _matching_input(value: object) -> object:
    if type(value) is not dict:
        raise ValueError("matching projection APIs require plain JSON objects")
    return value


def complete_pair_universe_projection_bytes(value: object) -> bytes:
    projection = CompletePairUniverseProjection.model_validate(_matching_input(value))
    return canonical_bytes(projection.model_dump(mode="json"))


def matching_graph_projection_bytes(value: object) -> bytes:
    projection = MatchingGraphProjection.model_validate(_matching_input(value))
    return canonical_bytes(projection.model_dump(mode="json"))


def matching_history_projection_bytes(value: object, *, graph_context: object) -> bytes:
    """Require full vertex coverage; do not assert linear-extension admissibility."""
    projection = MatchingHistoryProjection.model_validate(_matching_input(value))
    graph = MatchingGraphProjection.model_validate(_matching_input(graph_context))
    projection.validate_graph_context(graph)
    return canonical_bytes(projection.model_dump(mode="json"))


def matching_witness_candidate_set_projection_bytes(
    value: object,
    *,
    graph_context: object,
) -> bytes:
    """Bind histories/digests and context, without classifying passing or failing."""
    projection = MatchingWitnessCandidateSetProjection.model_validate(_matching_input(value))
    graph = MatchingGraphProjection.model_validate(_matching_input(graph_context))
    projection.validate_graph_context(graph)
    return canonical_bytes(projection.model_dump(mode="json"))


def _matching_digest(domain: bytes, payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(domain + b"\x00" + payload).hexdigest()


def complete_pair_universe_digest(value: object) -> str:
    return _matching_digest(
        b"agent-assure:complete-pair-universe/v1",
        complete_pair_universe_projection_bytes(value),
    )


def matching_graph_digest(value: object) -> str:
    return _matching_digest(
        b"agent-assure:matching-graph/v1",
        matching_graph_projection_bytes(value),
    )


def matching_history_digest(value: object, *, graph_context: object) -> str:
    return _matching_digest(
        b"agent-assure:matching-history-witness/v1",
        matching_history_projection_bytes(value, graph_context=graph_context),
    )


def matching_witness_candidate_set_digest(value: object, *, graph_context: object) -> str:
    return _matching_digest(
        b"agent-assure:matching-witness-candidate-set/v1",
        matching_witness_candidate_set_projection_bytes(value, graph_context=graph_context),
    )


def authorization_proof_bundle_projection_bytes(value: object) -> bytes:
    """Validate a complete subject or unsigned projection; never strip unknown fields.

    The production subject includes proof_bundle_digest; the internal projection
    excludes exactly that field. Detached signature envelopes are separate values
    and are rejected as additional subject properties. A claimed digest is shape
    checked here; callers must compare it with the recomputed digest before use.
    """
    if type(value) is not dict:
        raise ValueError("proof bundle projection requires a plain wire object")
    require_bounded_wire_value(value, plain_json_only=True)
    if "proof_bundle_digest" in value:
        TypeAdapter(V1Digest).validate_python(value["proof_bundle_digest"])
        projection_input = {
            key: item for key, item in value.items() if key != "proof_bundle_digest"
        }
    else:
        projection_input = value
    projection = AuthorizationProofBundleProjection.model_validate(projection_input)
    return canonical_bytes(projection.model_dump(mode="json"))


def authorization_proof_bundle_digest(value: object) -> str:
    return _matching_digest(
        b"agent-assure:approval-allocation-proof-bundle/v1",
        authorization_proof_bundle_projection_bytes(value),
    )


def model_identity_projection_bytes(value: object) -> bytes:
    """Exclude only the root self-digest; retain all nested evidence bindings."""
    if type(value) is not dict:
        raise ValueError("model identity projection requires a plain wire object")
    require_bounded_wire_value(value, plain_json_only=True)
    identity = ModelIdentity.model_validate(value)
    projection = identity.model_dump(mode="json", by_alias=True)
    del projection["self_digest"]
    return canonical_bytes(projection)


def model_identity_digest(value: object) -> str:
    return _matching_digest(
        b"agent-assure:model-identity/v1",
        model_identity_projection_bytes(value),
    )


def signature_envelope_projection_bytes(value: object) -> bytes:
    """Hash the preserved DSSE transport and claim; no signature is verified."""
    if type(value) is not dict:
        raise ValueError("signature envelope projection requires a plain wire object")
    require_bounded_wire_value(value, plain_json_only=True)
    envelope = SignatureEnvelope.model_validate(value)
    projection = envelope.model_dump(mode="json", by_alias=True)
    del projection["self_digest"]
    return canonical_bytes(projection)


def signature_envelope_digest(value: object) -> str:
    return _matching_digest(
        b"agent-assure:signature-envelope/v1",
        signature_envelope_projection_bytes(value),
    )


_V1_RELEASE_ROOT_MODELS: Final[Mapping[str, type[release_wire.ReleaseArtifact]]] = MappingProxyType(
    {
        "assurance-head-commit-proof/v1": release_wire.AssuranceHeadCommitProof,
        "assurance-registry-descriptor/v1": release_wire.AssuranceRegistryDescriptor,
        "assurance-release-head/v1": release_wire.AssuranceReleaseHead,
        "candidate-equivalence-transfer/v1": release_wire.CandidateEquivalenceTransfer,
        "candidate-install-verification/v1": release_wire.CandidateInstallVerification,
        "channel-artifact-manifest/v1": release_wire.ChannelArtifactManifest,
        "channel-publication-receipt/v1": release_wire.ChannelPublicationReceipt,
        "pilot-bundle/v1": release_wire.PilotBundle,
        "pilot-readiness/v1": release_wire.PilotReadiness,
        "preview-publication/v1": release_wire.PreviewPublication,
        "profile-lifecycle-transition/v1": release_wire.ProfileLifecycleTransition,
        "qualification-bundle/v1": release_wire.QualificationBundle,
        "release-candidate-manifest/v1": release_wire.ReleaseCandidateManifest,
    }
)


def _release_root_projection_bytes(value: object) -> bytes:
    """Reparse a closed release root and exclude exactly its own self_digest.

    The declared graph remains part of the subject. Its subject metadata has no
    own digest, so this does not introduce a self-hash dependency. Nested roots,
    references and their signature metadata remain covered. Neither this
    projection nor structural graph validation authenticates payload closure,
    authority, ancestry, installation, qualification or publication assertions.
    """
    if type(value) is not dict:
        raise ValueError("release root projection requires a plain JSON object")
    require_bounded_wire_value(value, plain_json_only=True)
    contract_id = value.get("contract_id")
    if type(contract_id) is not str or contract_id not in _V1_RELEASE_ROOT_MODELS:
        raise ValueError("release root has no reviewed digest profile")
    root = _V1_RELEASE_ROOT_MODELS[contract_id].model_validate(value)
    return _project_release_root(root.model_dump(mode="json", by_alias=True))


def _project_release_root(typed_wire: dict[str, object]) -> bytes:
    projection = typed_wire.copy()
    del projection["self_digest"]
    return canonical_bytes(projection)


_V1_NEW_ROOT_MODELS: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        "approval-receipt/v1": (
            "agent_assure.schema.v1_authorization",
            "ApprovalReceipt",
        ),
        "authorization-artifact/v1": (
            "agent_assure.schema.v1_authorization",
            "AuthorizationArtifact",
        ),
        "authorization-capability-preflight/v1": (
            "agent_assure.schema.v1_authorization",
            "AuthorizationCapabilityPreflight",
        ),
        "dispatch-context/v1": (
            "agent_assure.schema.v1_dispatch",
            "DispatchContext",
        ),
        "evidence-consumer-disposition/v1": (
            "agent_assure.schema.v1_evidence",
            "EvidenceConsumerDisposition",
        ),
        "evidence-consumer-drain-completion/v1": (
            "agent_assure.schema.v1_evidence",
            "EvidenceConsumerDrainCompletion",
        ),
        "exceptional-deployment-authorization/v1": (
            "agent_assure.schema.v1_rollback",
            "ExceptionalDeploymentAuthorization",
        ),
        "optional-train-start-threshold-evaluation/v1": (
            "agent_assure.schema.v1_product",
            "OptionalTrainStartThresholdEvaluation",
        ),
        "product-evidence-snapshot/v1": (
            "agent_assure.schema.v1_product",
            "ProductEvidenceSnapshot",
        ),
        "product-exposure-floor-evaluation/v1": (
            "agent_assure.schema.v1_product",
            "ProductExposureFloorEvaluation",
        ),
        "product-gate-generation/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateGeneration",
        ),
        "product-gate-producer-consumer-binding/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateProducerConsumerBinding",
        ),
        "product-gate-record/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateRecord",
        ),
        "product-gate-sequence-head/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateSequenceHead",
        ),
        "product-gate-series-controller/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateSeriesController",
        ),
        "product-gate-trusted-time-order/v1": (
            "agent_assure.schema.v1_product",
            "ProductGateTrustedTimeOrder",
        ),
        "product-threshold-definition/v1": (
            "agent_assure.schema.v1_product",
            "ProductThresholdDefinition",
        ),
        "required-claim-manifest/v1": (
            "agent_assure.schema.v1_authorization",
            "RequiredClaimManifest",
        ),
        "rollback-consumption-receipt/v1": (
            "agent_assure.schema.v1_rollback",
            "RollbackConsumptionReceipt",
        ),
        "rollback-nonce-state/v1": (
            "agent_assure.schema.v1_rollback",
            "RollbackNonceState",
        ),
        "statistical-bundle-close-receipt/v1": (
            "agent_assure.schema.v1_statistics",
            "StatisticalBundleCloseReceipt",
        ),
        "statistical-checkpoint/v1": (
            "agent_assure.schema.v1_statistics",
            "StatisticalCheckpoint",
        ),
        "statistical-registration/v1": (
            "agent_assure.schema.v1_statistics",
            "StatisticalRegistration",
        ),
        "structural-exploratory-topology-report/v1": (
            "agent_assure.schema.v1_topology",
            "StructuralExploratoryTopologyReport",
        ),
        "veto-record/v1": (
            "agent_assure.schema.v1_authorization",
            "VetoRecord",
        ),
    }
)


def _new_root_projection_bytes(value: object) -> bytes:
    """Raw recomputation for the new25; full model checks follow in the checker."""
    if type(value) is not dict:
        raise ValueError("new v1 root projection requires plain JSON")
    contract_id = value.get("contract_id")
    if type(contract_id) is not str or contract_id not in _V1_NEW_ROOT_MODELS:
        raise ValueError("new v1 root has no exact proposed profile")
    return raw_v1_root_projection_bytes(contract_id, value)


def _require_new_root_model_and_projection(contract_id: str, value: object) -> None:
    """Run actual public DTO validation; do not infer closure or authority."""
    module_name, class_name = _V1_NEW_ROOT_MODELS[contract_id]
    model_type = getattr(import_module(module_name), class_name)
    model = model_type.model_validate(value)
    typed_wire = model.model_dump(mode="json", by_alias=True)
    if raw_v1_root_projection_bytes(contract_id, typed_wire) != raw_v1_root_projection_bytes(
        contract_id, value
    ):
        raise ValueError("typed v1 model changed the exact supplied raw projection")


# Exact42 proposed profiles; projection alone never grants eligible use.
_V1_ROOT_DIGEST_PROFILES: Final[Mapping[str, tuple[str | None, Callable[[object], bytes]]]] = (
    MappingProxyType(
        {
            "approval-allocation-proof-bundle/v1": (
                "proof_bundle_digest",
                authorization_proof_bundle_projection_bytes,
            ),
            "model-identity/v1": ("self_digest", model_identity_projection_bytes),
            "signature-envelope/v1": ("self_digest", signature_envelope_projection_bytes),
            "source-event-identity/v1": (None, source_event_identity_projection_bytes),
            **{
                contract_id: ("self_digest", _release_root_projection_bytes)
                for contract_id in _V1_RELEASE_ROOT_MODELS
            },
            **{
                contract_id: ("self_digest", _new_root_projection_bytes)
                for contract_id in _V1_NEW_ROOT_MODELS
            },
        }
    )
)


def v1_root_projection_bytes(contract_id: str, value: object) -> bytes:
    """Project one exact root; new25 raw projection alone is not typed validation.

    Legacy17 projectors retain their existing closed model checks. New25 raw
    projectors require the subsequent checking API and full public model parse.
    Neither route authenticates dependency closure, method truth or authority.
    """
    if type(value) is not dict:
        raise ValueError("v1 root projection requires a plain JSON object")
    payload = cast(dict[str, object], value)
    try:
        digest_field, projector = _V1_ROOT_DIGEST_PROFILES[contract_id]
    except KeyError:
        raise ValueError("v1 root has no reviewed digest profile") from None
    identity_field = "identity_contract_id" if digest_field is None else "contract_id"
    if payload.get(identity_field) != contract_id or (
        digest_field is not None and digest_field not in payload
    ):
        raise ValueError("v1 root has a missing or mismatched exact identity")
    return projector(payload)


def v1_root_digest(contract_id: str, value: object) -> str:
    """Recompute content only; new25 typed semantics follow in the checking API."""
    projection = v1_root_projection_bytes(contract_id, value)
    return _matching_digest(f"agent-assure:{contract_id}".encode("ascii"), projection)


def require_v1_root_self_digest(contract_id: str, value: object) -> None:
    """Require digest equality and full public DTO validity, never closure/authority.

    Raw projection intentionally precedes new25 public parsing so a stale root
    claim is recomputable without a semantic-validation skip. Full public model
    parsing remains mandatory after equality; own validators call only raw_core.
    Source identity has no self claim and is rejected by this checking API.
    """
    projection_digest = v1_root_digest(contract_id, value)
    payload = cast(dict[str, object], value)
    digest_field, _ = _V1_ROOT_DIGEST_PROFILES[contract_id]
    if digest_field is None:
        raise ValueError("source identity has no root self-digest claim")
    if payload[digest_field] != projection_digest:
        raise ValueError("v1 root self-digest differs from its exact projection")
    if contract_id in _V1_NEW_ROOT_MODELS:
        _require_new_root_model_and_projection(contract_id, value)


@dataclass(frozen=True)
class V1OriginalReferenceOccurrence:
    """A physical typed reference, with no inferred dependency role or acceptance."""

    wire_path: tuple[str | int, ...]
    canonical_reference_bytes: bytes
    reference_kind: str
    declared_graph_path: tuple[str | int, ...] | None


@dataclass(frozen=True)
class V1UnclassifiedDigestString:
    """A digest-shaped string, not an inferred reference or resolved dependency."""

    wire_path: tuple[str | int, ...]
    value: str
    declared_graph_path: tuple[str | int, ...] | None


@dataclass(frozen=True)
class V1OriginalContentReadback:
    """Bounded original-content measurements; not a resolver or authority object."""

    contract_id: str
    original_bytes: int
    original_sha256: str
    canonical_original_bytes: bytes
    projection_domain: str
    projection_bytes: bytes
    projection_digest: str
    typed_reference_occurrences: tuple[V1OriginalReferenceOccurrence, ...]
    declared_graph_paths: tuple[tuple[str | int, ...], ...]
    unclassified_digest_strings: tuple[V1UnclassifiedDigestString, ...]


def _v1_original_json(raw: bytes) -> dict[str, object]:
    """Bound lexical work before allocation; reject duplicate fields and repair."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_V1_WIRE_TEXT_BYTES:
        raise ValueError("v1 original requires bounded nonempty actual bytes")
    depth = nodes = 0
    quoted = escaped = atom = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
            continue
        if byte == 34:
            quoted = True
            atom = False
            nodes += 1
        elif byte in (123, 91):
            depth += 1
            nodes += 1
            atom = False
            if depth > MAX_V1_WIRE_DEPTH:
                raise ValueError("v1 original JSON nesting exceeds the existing v1 bound")
        elif byte in (125, 93):
            depth -= 1
            atom = False
            if depth < 0:
                raise ValueError("v1 original JSON has an unmatched close")
        elif byte in (44, 58, 32, 9, 10, 13):
            atom = False
        elif not atom:
            nodes += 1
            atom = True
        if nodes > MAX_V1_WIRE_NODES:
            raise ValueError("v1 original JSON node work exceeds the existing v1 bound")
    if quoted or escaped or depth:
        raise ValueError("v1 original JSON is incomplete")

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("v1 original JSON repeats a field")
            result[key] = value
        return result

    def reject_number(text: str) -> object:
        raise ValueError("v1 original JSON forbids floating or nonfinite values")

    value: object = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_int=parse_v1_original_integer,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    require_bounded_wire_value(value, plain_json_only=True)
    if type(value) is not dict:
        raise ValueError("v1 original JSON requires a plain root object")
    return cast(dict[str, object], value)


def _v1_original_model_type(contract_id: str) -> type[BaseModel]:
    """Select the actual public root DTO from the existing closed42 roster."""
    if contract_id in _V1_NEW_ROOT_MODELS:
        module_name, class_name = _V1_NEW_ROOT_MODELS[contract_id]
        return cast(type[BaseModel], getattr(import_module(module_name), class_name))
    if contract_id in _V1_RELEASE_ROOT_MODELS:
        return _V1_RELEASE_ROOT_MODELS[contract_id]
    if contract_id == "approval-allocation-proof-bundle/v1":
        return cast(
            type[BaseModel],
            import_module("agent_assure.schema.v1_authorization").AuthorizationProofBundle,
        )
    if contract_id == "model-identity/v1":
        return ModelIdentity
    if contract_id == "signature-envelope/v1":
        return SignatureEnvelope
    if contract_id == "source-event-identity/v1":
        return SourceEventIdentity
    raise ValueError("v1 original has no exact public DTO in the closed42 roster")


def _v1_typed_reference_census(
    root: BaseModel,
    wire: dict[str, object],
) -> tuple[
    tuple[V1OriginalReferenceOccurrence, ...],
    tuple[tuple[str | int, ...], ...],
    tuple[V1UnclassifiedDigestString, ...],
]:
    """Keep physical multiplicity; separate declared graphs from payload fields.

    This is not a dependency extractor. In particular no target is invented for
    raw digest slots, source-identity values, lineage positions, ModelIdentity
    scopes, an absent payload schema field, or detached-envelope authentication.
    """
    references: list[V1OriginalReferenceOccurrence] = []
    graphs: list[tuple[str | int, ...]] = []
    unclassified: list[V1UnclassifiedDigestString] = []
    visited = 0

    def walk(
        value: object,
        original: object,
        path: tuple[str | int, ...],
        graph_path: tuple[str | int, ...] | None,
        depth: int,
    ) -> None:
        nonlocal visited
        visited += 1
        if depth > MAX_V1_WIRE_DEPTH or visited > MAX_V1_WIRE_NODES:
            raise ValueError("typed reference census exceeds the existing v1 wire bounds")
        if isinstance(value, V1DigestGraph):
            graph_path = path
            graphs.append(path)
        if isinstance(value, V1ContractReference | V1ProjectionReference | V1ExternalReference):
            reference_bytes = canonical_bytes(value.model_dump(mode="json", by_alias=True))
            if reference_bytes != canonical_bytes(original):
                raise ValueError("typed reference changed its actual physical wire occurrence")
            references.append(
                V1OriginalReferenceOccurrence(path, reference_bytes, value.kind, graph_path)
            )
            return
        if isinstance(value, BaseModel):
            if type(original) is not dict:
                raise ValueError("typed model has no exact physical original object")
            for name, field in type(value).model_fields.items():
                alias = field.serialization_alias or field.alias or name
                if type(alias) is not str or alias not in original:
                    raise ValueError("typed field has no exact physical original name")
                walk(getattr(value, name), original[alias], (*path, alias), graph_path, depth + 1)
        elif isinstance(value, Mapping):
            if type(original) is not dict or any(type(key) is not str for key in value):
                raise ValueError("typed map has no exact plain original field names")
            if set(value) != set(original):
                raise ValueError("typed map changed its exact original keys")
            for key in sorted(value):
                walk(value[key], original[key], (*path, key), graph_path, depth + 1)
        elif type(value) in (tuple, list):
            sequence = cast(tuple[object, ...] | list[object], value)
            if type(original) is not list or len(sequence) != len(original):
                raise ValueError("typed sequence changed its exact original occurrences")
            for index, (item, original_item) in enumerate(zip(sequence, original, strict=True)):
                walk(item, original_item, (*path, index), graph_path, depth + 1)
        elif type(original) in (dict, list):
            raise ValueError("typed value hides an original container from the bounded census")
        elif (
            type(original) is str
            and len(original) == 71
            and original.startswith("sha256:")
            and all(character in "0123456789abcdef" for character in original[7:])
        ):
            unclassified.append(V1UnclassifiedDigestString(path, original, graph_path))

    walk(root, wire, (), None, 0)
    return tuple(references), tuple(graphs), tuple(unclassified)


def inspect_v1_original_content(
    raw_original: bytes,
    *,
    expected_contract_id: str,
    expected_original_sha256: str,
    expected_projection_digest: str,
) -> V1OriginalContentReadback:
    """Measure one actual original and typed reference census, without authority.

    Expected contract, raw-file commitment and projection digest are independent
    caller inputs. Equality here does not authenticate their source. A caller
    must not replace its independently obtained commitments with observed ones.
    Only actual JSON bytes are admitted, never an already parsed or cached DTO.

    All 42 roots use their public DTO, full canonical original/typed equality,
    and existing domain/projection profile. A root with a self-digest checks it
    against the measured projection. New roots also compare typed and raw
    projection bytes. SourceEventIdentity uses its five-field value profile.
    This returns no instance
    or scope eligibility and no recursive resolution, accepted closure,
    authenticity, currentness, ancestry, method truth, or installed-resource
    qualification. Declared graph references are labeled separately; remaining
    digest-shaped strings are explicitly unclassified rather than accepted.
    """
    if (
        type(expected_contract_id) is not str
        or expected_contract_id not in _V1_ROOT_DIGEST_PROFILES
        or type(expected_original_sha256) is not str
        or type(expected_projection_digest) is not str
    ):
        raise ValueError("v1 original requires exact independent closed-profile commitments")
    TypeAdapter(V1Digest).validate_python(expected_original_sha256)
    TypeAdapter(V1Digest).validate_python(expected_projection_digest)
    if type(raw_original) is not bytes or not 0 < len(raw_original) <= MAX_V1_WIRE_TEXT_BYTES:
        raise ValueError("v1 original requires bounded nonempty actual bytes")
    original_sha256 = "sha256:" + hashlib.sha256(raw_original).hexdigest()
    if original_sha256 != expected_original_sha256:
        raise ValueError("v1 original raw bytes differ from the independent expected commitment")
    wire = _v1_original_json(raw_original)
    digest_field, _ = _V1_ROOT_DIGEST_PROFILES[expected_contract_id]
    identity_field = "identity_contract_id" if digest_field is None else "contract_id"
    if wire.get(identity_field) != expected_contract_id:
        raise ValueError("v1 original differs from the independently expected contract")
    root = _v1_original_model_type(expected_contract_id).model_validate(wire)
    typed_wire = root.model_dump(mode="json", by_alias=True)
    canonical_original = canonical_bytes(wire)
    if canonical_original != canonical_bytes(typed_wire):
        raise ValueError("public DTO repaired or changed the full exact original wire value")
    if expected_contract_id in _V1_RELEASE_ROOT_MODELS:
        projection = _project_release_root(typed_wire)
    else:
        projection = v1_root_projection_bytes(expected_contract_id, wire)
    domain = "agent-assure:" + expected_contract_id
    projection_digest = _matching_digest(domain.encode("ascii"), projection)
    if projection_digest != expected_projection_digest:
        raise ValueError("v1 original differs from the independently expected projection digest")
    if digest_field is not None:
        if wire[digest_field] != projection_digest:
            raise ValueError("v1 root self-digest differs from its exact projection")
        if (
            expected_contract_id in _V1_NEW_ROOT_MODELS
            and raw_v1_root_projection_bytes(expected_contract_id, typed_wire) != projection
        ):
            raise ValueError("typed v1 model changed the exact supplied raw projection")
    references, graphs, unclassified = _v1_typed_reference_census(root, wire)
    return V1OriginalContentReadback(
        expected_contract_id,
        len(raw_original),
        original_sha256,
        canonical_original,
        domain,
        projection,
        projection_digest,
        references,
        graphs,
        unclassified,
    )
