"""Closed v1 identity values; no writer registration or authority is implied."""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Annotated, Final, Literal, Self, TypeAlias

from pydantic import AfterValidator, ConfigDict, Field, StringConstraints, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.base import FrozenStrictModel
from agent_assure.schema.v1_base import (
    V1_SCHEMA_CONTRACT_IDS,
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1Reason,
    V1Tuple,
    V1UtcTime,
    require_unicode_scalars,
)

SourceIdentityComponent = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=512),
    AfterValidator(require_unicode_scalars),
]


class SourceEventIdentity(FrozenStrictModel):
    """The exact five-field identity defined by ADR-V1-SCHEMA.

    Components retain their original Unicode, case and whitespace. This value
    has no persisted-artifact envelope, implicit discriminator or self-digest;
    a consumer must bind all components rather than concatenate delimiters.
    """

    model_config = ConfigDict(revalidate_instances="always")

    identity_contract_id: Literal["source-event-identity/v1"]
    run_id: SourceIdentityComponent
    producer_id: SourceIdentityComponent
    producer_epoch: SourceIdentityComponent
    event_id: SourceIdentityComponent


# Structural development-profile bounds; these do not define an authority
# threshold or claim cryptographic verification. Their final values need D review.
MAX_RUNTIME_SIGNATURES: Final = 16
MAX_RUNTIME_SIGNED_CLAIM_BYTES: Final = 128 * 1024
MAX_RUNTIME_PAYLOAD_BASE64_CHARS: Final = ((MAX_RUNTIME_SIGNED_CLAIM_BYTES + 2) // 3) * 4

RuntimeSubjectContract: TypeAlias = Literal[
    "approval-allocation-proof-bundle/v1",
    "approval-receipt/v1",
    "assurance-head-commit-proof/v1",
    "assurance-registry-descriptor/v1",
    "assurance-release-head/v1",
    "authorization-artifact/v1",
    "authorization-capability-preflight/v1",
    "candidate-equivalence-transfer/v1",
    "candidate-install-verification/v1",
    "channel-artifact-manifest/v1",
    "channel-publication-receipt/v1",
    "dispatch-context/v1",
    "evidence-consumer-disposition/v1",
    "evidence-consumer-drain-completion/v1",
    "exceptional-deployment-authorization/v1",
    "model-identity/v1",
    "optional-train-start-threshold-evaluation/v1",
    "pilot-bundle/v1",
    "pilot-readiness/v1",
    "preview-publication/v1",
    "product-evidence-snapshot/v1",
    "product-exposure-floor-evaluation/v1",
    "product-gate-generation/v1",
    "product-gate-producer-consumer-binding/v1",
    "product-gate-record/v1",
    "product-gate-sequence-head/v1",
    "product-gate-series-controller/v1",
    "product-gate-trusted-time-order/v1",
    "product-threshold-definition/v1",
    "profile-lifecycle-transition/v1",
    "qualification-bundle/v1",
    "release-candidate-manifest/v1",
    "required-claim-manifest/v1",
    "rollback-consumption-receipt/v1",
    "rollback-nonce-state/v1",
    "signature-envelope/v1",
    "source-event-identity/v1",
    "statistical-bundle-close-receipt/v1",
    "statistical-checkpoint/v1",
    "statistical-registration/v1",
    "structural-exploratory-topology-report/v1",
    "veto-record/v1",
]

# D configuration proposal: each contract has a distinct authenticated payload
# type and signature domain. The third element identifies the D-owned exact
# projection resource; it does not override its digest algorithm/projection.
# Issuer roles, trust roots, scope matching, thresholds and freshness are resolved
# by TRUST-01A from verifier-owned policy, never inferred from this data map.
RUNTIME_SIGNATURE_SUBJECT_PROFILES: Final[Mapping[str, tuple[str, str, str]]] = MappingProxyType(
    {
        contract_id: (
            f"agent-assure:{contract_id}:runtime-signature-claim/v1",
            "application/vnd.agent-assure."
            + contract_id.removesuffix("/v1")
            + ".runtime-signature-claim.v1+json",
            f"SCHEMA-01D:{contract_id}:canonical-subject/v1",
        )
        for contract_id in V1_SCHEMA_CONTRACT_IDS
    },
)


def _decode_runtime_base64(value: str, *, maximum_bytes: int) -> bytes:
    """Decode only bounded, canonical padded RFC 4648 standard or URL-safe text."""
    maximum_chars = ((maximum_bytes + 2) // 3) * 4
    if not value or len(value) > maximum_chars or len(value) % 4 or not value.isascii():
        raise ValueError("runtime base64 has invalid length or alphabet")
    if any(character in value for character in "+/") and any(
        character in value for character in "-_"
    ):
        raise ValueError("runtime base64 cannot mix standard and URL-safe alphabets")
    try:
        decoded = base64.b64decode(value, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("runtime base64 is malformed") from None
    if len(decoded) > maximum_bytes or value not in {
        base64.b64encode(decoded).decode("ascii"),
        base64.urlsafe_b64encode(decoded).decode("ascii"),
    }:
        raise ValueError("runtime base64 must use canonical padded encoding")
    return decoded


def _runtime_payload_base64(value: str) -> str:
    if not _decode_runtime_base64(value, maximum_bytes=MAX_RUNTIME_SIGNED_CLAIM_BYTES):
        raise ValueError("runtime signed payload cannot be empty")
    return value


def _runtime_ed25519_signature_base64(value: str) -> str:
    if len(_decode_runtime_base64(value, maximum_bytes=64)) != 64:
        raise ValueError("Ed25519 signature requires exactly 64 decoded bytes")
    return value


_RUNTIME_PAYLOAD_BASE64_BODY: Final = (
    r"(?:(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?"
    r"|(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-][AQgw]==|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048]=)?)"
)
_RUNTIME_SIGNATURE_BASE64_BODY: Final = (
    r"(?:(?:[A-Za-z0-9+/]{4}){21}[A-Za-z0-9+/][AQgw]=="
    r"|(?:[A-Za-z0-9_-]{4}){21}[A-Za-z0-9_-][AQgw]==)"
)


RuntimePayloadBase64: TypeAlias = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=4,
        max_length=MAX_RUNTIME_PAYLOAD_BASE64_CHARS,
        pattern="^" + _RUNTIME_PAYLOAD_BASE64_BODY + "$",
    ),
    Field(
        json_schema_extra={
            "pattern": "^" + _RUNTIME_PAYLOAD_BASE64_BODY + r"(?![\s\S])",
            "contentEncoding": "base64",
            # A rounded length limit shares its final quartet with larger payloads.
            "if": {
                "minLength": MAX_RUNTIME_PAYLOAD_BASE64_CHARS,
                "maxLength": MAX_RUNTIME_PAYLOAD_BASE64_CHARS,
            },
            "then": {
                "pattern": "=" * (-MAX_RUNTIME_SIGNED_CLAIM_BYTES % 3) + r"(?![\s\S])",
            },
        },
    ),
    AfterValidator(_runtime_payload_base64),
]
RuntimeEd25519SignatureBase64: TypeAlias = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=88,
        max_length=88,
        pattern="^" + _RUNTIME_SIGNATURE_BASE64_BODY + "$",
    ),
    Field(
        json_schema_extra={
            "pattern": "^" + _RUNTIME_SIGNATURE_BASE64_BODY + r"(?![\s\S])",
            "contentEncoding": "base64",
        },
    ),
    AfterValidator(_runtime_ed25519_signature_base64),
]


class RuntimeReplayContext(V1ClosedValue):
    """Signed replay facts; policy resolution/nonce consumption is not performed."""

    replay_domain: V1Identifier
    replay_policy_digest: V1Digest
    applicability: Literal["required", "not_applicable"]
    sequence: V1Count | None
    nonce: V1Identifier | None
    nonapplicability_evidence_digest: V1Digest | None

    @model_validator(mode="after")
    def _require_replay_facts(self) -> RuntimeReplayContext:
        if self.applicability == "required":
            if self.sequence is None and self.nonce is None:
                raise ValueError("required replay context needs a sequence or nonce")
            if self.nonapplicability_evidence_digest is not None:
                raise ValueError("required replay context cannot assert nonapplicability")
        elif (
            self.sequence is not None
            or self.nonce is not None
            or self.nonapplicability_evidence_digest is None
        ):
            raise ValueError("replay nonapplicability needs explicit evidence and null counters")
        return self


class RuntimeTimeContext(V1ClosedValue):
    """Signed time references; producer timestamps do not become trusted by parsing."""

    trusted_decision_time: V1UtcTime
    trusted_time_receipt_digest: V1Digest
    event_time_requirement: Literal["required", "not_applicable"]
    authenticated_event_time: V1UtcTime | None
    event_time_evidence_digest: V1Digest | None
    event_time_policy_digest: V1Digest
    event_time_nonapplicability_evidence_digest: V1Digest | None

    @model_validator(mode="after")
    def _require_event_time_facts(self) -> RuntimeTimeContext:
        if self.event_time_requirement == "required":
            if self.authenticated_event_time is None or self.event_time_evidence_digest is None:
                raise ValueError("required event time needs its time and evidence")
            if self.event_time_nonapplicability_evidence_digest is not None:
                raise ValueError("required event time cannot assert nonapplicability")
        elif (
            self.authenticated_event_time is not None
            or self.event_time_evidence_digest is not None
            or self.event_time_nonapplicability_evidence_digest is None
        ):
            raise ValueError("event-time nonapplicability needs explicit evidence and null time")
        return self


class RuntimeSignerContext(V1ClosedValue):
    """Authority claims bound inside DSSE payload, never accepted as verified facts."""

    signer_id: V1Identifier
    issuer_id: V1Identifier
    key_id: V1Identifier
    key_snapshot_digest: V1Digest
    trust_snapshot_digest: V1Digest
    authority_policy_digest: V1Digest
    role: V1Identifier
    scope_id: V1Identifier
    scope_digest: V1Digest
    tenant_id: V1Identifier
    key_valid_from: V1UtcTime
    key_valid_until: V1UtcTime
    revocation_state: Literal["not_revoked", "revoked", "unresolved"]
    revocation_evidence_digest: V1Digest
    revocation_evaluated_at: V1UtcTime
    revocation_effective_at: V1UtcTime | None

    @model_validator(mode="after")
    def _require_revocation_facts(self) -> RuntimeSignerContext:
        valid_from = datetime.fromisoformat(self.key_valid_from[:-1] + "+00:00")
        valid_until = datetime.fromisoformat(self.key_valid_until[:-1] + "+00:00")
        if valid_from > valid_until:
            raise ValueError("key validity start must not follow its end")
        if self.revocation_state == "not_revoked" and self.revocation_effective_at is not None:
            raise ValueError("not-revoked context requires explicit null revocation time")
        if self.revocation_state == "revoked" and self.revocation_effective_at is None:
            raise ValueError("revoked key context needs an explicit effective time")
        # Revoked/unresolved contexts remain inspectable evidence. This validator
        # grants no eligibility and does not evaluate asserted validity facts.
        return self


class RuntimeSignedClaim(V1ClosedValue):
    """Bounded RFC 8785 payload proposal for artifact-specific runtime signatures."""

    claim_format: Literal["agent-assure-runtime-signed-claim/v1"]
    signature_profile: Literal["signature-envelope/v1"]
    algorithm: Literal["Ed25519"]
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
    subject_contract_id: RuntimeSubjectContract
    subject_digest: V1Digest
    subject_schema_digest: V1Digest
    subject_projection_id: V1Identifier
    subject_projection_digest: V1Digest
    signature_domain: V1Identifier
    payload_type: V1Identifier
    signature_policy_digest: V1Digest
    scope_id: V1Identifier
    scope_digest: V1Digest
    tenant_id: V1Identifier
    candidate_digest: V1Digest | None
    candidate_applicability_policy_digest: V1Digest
    environment_id: V1Identifier
    replay: RuntimeReplayContext
    time: RuntimeTimeContext
    signers: Annotated[
        V1Tuple[RuntimeSignerContext],
        Field(min_length=1, max_length=MAX_RUNTIME_SIGNATURES),
    ]

    @model_validator(mode="after")
    def _bind_exact_profile_and_signer_contexts(self) -> RuntimeSignedClaim:
        (
            domain,
            payload_type,
            projection_id,
        ) = RUNTIME_SIGNATURE_SUBJECT_PROFILES[self.subject_contract_id]
        # Purpose is inside the authenticated claim and its signature domain.
        # TRUST must resolve allowed (contract, purpose, authority, scope) pairs
        # from signature_policy_digest; the eight-way enum is not permission.
        domain += ":" + self.authority_domain
        if (
            self.signature_domain != domain
            or self.payload_type != payload_type
            or self.subject_projection_id != projection_id
        ):
            raise ValueError("runtime subject profile does not match the closed contract map")
        key_ids = tuple(signer.key_id for signer in self.signers)
        if key_ids != tuple(sorted(set(key_ids), key=lambda value: value.encode("utf-8"))):
            raise ValueError("runtime signer keys must be unique and canonically ordered")
        if any(
            signer.scope_id != self.scope_id
            or signer.scope_digest != self.scope_digest
            or signer.tenant_id != self.tenant_id
            for signer in self.signers
        ):
            raise ValueError("runtime signer contexts must bind the exact claim scope and tenant")
        return self


class RuntimeDsseSignature(V1ClosedValue):
    """DSSE keyid is a hint; matching a signed context does not establish trust."""

    keyid: V1Identifier
    sig: RuntimeEd25519SignatureBase64


class RuntimeDsseEnvelope(V1ClosedValue):
    """Closed DSSE JSON transport profile; no verification operation is implemented."""

    payload: RuntimePayloadBase64
    payload_type: V1Identifier = Field(alias="payloadType")
    signatures: Annotated[
        V1Tuple[RuntimeDsseSignature],
        Field(min_length=1, max_length=MAX_RUNTIME_SIGNATURES),
    ]

    @model_validator(mode="after")
    def _require_unique_ordered_signature_hints(self) -> RuntimeDsseEnvelope:
        key_ids = tuple(signature.keyid for signature in self.signatures)
        if key_ids != tuple(sorted(set(key_ids), key=lambda value: value.encode("utf-8"))):
            raise ValueError("DSSE signature key hints must be unique and canonically ordered")
        return self


class SignatureEnvelope(V1Artifact):
    """Detached runtime container; structural validity grants no authority."""

    contract_id: Literal["signature-envelope/v1"]
    artifact_kind: Literal["signature-envelope"]
    self_digest: V1Digest
    claim: RuntimeSignedClaim
    payload_digest: V1Digest
    dsse: RuntimeDsseEnvelope

    @model_validator(mode="after")
    def _bind_exact_authenticated_payload(self) -> SignatureEnvelope:
        payload = _decode_runtime_base64(
            self.dsse.payload,
            maximum_bytes=MAX_RUNTIME_SIGNED_CLAIM_BYTES,
        )
        if payload != canonical_bytes(self.claim.model_dump(mode="json")):
            raise ValueError("DSSE payload must equal the exact canonical signed claim bytes")
        if self.payload_digest != "sha256:" + hashlib.sha256(payload).hexdigest():
            raise ValueError("runtime payload digest does not bind the exact DSSE body")
        if self.dsse.payload_type != self.claim.payload_type:
            raise ValueError("DSSE payload type differs from its signed claim")
        if tuple(signature.keyid for signature in self.dsse.signatures) != tuple(
            signer.key_id for signer in self.claim.signers
        ):
            raise ValueError("DSSE key hints differ from the signed authority contexts")
        return self


# NEW SCHEMA-01D representation choices, not preexisting ADR field spellings.
# These are structural bounds and assertions, never an authority/qualification
# decision. SourceEventIdentity above remains the exact five-field value.
MODEL_IDENTITY_MAX_CHAIN = 16
MODEL_IDENTITY_MAX_CLAIMS = 128
MODEL_IDENTITY_MAX_REFERENCES = 64
MODEL_IDENTITY_MAX_LIMITATIONS = 64

ModelIdentityClass: TypeAlias = Literal[
    "immutable_local_artifact",
    "provider_attested_immutable_revision",
    "provider_resolved_nonimmutable_version",
    "mutable_alias",
]


class ModelIdentityScope(V1ClosedValue):
    candidate_subject_digest: V1Digest
    run_id: V1Identifier
    tenant_id: V1Identifier
    purpose_id: V1Identifier


class AvailableModelComponent(V1ClosedValue):
    availability: Literal["available"]
    reference_contract_id: V1Identifier
    subject_digest: V1Digest
    source_evidence_digest: V1Digest


class UnavailableModelComponent(V1ClosedValue):
    availability: Literal["unavailable"]
    reason_code: V1Identifier
    explanation: V1Reason


ModelComponent: TypeAlias = Annotated[
    AvailableModelComponent | UnavailableModelComponent,
    Field(discriminator="availability"),
]


class ModelExecutionEnvelope(V1ClosedValue):
    """References bind complete external subjects, including ordered transforms.

    A reference is data for later resolution. A nonempty digest alone does not
    prove that its subject exists, is complete or supplies an admitted envelope.
    """

    inference_configuration: ModelComponent
    routing_revision: ModelComponent
    system_policy_revision: ModelComponent
    transformations: ModelComponent
    tokenizer: ModelComponent
    runtime: ModelComponent
    tool_contract: ModelComponent
    cache: ModelComponent
    carryover_isolation: ModelComponent
    execution_isolation: ModelComponent

    def has_complete_declared_bindings(self) -> bool:
        return all(
            isinstance(component, AvailableModelComponent)
            for component in (
                self.inference_configuration,
                self.routing_revision,
                self.system_policy_revision,
                self.transformations,
                self.tokenizer,
                self.runtime,
                self.tool_contract,
                self.cache,
                self.carryover_isolation,
                self.execution_isolation,
            )
        )


class ModelExecutionWindow(V1ClosedValue):
    started_at_utc: V1UtcTime
    ended_at_utc: V1UtcTime

    @model_validator(mode="after")
    def require_ordered_window(self) -> Self:
        if _model_time(self.started_at_utc) > _model_time(self.ended_at_utc):
            raise ValueError("model execution window is reversed")
        return self


class LocalArtifactModelRevision(V1ClosedValue):
    revision_kind: Literal["local_artifact"]
    availability: Literal["available"]
    artifact_digest: V1Digest


class ProviderServingModelRevision(V1ClosedValue):
    revision_kind: Literal["provider_serving_revision"]
    availability: Literal["available"]
    serving_revision: V1Identifier


class UnavailableModelRevision(V1ClosedValue):
    revision_kind: Literal["unavailable"]
    availability: Literal["unavailable"]
    reason_code: V1Identifier
    explanation: V1Reason


ImmutableModelRevision: TypeAlias = Annotated[
    LocalArtifactModelRevision | ProviderServingModelRevision,
    Field(discriminator="revision_kind"),
]
ModelRevision: TypeAlias = Annotated[
    LocalArtifactModelRevision | ProviderServingModelRevision | UnavailableModelRevision,
    Field(discriminator="revision_kind"),
]


class AvailableReportedModelVersion(V1ClosedValue):
    availability: Literal["available"]
    reported_version: V1Identifier
    source_evidence_digest: V1Digest


class UnavailableReportedModelVersion(V1ClosedValue):
    availability: Literal["unavailable"]
    reason_code: V1Identifier
    explanation: V1Reason


ReportedModelVersion: TypeAlias = Annotated[
    AvailableReportedModelVersion | UnavailableReportedModelVersion,
    Field(discriminator="availability"),
]


class ModelAttestationCoverage(V1ClosedValue):
    provider_id: V1Identifier
    model_name: V1Identifier
    revision: ImmutableModelRevision
    execution_envelope: ModelExecutionEnvelope
    execution_window: ModelExecutionWindow


class ModelAttestationChainReference(V1ClosedValue):
    """Ordered leaf-to-trust-anchor references; no chain is verified here."""

    subject_digest: V1Digest
    issuer_id: V1Identifier
    signer_key_id: V1Identifier
    authority_profile_digest: V1Digest
    trust_snapshot_digest: V1Digest
    signature_envelope_digest: V1Digest


class AvailableModelAttestation(V1ClosedValue):
    availability: Literal["available"]
    authority_kind: Literal["local_artifact_authority", "provider_serving_authority"]
    authority_id: V1Identifier
    authority_admission_digest: V1Digest
    trust_snapshot_digest: V1Digest
    attestation_subject_digest: V1Digest
    signature_envelope_digest: V1Digest
    valid_from_utc: V1UtcTime
    valid_until_utc: V1UtcTime
    coverage: ModelAttestationCoverage
    chain_references: Annotated[
        V1Tuple[ModelAttestationChainReference],
        Field(
            min_length=1,
            max_length=MODEL_IDENTITY_MAX_CHAIN,
            json_schema_extra={"uniqueItems": True},
        ),
    ]

    @model_validator(mode="after")
    def require_bounded_consistent_attestation_data(self) -> Self:
        if _model_time(self.valid_from_utc) >= _model_time(self.valid_until_utc):
            raise ValueError("model attestation validity is empty or reversed")
        window = self.coverage.execution_window
        if not (
            _model_time(self.valid_from_utc)
            <= _model_time(window.started_at_utc)
            <= _model_time(window.ended_at_utc)
            < _model_time(self.valid_until_utc)
        ):
            raise ValueError("model attestation does not cover the complete execution window")
        if not self.coverage.execution_envelope.has_complete_declared_bindings():
            raise ValueError(
                "available model attestation requires all declared envelope components",
            )
        chain_signatures = [row.signature_envelope_digest for row in self.chain_references]
        if len(chain_signatures) != len(set(chain_signatures)):
            raise ValueError("model attestation chain repeats a signature reference")
        if any(
            row.trust_snapshot_digest != self.trust_snapshot_digest for row in self.chain_references
        ):
            raise ValueError("model attestation chain changes its declared trust snapshot")
        return self


class UnavailableModelAttestation(V1ClosedValue):
    availability: Literal["unavailable"]
    reason_code: V1Identifier
    explanation: V1Reason


ModelAttestation: TypeAlias = Annotated[
    AvailableModelAttestation | UnavailableModelAttestation,
    Field(discriminator="availability"),
]


class ModelClaimIdentityAssessment(V1ClosedValue):
    """Claim-local assessment data; an asserted eligible row grants no authority."""

    claim_id: V1Identifier
    claim_kind: Literal[
        "stable_b1",
        "stable_d1",
        "deterministic_temporal",
        "provider_version_family",
        "scoped_deployment_observation",
    ]
    statistical_method_contract_id: V1Identifier | None
    disposition: Literal["eligible", "advisory_only", "ineligible", "not_evaluated"]
    policy_digest: V1Digest
    supporting_record_digests: Annotated[
        V1Tuple[V1Digest],
        Field(max_length=MODEL_IDENTITY_MAX_REFERENCES, json_schema_extra={"uniqueItems": True}),
    ]
    reason_codes: Annotated[
        V1Tuple[V1Identifier],
        Field(max_length=MODEL_IDENTITY_MAX_REFERENCES),
    ]
    limitations: Annotated[
        V1Tuple[V1Reason],
        Field(max_length=MODEL_IDENTITY_MAX_LIMITATIONS),
    ]

    @model_validator(mode="after")
    def require_exact_method_and_assessment_references(self) -> Self:
        expected_method = {
            "stable_b1": "uniform-beta-binomial/v1",
            "stable_d1": "bounded-mean-directional-e/v1",
        }.get(self.claim_kind)
        if self.statistical_method_contract_id != expected_method:
            raise ValueError("claim kind and explicit statistical method reference disagree")
        references = self.supporting_record_digests
        if references != tuple(sorted(set(references))):
            raise ValueError(
                "model claim supporting references require unique canonical digest order",
            )
        if len(self.reason_codes) != len(set(self.reason_codes)):
            raise ValueError("model claim assessment repeats a reason code")
        if self.disposition == "eligible" and not references:
            raise ValueError(
                "an eligible identity assessment requires supporting record references",
            )
        if self.disposition != "eligible" and not self.reason_codes:
            raise ValueError("noneligible identity assessment requires an explicit reason")
        return self


def _model_time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


class ModelIdentity(V1Artifact):
    """Complete identity assertion data, without attestation or method admission.

    Available revisions, complete envelopes, chain references and eligible rows
    are producer assertions until independently resolved and verified under the
    exact policy/trust/qualification context. This DTO performs no such action.
    """

    contract_id: Literal["model-identity/v1"]
    artifact_kind: Literal["model-identity"]
    self_digest: V1Digest
    scope: ModelIdentityScope
    provider_id: V1Identifier
    model_name: V1Identifier
    identity_class: ModelIdentityClass
    revision: ModelRevision
    reported_version: ReportedModelVersion
    execution_envelope: ModelExecutionEnvelope
    execution_window: ModelExecutionWindow
    issued_at_utc: V1UtcTime
    expires_at_utc: V1UtcTime
    trust_snapshot_digest: V1Digest
    attestation: ModelAttestation
    observation_signature_references: Annotated[
        V1Tuple[V1Digest],
        Field(max_length=MODEL_IDENTITY_MAX_REFERENCES, json_schema_extra={"uniqueItems": True}),
    ]
    consistency_evidence_references: Annotated[
        V1Tuple[V1Digest],
        Field(max_length=MODEL_IDENTITY_MAX_REFERENCES, json_schema_extra={"uniqueItems": True}),
    ]
    claim_assessments: Annotated[
        V1Tuple[ModelClaimIdentityAssessment],
        Field(max_length=MODEL_IDENTITY_MAX_CLAIMS),
    ]
    limitations: Annotated[
        V1Tuple[V1Reason],
        Field(max_length=MODEL_IDENTITY_MAX_LIMITATIONS),
    ]
    authorization_effect: Literal["none"]

    @model_validator(mode="after")
    def require_class_revision_attestation_and_claim_consistency(self) -> Self:
        if _model_time(self.issued_at_utc) >= _model_time(self.expires_at_utc):
            raise ValueError("model identity issue/expiry interval is empty or reversed")
        if _model_time(self.execution_window.ended_at_utc) >= _model_time(self.expires_at_utc):
            raise ValueError("model identity expires before its complete execution window ends")
        if self.identity_class == "immutable_local_artifact":
            if not isinstance(self.revision, LocalArtifactModelRevision):
                raise ValueError(
                    "immutable local identity requires the explicit artifact digest branch",
                )
        elif self.identity_class == "provider_attested_immutable_revision":
            if not isinstance(self.revision, ProviderServingModelRevision):
                raise ValueError(
                    "provider-attested identity requires the actual serving revision branch",
                )
            if not isinstance(self.attestation, AvailableModelAttestation):
                raise ValueError(
                    "provider-attested identity requires complete declared attestation data",
                )
        else:
            if not isinstance(self.revision, UnavailableModelRevision):
                raise ValueError("tier-3 identity cannot assert an immutable serving revision")
            if not isinstance(self.attestation, UnavailableModelAttestation):
                raise ValueError(
                    "tier-3 identity cannot promote wrapper signatures into serving attestation",
                )
            if not self.limitations:
                raise ValueError("tier-3 identity requires explicit identity limitations")
            if self.identity_class == "provider_resolved_nonimmutable_version" and not isinstance(
                self.reported_version,
                AvailableReportedModelVersion,
            ):
                raise ValueError(
                    "resolved nonimmutable identity requires its separately reported version",
                )

        if isinstance(self.attestation, AvailableModelAttestation):
            expected_authority = (
                "local_artifact_authority"
                if self.identity_class == "immutable_local_artifact"
                else "provider_serving_authority"
            )
            if self.attestation.authority_kind != expected_authority:
                raise ValueError(
                    "model identity class and declared attestation authority kind disagree",
                )
            coverage = self.attestation.coverage
            if (
                coverage.provider_id != self.provider_id
                or coverage.model_name != self.model_name
                or coverage.revision != self.revision
                or coverage.execution_envelope != self.execution_envelope
                or coverage.execution_window != self.execution_window
                or self.attestation.trust_snapshot_digest != self.trust_snapshot_digest
            ):
                raise ValueError(
                    "model attestation coverage differs from the exact identity envelope",
                )

        for references in (
            self.observation_signature_references,
            self.consistency_evidence_references,
        ):
            if references != tuple(sorted(set(references))):
                raise ValueError(
                    "model diagnostic references require unique canonical digest order",
                )
        claim_ids = [row.claim_id for row in self.claim_assessments]
        if len(claim_ids) != len(set(claim_ids)):
            raise ValueError("model identity repeats a claim assessment")
        for claim in self.claim_assessments:
            if claim.claim_kind in {"stable_b1", "stable_d1"}:
                if self.identity_class in {
                    "provider_resolved_nonimmutable_version",
                    "mutable_alias",
                }:
                    if claim.disposition == "eligible":
                        raise ValueError("tier-3 identity is not release-bearing for stable B1/D1")
                    if "PROVIDER_IDENTITY_NOT_RELEASE_BEARING" not in claim.reason_codes:
                        raise ValueError(
                            "tier-3 stable assessment requires the exact nonpromotion reason",
                        )
                elif claim.disposition == "eligible" and (
                    not isinstance(self.attestation, AvailableModelAttestation)
                    or not self.execution_envelope.has_complete_declared_bindings()
                ):
                    raise ValueError(
                        "stable identity eligibility assertion needs complete declared bindings",
                    )
            if (
                self.identity_class == "mutable_alias"
                and claim.claim_kind == "provider_version_family"
                and claim.disposition == "eligible"
            ):
                raise ValueError(
                    "mutable alias cannot claim provider/version-family identity eligibility",
                )
        return self
