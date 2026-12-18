"""Eligibility experiment for a verifier-owned synthetic trust context.

The caller supplies the exact synthetic policy, time receipt, key roster and
lineage bindings independently of the envelope. This prototype measures a
single source-event claim for evidence eligibility. It grants no release
authority and has no registry, network, signer, or consumer integration.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Literal

from agent_assure.canonical.v1 import source_event_identity_projection_bytes
from agent_assure.release_trust.v1_serialization import (
    PublicSignatureVerifier,
    SuppliedPublicKey,
    inspect_runtime_signature,
    verify_runtime_signatures,
)
from agent_assure.schema.common import ReasonCode
from agent_assure.schema.v1_base import require_utc_wire_time
from agent_assure.schema.v1_identity import (
    RuntimeReplayContext,
    RuntimeSignedClaim,
    RuntimeSignerContext,
    RuntimeTimeContext,
    SourceEventIdentity,
)

_SYNTHETIC_SCOPE_ROLES = MappingProxyType(
    {
        ("observation", "observed_execution"): "fixture-independent-observer",
        ("approval", "observed_approval"): "fixture-human-approver",
    }
)
_PRINCIPAL_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

EvidenceKind = Literal["independent_observation", "llm_judgment", "self_report", "unqualified"]
EligibilityReason = Literal[
    "eligible",
    "missing_evidence",
    "invalid_envelope",
    "invalid_signature",
    "verifier_error",
    "scope_mismatch",
    "unsupported_claim_context",
    "subject_mismatch",
    "signer_mismatch",
    "signer_role_not_allowed",
    "signer_key_reused",
    "time_mismatch",
    "key_not_yet_valid",
    "key_expired",
    "revocation_stale",
    "key_revoked",
    "revocation_unresolved",
    "independent_evidence_missing",
    ReasonCode.LLM_JUDGE_VERDICT_BEARING_NOT_SUPPORTED,
]


class SignatureRejected(Exception):
    """The synthetic verifier has definitively rejected the signature."""


@dataclass(frozen=True, slots=True)
class SignedSyntheticEvidence:
    """Actual envelope bytes and separately obtained original and projection pins."""

    original_bytes: bytes
    original_sha256: str
    envelope_digest: str


@dataclass(frozen=True, slots=True)
class SyntheticTrustedSigner:
    """Verifier-selected signer, key and resolved principal from the synthetic roster."""

    context: RuntimeSignerContext
    key: SuppliedPublicKey
    principal_digest: str | None = None


@dataclass(frozen=True, slots=True)
class SyntheticEvidenceSubject:
    """Verifier-owned lineage classification and resolved producer principal."""

    identity: SourceEventIdentity
    schema_digest: str
    kind: EvidenceKind
    principal_digest: str | None = None


@dataclass(frozen=True, slots=True)
class SyntheticTrustContext:
    """Selected scope, signer roster and expected event lineage for one evaluation."""

    authority_domain: Literal["observation", "approval"]
    scope_id: str
    scope_digest: str
    tenant_id: str
    run_id: str
    environment_id: str
    signature_policy_digest: str
    candidate_applicability_policy_digest: str
    replay: RuntimeReplayContext
    time: RuntimeTimeContext
    signers: tuple[SyntheticTrustedSigner, ...]
    subject: SyntheticEvidenceSubject | None


@dataclass(frozen=True, slots=True)
class SyntheticEligibility:
    reason: EligibilityReason
    authorization_effect: Literal["none"] = field(default="none", init=False)

    @property
    def outcome(self) -> Literal["eligible_evidence_present", "inconclusive"]:
        return "eligible_evidence_present" if self.reason == "eligible" else "inconclusive"

    @property
    def advisory(self) -> bool:
        return self.reason == ReasonCode.LLM_JUDGE_VERDICT_BEARING_NOT_SUPPORTED


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _time(value: str) -> datetime:
    return datetime.fromisoformat(require_utc_wire_time(value).replace("Z", "+00:00"))


def _same_scope(claim: RuntimeSignedClaim, context: SyntheticTrustContext) -> bool:
    return (
        claim.authority_domain,
        claim.scope_id,
        claim.scope_digest,
        claim.tenant_id,
        claim.environment_id,
        claim.signature_policy_digest,
    ) == (
        context.authority_domain,
        context.scope_id,
        context.scope_digest,
        context.tenant_id,
        context.environment_id,
        context.signature_policy_digest,
    )


def _same_subject(
    claim: RuntimeSignedClaim, subject: SyntheticEvidenceSubject, run_id: str
) -> bool:
    # The synthetic profile uses canonical source-event bytes for the original
    # and projection, so both signed digest pins must match those bytes.
    projected = source_event_identity_projection_bytes(subject.identity.model_dump(mode="json"))
    expected_digest = _digest(projected)
    return (
        subject.identity.run_id == run_id
        and claim.subject_contract_id == subject.identity.identity_contract_id
        and claim.subject_schema_digest == subject.schema_digest
        and claim.subject_digest == expected_digest
        and claim.subject_projection_digest == expected_digest
    )


def _signer_status(
    signer: RuntimeSignerContext, decision_time: datetime
) -> EligibilityReason | None:
    # Validity is half-open. Current and resolved revocation comes from the
    # separately pinned roster at the evaluation instant; stale status is held.
    if decision_time < _time(signer.key_valid_from):
        return "key_not_yet_valid"
    if decision_time >= _time(signer.key_valid_until):
        return "key_expired"
    if _time(signer.revocation_evaluated_at) != decision_time:
        return "revocation_stale"
    if signer.revocation_state == "revoked":
        return "key_revoked"
    if signer.revocation_state != "not_revoked":
        return "revocation_unresolved"
    return None


def _has_independent_principals(
    subject: SyntheticEvidenceSubject, signers: tuple[SyntheticTrustedSigner, ...]
) -> bool:
    # Only the verifier can resolve aliases to an authenticated principal. An exact
    # event identity must retain its original spelling for envelope subject checks.
    producer = subject.principal_digest
    if type(producer) is not str or _PRINCIPAL_DIGEST.fullmatch(producer) is None:
        return False
    seen = {producer}
    for row in signers:
        principal = row.principal_digest
        if (
            type(principal) is not str
            or _PRINCIPAL_DIGEST.fullmatch(principal) is None
            or principal in seen
            or row.context.signer_id == subject.identity.producer_id
        ):
            return False
        seen.add(principal)
    return True


def assess_synthetic_eligibility(
    evidence: SignedSyntheticEvidence | None,
    *,
    context: SyntheticTrustContext,
    verifier: PublicSignatureVerifier,
) -> SyntheticEligibility:
    """Evaluate this fixture claim against independent pins and public key verification.

    A verifier adapter must translate only a definitive backend rejection to
    ``SignatureRejected``. Other verification failures leave the result indeterminate.
    Each signer must have the role selected for the fixture scope and a distinct
    public key. For independent evidence, the verifier must supply canonical principal
    digests from authenticated lineage outside the envelope. The producer and all
    signers must represent distinct principals.
    """
    if evidence is None:
        return SyntheticEligibility("missing_evidence")
    try:
        readback = inspect_runtime_signature(
            evidence.original_bytes,
            expected_original_sha256=evidence.original_sha256,
            expected_envelope_digest=evidence.envelope_digest,
        )
    except ValueError:
        return SyntheticEligibility("invalid_envelope")

    claim = readback.prepared.claim
    allowed_role = _SYNTHETIC_SCOPE_ROLES.get((claim.authority_domain, claim.scope_id))
    if allowed_role is None or not _same_scope(claim, context):
        return SyntheticEligibility("scope_mismatch")
    # This fixture binds explicit nonapplicability records for replay and
    # event time. Claims requiring those obligations need a different verifier.
    if (
        claim.candidate_digest is not None
        or claim.candidate_applicability_policy_digest
        != context.candidate_applicability_policy_digest
        or claim.replay.applicability != "not_applicable"
        or claim.replay != context.replay
        or claim.time.event_time_requirement != "not_applicable"
    ):
        return SyntheticEligibility("unsupported_claim_context")
    if claim.time != context.time:
        return SyntheticEligibility("time_mismatch")
    decision_time = _time(context.time.trusted_decision_time)
    if claim.signers != tuple(row.context for row in context.signers) or any(
        row.key.key_id != row.context.key_id
        or _digest(row.key.public_key_bytes) != row.context.key_snapshot_digest
        for row in context.signers
    ):
        return SyntheticEligibility("signer_mismatch")
    if len({row.key.public_key_bytes for row in context.signers}) != len(context.signers):
        return SyntheticEligibility("signer_key_reused")
    for row in context.signers:
        if row.context.role != allowed_role:
            return SyntheticEligibility("signer_role_not_allowed")
        signer_issue = _signer_status(row.context, decision_time)
        if signer_issue is not None:
            return SyntheticEligibility(signer_issue)

    subject = context.subject
    if subject is None:
        return SyntheticEligibility("independent_evidence_missing")
    if not _same_subject(claim, subject, context.run_id):
        return SyntheticEligibility("subject_mismatch")
    try:
        verify_runtime_signatures(
            evidence.original_bytes,
            expected_original_sha256=evidence.original_sha256,
            expected_envelope_digest=evidence.envelope_digest,
            supplied_keys=tuple(row.key for row in context.signers),
            verifier=verifier,
        )
    except SignatureRejected:
        return SyntheticEligibility("invalid_signature")
    except Exception:
        return SyntheticEligibility("verifier_error")

    if subject.kind == "llm_judgment":
        return SyntheticEligibility(ReasonCode.LLM_JUDGE_VERDICT_BEARING_NOT_SUPPORTED)
    if subject.kind != "independent_observation" or not _has_independent_principals(
        subject, context.signers
    ):
        return SyntheticEligibility("independent_evidence_missing")
    return SyntheticEligibility("eligible")
