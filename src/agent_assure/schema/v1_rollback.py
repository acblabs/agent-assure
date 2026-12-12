"""Exceptional rollback wire data; no deployment, nonce CAS or normal authorization."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal, Self, TypeAlias

from pydantic import BeforeValidator, Field, StringConstraints, model_validator

from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1PositiveCount,
    V1Tuple,
    V1UtcTime,
    raw_v1_root_digest,
)


def _false(value: object) -> object:
    if type(value) is not bool or value:
        raise ValueError("rollback records require literal false, not integer zero")
    return value


RollbackFalse: TypeAlias = Annotated[Literal[False], BeforeValidator(_false)]
RollbackNonce: TypeAlias = Annotated[
    str, StringConstraints(strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
]


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


class RollbackScope(V1ClosedValue):
    tenant_id: V1Identifier
    deployment_id: V1Identifier
    deployment_scope_digest: V1Digest
    source_candidate_manifest_digest: V1Digest
    target_candidate_manifest_digest: V1Digest

    @model_validator(mode="after")
    def _require_distinct_target(self) -> Self:
        if self.source_candidate_manifest_digest == self.target_candidate_manifest_digest:
            raise ValueError("rollback must identify a distinct source and last-known-good target")
        return self


class RollbackPolicyReference(V1ClosedValue):
    """Pinned external policy; no producer statement makes it admitted or true."""

    policy_kind: Literal[
        "outage_predicate",
        "nonce_store",
        "monitoring_stop",
        "reconciliation",
        "capsule_freshness",
        "nonce_generation",
        "supersession",
        "signature_authority",
    ]
    contract_id: V1Identifier
    schema_digest: V1Digest
    policy_digest: V1Digest
    admission_receipt_digest: V1Digest
    trusted_policy_index_digest: V1Digest
    trust_snapshot_digest: V1Digest
    scope_digest: V1Digest


class RollbackNonceStoreDescriptor(V1ClosedValue):
    store_id: V1Identifier
    descriptor_digest: V1Digest
    backend_contract_digest: V1Digest
    version_contract_digest: V1Digest
    trusted_store_policy: RollbackPolicyReference
    failure_domain_id: V1Identifier
    assurance_registry_failure_domain_id: V1Identifier
    failure_domain_separation_evidence_digest: V1Digest
    sole_authorizer_id: V1Identifier
    command_outbox_contract_digest: V1Digest

    @model_validator(mode="after")
    def _require_separate_store_descriptor(self) -> Self:
        if self.failure_domain_id == self.assurance_registry_failure_domain_id:
            raise ValueError("rollback nonce store cannot share registry failure domain")
        if self.trusted_store_policy.policy_kind != "nonce_store":
            raise ValueError("nonce-store descriptor contains a different policy kind")
        return self


class RollbackSigner(V1ClosedValue):
    person_id: V1Identifier
    key_id: V1Identifier
    role: Literal["release_policy_owner", "independent_security"]
    assignment_digest: V1Digest
    competence_receipt_digest: V1Digest
    authority_admission_digest: V1Digest
    trusted_roster_digest: V1Digest
    trusted_key_snapshot_digest: V1Digest


class RollbackDetachedSignature(V1ClosedValue):
    """External validation-context reference, never a capsule subject field."""

    signer_person_id: V1Identifier
    signer_key_id: V1Identifier
    signature_envelope_digest: V1Digest


class RollbackCapsuleSignatureSet(V1ClosedValue):
    """Required external context; structural agreement is not crypto verification."""

    capsule_digest: V1Digest
    assigned_signers: Annotated[V1Tuple[RollbackSigner], Field(min_length=2, max_length=2)]
    signatures: Annotated[V1Tuple[RollbackDetachedSignature], Field(min_length=2, max_length=2)]

    @model_validator(mode="after")
    def _require_exact_distinct_assignment(self) -> Self:
        if {signer.role for signer in self.assigned_signers} != {
            "release_policy_owner",
            "independent_security",
        }:
            raise ValueError("signature context needs both assigned rollback roles")
        expected = {(signer.person_id, signer.key_id) for signer in self.assigned_signers}
        actual = {(row.signer_person_id, row.signer_key_id) for row in self.signatures}
        if (
            len({signer.person_id for signer in self.assigned_signers}) != 2
            or len({signer.key_id for signer in self.assigned_signers}) != 2
            or expected != actual
            or len({row.signature_envelope_digest for row in self.signatures}) != 2
        ):
            raise ValueError(
                "signature context does not cover the exact two distinct assigned people/keys"
            )
        return self

    def assert_capsule(self, capsule: ExceptionalDeploymentAuthorization) -> None:
        if self.capsule_digest != capsule.self_digest or self.assigned_signers != capsule.signers:
            raise ValueError("external signature context changes the exact capsule/assignments")


class ExceptionalDeploymentAuthorization(V1Artifact):
    contract_id: Literal["exceptional-deployment-authorization/v1"]
    artifact_kind: Literal["exceptional-deployment-authorization"]
    self_digest: V1Digest
    scope: RollbackScope
    subtype: Literal["last-known-good-rollback/v1"]
    capsule_id: V1Identifier
    capsule_version: V1PositiveCount
    prior_normal_authorization_digest: V1Digest
    prior_statistical_decision_digest: V1Digest
    registration_projection_digest: V1Digest
    alpha_allocation_record_digest: V1Digest
    prior_successful_ordinary_release_receipt_digest: V1Digest
    issuance_registry_availability_receipt_digest: V1Digest
    last_verified_assurance_head_digest: V1Digest
    last_verified_head_commit_proof_digest: V1Digest
    last_verified_at_utc: V1UtcTime
    trusted_registry_descriptor_digest: V1Digest
    outage_predicate: RollbackPolicyReference
    freshness_policy: RollbackPolicyReference
    nonce_generation_policy: RollbackPolicyReference
    supersession_policy: RollbackPolicyReference
    monitoring_automatic_stop_policy: RollbackPolicyReference
    reconciliation_policy: RollbackPolicyReference
    signature_authority_policy: RollbackPolicyReference
    nonce: RollbackNonce
    nonce_store: RollbackNonceStoreDescriptor
    issued_at_utc: V1UtcTime
    expires_at_utc: V1UtcTime
    maximum_age_seconds: V1PositiveCount
    maximum_age_basis: Literal["capsule_issuance", "last_verified_head"]
    reconciliation_deadline_utc: V1UtcTime
    superseded_unused_capsule_set_digest: V1Digest
    signers: Annotated[V1Tuple[RollbackSigner], Field(min_length=2, max_length=2)]
    permitted_operation: Literal["rollback_only"]
    normal_authorized: RollbackFalse
    grants_new_statistical_pass: RollbackFalse
    permits_evidence_substitution: RollbackFalse
    permits_protected_ref_rewind: RollbackFalse

    @model_validator(mode="after")
    def _require_closed_capsule_context(self) -> Self:
        if not (
            _time(self.last_verified_at_utc)
            <= _time(self.issued_at_utc)
            < _time(self.expires_at_utc)
            <= _time(self.reconciliation_deadline_utc)
        ):
            raise ValueError("capsule trusted-time sequence is reversed or empty")
        age_origin = (
            self.issued_at_utc
            if self.maximum_age_basis == "capsule_issuance"
            else self.last_verified_at_utc
        )
        elapsed = _time(self.expires_at_utc) - _time(age_origin)
        microseconds = (elapsed.days * 86_400 + elapsed.seconds) * 1_000_000 + elapsed.microseconds
        if microseconds > self.maximum_age_seconds * 1_000_000:
            raise ValueError("capsule expiry exceeds its explicit maximum age")
        for policy, kind in (
            (self.outage_predicate, "outage_predicate"),
            (self.freshness_policy, "capsule_freshness"),
            (self.nonce_generation_policy, "nonce_generation"),
            (self.supersession_policy, "supersession"),
            (self.monitoring_automatic_stop_policy, "monitoring_stop"),
            (self.reconciliation_policy, "reconciliation"),
            (self.signature_authority_policy, "signature_authority"),
        ):
            if (
                policy.policy_kind != kind
                or policy.scope_digest != self.scope.deployment_scope_digest
            ):
                raise ValueError("capsule policy kind or exact deployment scope differs")
        if {signer.role for signer in self.signers} != {
            "release_policy_owner",
            "independent_security",
        }:
            raise ValueError("capsule needs both distinct assigned authority roles")
        people = {signer.person_id for signer in self.signers}
        keys = {signer.key_id for signer in self.signers}
        if len(people) != 2 or len(keys) != 2:
            raise ValueError("capsule cannot reuse one person or credential for both signatures")
        if len({signer.trusted_roster_digest for signer in self.signers}) != 1:
            raise ValueError("capsule signer assignments use different roster snapshots")
        return self


class RollbackCommand(V1ClosedValue):
    operation: Literal["rollback"]
    command_id: V1Identifier
    idempotency_key: V1Digest
    scope: RollbackScope
    capsule_digest: V1Digest
    nonce: RollbackNonce
    exact_command_digest: V1Digest


class RollbackNonceState(V1Artifact):
    contract_id: Literal["rollback-nonce-state/v1"]
    artifact_kind: Literal["rollback-nonce-state"]
    self_digest: V1Digest
    scope: RollbackScope
    capsule_digest: V1Digest
    nonce: RollbackNonce
    store_descriptor_digest: V1Digest
    store_version: V1Identifier
    expected_store_version: V1Identifier | None
    predecessor_state_digest: V1Digest | None
    state: Literal["ISSUED", "CONSUMED"]
    committed_command: RollbackCommand | None
    transaction_intent_digest: V1Digest
    committed_at_utc: V1UtcTime
    commit_tick: V1Count
    sole_authorizer_id: V1Identifier

    @model_validator(mode="after")
    def _require_monotone_nonce_shape(self) -> Self:
        if self.state == "ISSUED":
            if any(
                value is not None
                for value in (
                    self.expected_store_version,
                    self.predecessor_state_digest,
                    self.committed_command,
                )
            ):
                raise ValueError("initial ISSUED nonce state has no predecessor or command")
        else:
            if (
                self.expected_store_version is None
                or self.predecessor_state_digest is None
                or self.committed_command is None
            ):
                raise ValueError("CONSUMED state binds expected predecessor and exact command")
            if (
                self.expected_store_version == self.store_version
                or self.predecessor_state_digest == self.self_digest
            ):
                raise ValueError("nonce consumption must advance a distinct expected version")
            command = self.committed_command
            if (
                command.scope != self.scope
                or command.capsule_digest != self.capsule_digest
                or command.nonce != self.nonce
            ):
                raise ValueError(
                    "committed rollback command changes capsule, nonce or deployment scope"
                )
        return self


class RollbackConsumptionReceipt(V1Artifact):
    contract_id: Literal["rollback-consumption-receipt/v1"]
    artifact_kind: Literal["rollback-consumption-receipt"]
    self_digest: V1Digest
    scope: RollbackScope
    capsule_digest: V1Digest
    nonce: RollbackNonce
    expected_issued_state: RollbackNonceState
    winning_consumed_state: RollbackNonceState
    exact_committed_command: RollbackCommand
    winning_cas_commit_evidence_digest: V1Digest
    verifier_id: V1Identifier
    verifier_trust_snapshot_digest: V1Digest
    outage_predicate_contract_digest: V1Digest
    outage_evaluation_receipt_digest: V1Digest
    observed_at_utc: V1UtcTime
    request_id: V1Identifier
    request_disposition: Literal["winning_commit", "idempotent_replay", "concurrent_loser"]
    new_rollback_authorization: bool
    normal_authorized: RollbackFalse

    @model_validator(mode="after")
    def _bind_one_winning_command(self) -> Self:
        previous, winning = self.expected_issued_state, self.winning_consumed_state
        if previous.state != "ISSUED" or winning.state != "CONSUMED":
            raise ValueError("receipt must resolve the one ISSUED to CONSUMED transition")
        for state in (previous, winning):
            if (
                state.scope != self.scope
                or state.capsule_digest != self.capsule_digest
                or state.nonce != self.nonce
            ):
                raise ValueError("nonce states belong to a different capsule, nonce or scope")
            expected_digest = raw_v1_root_digest(
                state.contract_id, state.model_dump(mode="json", by_alias=True)
            )
            if state.self_digest != expected_digest:
                raise ValueError(
                    "embedded rollback nonce-state self-digest differs from its projection"
                )
        if (
            winning.predecessor_state_digest != previous.self_digest
            or winning.expected_store_version != previous.store_version
            or winning.store_descriptor_digest != previous.store_descriptor_digest
            or winning.sole_authorizer_id != previous.sole_authorizer_id
            or winning.commit_tick <= previous.commit_tick
            or _time(winning.committed_at_utc) < _time(previous.committed_at_utc)
            or _time(self.observed_at_utc) < _time(winning.committed_at_utc)
        ):
            raise ValueError("winning state does not consume the exact prior store state")
        if winning.committed_command != self.exact_committed_command:
            raise ValueError("receipt changes the one atomically committed rollback command")
        if self.new_rollback_authorization != (self.request_disposition == "winning_commit"):
            raise ValueError(
                "replayed or losing request cannot grant another rollback authorization"
            )
        return self
