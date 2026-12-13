"""Exact development writer inventory; these constants register no reader."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import datetime
from math import gcd
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, NamedTuple, TypeAlias, TypeVar, cast

from pydantic import (
    AfterValidator,
    BeforeValidator,
    ConfigDict,
    Field,
    GetJsonSchemaHandler,
    StringConstraints,
    model_validator,
)
from pydantic_core import CoreSchema

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.base import RFC8785_SAFE_INTEGER_MAX, FrozenStrictModel

V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc1"
V1_DEVELOPMENT_PACKAGE_VERSION: Final = "1.0.0a3.dev0"
V1_SCHEMA_CONTRACT_IDS: Final[tuple[str, ...]] = (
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
)

# Development-profile bounds. These bound structural inspection and do not
# qualify a method, admit a domain or authorize any record writer.
MAX_V1_WIRE_DEPTH: Final = 32
MAX_V1_WIRE_NODES: Final = 262_144
MAX_V1_WIRE_TEXT_BYTES: Final = 8 * 1024 * 1024
MAX_V1_WIRE_COLLECTION: Final = 65_536


def require_unicode_scalars(value: str) -> str:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise ValueError("v1 strings require Unicode scalar values")
    return value


V1Identifier: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=512),
    AfterValidator(require_unicode_scalars),
]
V1Reason: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=4096),
    AfterValidator(require_unicode_scalars),
]
V1Digest: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=71, max_length=71, pattern=r"^sha256:[0-9a-f]{64}$"),
]
V1Count: TypeAlias = Annotated[int, Field(strict=True, ge=0, le=RFC8785_SAFE_INTEGER_MAX)]
V1PositiveCount: TypeAlias = Annotated[
    int,
    Field(strict=True, ge=1, le=RFC8785_SAFE_INTEGER_MAX),
]

_UTC_WIRE_PATTERN = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})?Z$"


def require_utc_wire_time(value: str) -> str:
    if re.fullmatch(_UTC_WIRE_PATTERN, value) is None:
        raise ValueError("v1 time requires UTC Z with zero or six fractional digits")
    datetime.fromisoformat(value[:-1] + "+00:00")
    return value


V1UtcTime: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=20, max_length=27, pattern=_UTC_WIRE_PATTERN),
    AfterValidator(require_utc_wire_time),
    Field(
        json_schema_extra={
            "format": "date-time",
            "pattern": _UTC_WIRE_PATTERN.removesuffix("$") + r"(?![\s\S])",
        },
    ),
]

T = TypeVar("T")


def wire_array_to_tuple(value: object) -> object:
    """Copy a bounded JSON array without sorting or dropping any item."""
    if type(value) is list:
        if len(value) > MAX_V1_WIRE_COLLECTION:
            raise ValueError("v1 collection bound exceeded")
        return tuple(value)
    return value


V1Tuple: TypeAlias = Annotated[tuple[T, ...], BeforeValidator(wire_array_to_tuple)]


def require_bounded_wire_value(value: object, *, plain_json_only: bool = False) -> object:
    """Bound plain wire data before model allocation, hashing or arithmetic.

    Already constructed frozen value objects are traversed through their field
    dictionaries; caller-defined conversion/iteration methods are not invoked.
    No interpretation of a numeric string, timestamp or authority is performed.
    """
    pending: list[tuple[object, int, bool]] = [(value, 0, False)]
    active: set[int] = set()
    nodes = 0
    text_bytes = 0
    while pending:
        item, depth, leaving = pending.pop()
        if leaving:
            active.remove(id(item))
            continue
        nodes += 1
        if nodes > MAX_V1_WIRE_NODES or depth > MAX_V1_WIRE_DEPTH:
            raise ValueError("v1 wire node or depth bound exceeded")
        if item is None or type(item) is bool:
            continue
        if type(item) is str:
            # Check the character bound first, before allocating UTF-8 bytes.
            if len(item) > MAX_V1_WIRE_TEXT_BYTES:
                raise ValueError("v1 wire string bound exceeded")
            require_unicode_scalars(item)
            text_bytes += len(item.encode("utf-8"))
            if text_bytes > MAX_V1_WIRE_TEXT_BYTES:
                raise ValueError("v1 aggregate wire text bound exceeded")
            continue
        if type(item) is int:
            if not -RFC8785_SAFE_INTEGER_MAX <= item <= RFC8785_SAFE_INTEGER_MAX:
                raise ValueError("v1 wire integer exceeds the RFC 8785 safe domain")
            continue
        if plain_json_only and type(item) is not dict and type(item) is not list:
            raise ValueError("canonical v1 APIs require plain JSON values")
        if not plain_json_only and any(
            base is FrozenStrictModel for base in type.__getattribute__(type(item), "__mro__")
        ):
            item = object.__getattribute__(item, "__dict__")
        if type(item) is not dict and type(item) is not list and type(item) is not tuple:
            raise ValueError("v1 wire input requires plain JSON values or frozen value objects")
        if id(item) in active:
            raise ValueError("v1 wire input contains a cycle")
        container = cast(dict[object, object] | list[object] | tuple[object, ...], item)
        if len(container) > MAX_V1_WIRE_COLLECTION:
            raise ValueError("v1 wire collection bound exceeded")
        children = 2 * len(container) if type(container) is dict else len(container)
        if nodes + len(pending) + children > MAX_V1_WIRE_NODES:
            raise ValueError("v1 wire node bound exceeded")
        active.add(id(item))
        pending.append((item, depth, True))
        if type(container) is dict:
            for key, nested in container.items():
                if type(key) is not str:
                    raise ValueError("v1 wire object keys must be plain strings")
                pending.append((nested, depth + 1, False))
                pending.append((key, depth + 1, False))
        else:
            pending.extend((nested, depth + 1, False) for nested in container)
    return value


class V1ClosedValue(FrozenStrictModel):
    """Closed immutable data with explicit bounded wire admission."""

    model_config = ConfigDict(revalidate_instances="always")

    @model_validator(mode="before")
    @classmethod
    def _wire_budget(cls, value: object) -> object:
        return require_bounded_wire_value(value)

    @classmethod
    def __get_pydantic_json_schema__(
        cls, core_schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> dict[str, Any]:
        schema = super().__get_pydantic_json_schema__(core_schema, handler)
        # A tuple's before-validator can hide its collection type from a later
        # generic length constraint. Preserve that constraint in the wire schema
        # as an array bound, rather than an ineffective string-only keyword.
        pending: list[object] = [schema]
        while pending:
            node = pending.pop()
            if isinstance(node, dict):
                if node.get("type") == "array":
                    for source, target in (("minLength", "minItems"), ("maxLength", "maxItems")):
                        if source in node:
                            bound = node.pop(source)
                            if target in node and node[target] != bound:
                                raise ValueError("conflicting v1 collection schema bounds")
                            node[target] = bound
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)
        return schema


class V1Artifact(V1ClosedValue):
    """Required new-writer identity; concrete roots must fix both literals."""

    contract_id: V1Identifier
    artifact_kind: V1Identifier
    schema_version: Literal["1.0.0rc1"]


# D-owned structural numeric representation. This is not a numeric algorithm,
# result-assurance claim, precision policy, enclosure or method admission.
MAX_V1_RATIONAL_DIGITS: Final = 1024
V1SignedIntegerText: TypeAlias = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=1,
        max_length=MAX_V1_RATIONAL_DIGITS + 1,
        pattern=r"^(?:0|-?[1-9][0-9]{0,1023})$",
    ),
    Field(json_schema_extra={"pattern": r"^(?:0|-?[1-9][0-9]{0,1023})(?![\s\S])"}),
]
V1PositiveIntegerText: TypeAlias = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=1,
        max_length=MAX_V1_RATIONAL_DIGITS,
        pattern=r"^[1-9][0-9]{0,1023}$",
    ),
    Field(json_schema_extra={"pattern": r"^[1-9][0-9]{0,1023}(?![\s\S])"}),
]


class V1ExactRational(V1ClosedValue):
    """One bounded reduced arithmetic representation, without result assurance.

    An exact representation of an approximate result remains an approximation.
    Consumers must separately verify the result's assurance and work profile.
    """

    representation: Literal["rational"]
    numerator: V1SignedIntegerText
    denominator: V1PositiveIntegerText

    @model_validator(mode="after")
    def _require_canonical_reduced_form(self) -> V1ExactRational:
        digits = self.numerator.removeprefix("-")
        if (
            len(digits) > MAX_V1_RATIONAL_DIGITS
            or re.fullmatch(r"(?:0|-?[1-9][0-9]{0,1023})", self.numerator) is None
            or re.fullmatch(r"[1-9][0-9]{0,1023}", self.denominator) is None
        ):
            raise ValueError("rational numerator exceeds its digit bound")
        # String and digit bounds have already passed before integer allocation.
        if gcd(int(self.numerator), int(self.denominator)) != 1:
            raise ValueError("rational must be reduced, including unique zero 0/1")
        return self


class RawRootProfile(NamedTuple):
    identity_field: str
    artifact_kind: str | None
    schema_version: str | None
    claimed_digest_field: str | None
    excluded_root_fields: tuple[str, ...]
    wire_fields: frozenset[str]
    maximum_full_canonical_bytes: int | None


_ROOT_RAW_PROFILES: Final[Mapping[str, RawRootProfile]] = MappingProxyType(
    {
        "approval-allocation-proof-bundle/v1": RawRootProfile(
            "contract_id",
            "approval-allocation-proof-bundle",
            "1.0.0rc1",
            "proof_bundle_digest",
            ("proof_bundle_digest",),
            frozenset(
                (
                    "accepted_facts_digest",
                    "accepted_facts_reference",
                    "artifact_kind",
                    "bundle_id",
                    "canonical_certificate",
                    "certificate_algorithm_id",
                    "classification_basis",
                    "completion_domain_id",
                    "contract_id",
                    "cycle_algorithm_id",
                    "dependency_graph",
                    "fixed_pair_universe_digest",
                    "may_graph",
                    "may_graph_digest",
                    "method_id",
                    "method_profile_reference",
                    "must_graph",
                    "must_graph_digest",
                    "order_algorithm_id",
                    "pair_universe",
                    "proof_bundle_digest",
                    "schema_reference",
                    "schema_version",
                    "scope_digest",
                    "subject_id",
                )
            ),
            None,
        ),
        "approval-receipt/v1": RawRootProfile(
            "contract_id",
            "approval-receipt",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "action_id",
                    "action_version_digest",
                    "approval_generation",
                    "approval_id",
                    "artifact_kind",
                    "authority_admission_reference",
                    "authority_id",
                    "authority_reference",
                    "candidate_subject_digest",
                    "capacity",
                    "capacity_policy_reference",
                    "contract_id",
                    "dependency_graph",
                    "record_id",
                    "revocation_reference",
                    "run_id",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_policy_reference",
                    "signature_profile",
                    "source_identity",
                    "tenant_id",
                    "use_policy_reference",
                    "validity",
                )
            ),
            None,
        ),
        "assurance-head-commit-proof/v1": RawRootProfile(
            "contract_id",
            "assurance-head-commit-proof",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "cas_result",
                    "committed_at_utc",
                    "contract_id",
                    "digest_graph",
                    "expected_protected_ref",
                    "expected_repository_node_id",
                    "head",
                    "head_signed_at_utc",
                    "instance_id",
                    "predecessor",
                    "registry_descriptor_digest",
                    "remote_readback",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "trust_snapshot_digest",
                    "verified_at_utc",
                    "verifier",
                    "winning_commit_oid",
                )
            ),
            None,
        ),
        "assurance-registry-descriptor/v1": RawRootProfile(
            "contract_id",
            "assurance-registry-descriptor",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "authenticated_repository_locator",
                    "authentication_policy_digest",
                    "backend",
                    "contract_id",
                    "digest_graph",
                    "discovery_origin",
                    "discovery_reference",
                    "expected_predecessor_cas_policy_digest",
                    "force_update_allowed",
                    "fork_disposition",
                    "freshness_policy",
                    "instance_id",
                    "outage_disposition",
                    "outage_policy",
                    "protected_ref",
                    "readback_policy_digest",
                    "ref_delete_allowed",
                    "ref_rewind_allowed",
                    "release_family_id",
                    "repository_node_id",
                    "rollback_policy",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "sole_writer_principal_id",
                    "tenant_id",
                    "trust_snapshot_digest",
                    "writer_authority",
                )
            ),
            None,
        ),
        "assurance-release-head/v1": RawRootProfile(
            "contract_id",
            "assurance-release-head",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate",
                    "channel_receipts",
                    "contract_id",
                    "digest_graph",
                    "equivalence_transfer",
                    "exact_artifact_inventory",
                    "head_index",
                    "install_verification",
                    "instance_id",
                    "lifecycle_actions",
                    "pilot",
                    "predecessor",
                    "product_gate",
                    "qualification",
                    "qualification_evidence_origin",
                    "registry_descriptor_digest",
                    "release_approvals",
                    "required_claim_manifest",
                    "resolved_profile_map_digest",
                    "resolved_profiles",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signed_at_utc",
                    "signer",
                )
            ),
            None,
        ),
        "authorization-artifact/v1": RawRootProfile(
            "contract_id",
            "authorization-artifact",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "authorized",
                    "blocking_reasons",
                    "candidate_manifest_reference",
                    "context_fresh",
                    "context_valid_until_utc",
                    "contract_id",
                    "current_context_reference",
                    "dependency_graph",
                    "drain_completion_reference",
                    "evidence_matches",
                    "existing_gate_evidence_reference",
                    "existing_required_gates_satisfied_or_exactly_allowed",
                    "explanation_complete",
                    "head_commit_proof_reference",
                    "head_reference",
                    "packet_reference",
                    "policy_reference",
                    "profile_admission_reference",
                    "record_id",
                    "requirement_manifest_reference",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "statistical_bundle_close_references",
                    "verified_at_utc",
                    "verifier_id",
                    "vetoes",
                )
            ),
            None,
        ),
        "authorization-capability-preflight/v1": RawRootProfile(
            "contract_id",
            "authorization-capability-preflight",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "activation_eligible",
                    "adapter_capability_reference",
                    "alpha_spent",
                    "artifact_kind",
                    "authorization_effect",
                    "authorized",
                    "candidate_subject_digest",
                    "claims",
                    "contract_id",
                    "dependency_graph",
                    "draw_launch_eligible_after_activation",
                    "draw_launched",
                    "families",
                    "index_allocated",
                    "manifest_reachable",
                    "model_identity_reference",
                    "policy_reference",
                    "profile_admission_reference",
                    "qualification_reference",
                    "record_id",
                    "registration_activated",
                    "requirement_manifest_reference",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                )
            ),
            None,
        ),
        "candidate-equivalence-transfer/v1": RawRootProfile(
            "contract_id",
            "candidate-equivalence-transfer",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "contract_id",
                    "controls",
                    "digest_graph",
                    "impact_closure_digest",
                    "instance_id",
                    "invalidators",
                    "pilot_or_product_exposure_transferred",
                    "predecessor_head_digest",
                    "review",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "source_ancestry",
                    "source_candidate",
                    "target_candidate",
                    "transfer_disposition",
                    "validity",
                )
            ),
            None,
        ),
        "candidate-install-verification/v1": RawRootProfile(
            "contract_id",
            "candidate-install-verification",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate",
                    "candidate_integrity_acceptance",
                    "cli_version",
                    "commands",
                    "contract_id",
                    "dependency_lock_digest",
                    "dependency_lock_path",
                    "digest_graph",
                    "direct_url_evidence_digest",
                    "environment",
                    "install_source_wheel_path",
                    "install_source_wheel_sha256",
                    "installed_dependency_inventory_digest",
                    "installed_metadata_version",
                    "installed_record_digest",
                    "instance_id",
                    "outcome",
                    "platform_wheelhouse_digest",
                    "reasons",
                    "release_entry_version",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "verifier",
                    "verifier_capability",
                    "wheelhouse_path",
                )
            ),
            None,
        ),
        "channel-artifact-manifest/v1": RawRootProfile(
            "contract_id",
            "channel-artifact-manifest",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate",
                    "contract_id",
                    "digest_graph",
                    "expected_inventory",
                    "instance_id",
                    "manifest_created_at_utc",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_bundle_content_paths",
                    "target",
                    "verifier_policy_digest",
                )
            ),
            None,
        ),
        "channel-publication-receipt/v1": RawRootProfile(
            "contract_id",
            "channel-publication-receipt",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "contract_id",
                    "digest_graph",
                    "instance_id",
                    "publication",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signer",
                )
            ),
            None,
        ),
        "dispatch-context/v1": RawRootProfile(
            "contract_id",
            "dispatch-context",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "accepted_adr_references",
                    "accountability",
                    "allowed_files",
                    "artifact_kind",
                    "commands",
                    "contract_id",
                    "dependency_graph",
                    "direct_prerequisite_ids",
                    "dispatch_id",
                    "dispatch_kind",
                    "generator_id",
                    "generator_reference",
                    "generator_version",
                    "global_invariant_slice_ids",
                    "implementation_source_commit",
                    "issued_at_utc",
                    "lazy_retrieval_manifest",
                    "normative_slices",
                    "occurrence",
                    "prerequisite_receipts",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "semantic_seed_slice_ids",
                    "signature_policy_reference",
                    "signature_profile",
                    "source",
                    "stop_conditions",
                    "transitive_prerequisite_ids",
                    "valid_until_utc",
                    "work_limits",
                    "work_package_ids",
                )
            ),
            2097152,
        ),
        "evidence-consumer-disposition/v1": RawRootProfile(
            "contract_id",
            "evidence-consumer-disposition",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "append_ledger",
                    "artifact_kind",
                    "authorization_effect",
                    "consumer",
                    "context",
                    "contract_id",
                    "dimensions",
                    "disposition",
                    "idempotency_key",
                    "launched",
                    "nonapplicability_proof",
                    "predecessor",
                    "reason",
                    "recorded_at_utc",
                    "required_claim_manifest_digest",
                    "row_index",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "terminal_result",
                )
            ),
            None,
        ),
        "evidence-consumer-drain-completion/v1": RawRootProfile(
            "contract_id",
            "evidence-consumer-drain-completion",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "append_ledger",
                    "artifact_kind",
                    "authorization_effect",
                    "closed_position_count",
                    "completed_at_utc",
                    "completion",
                    "consumer_counts",
                    "consumer_registry",
                    "consumer_registry_digest",
                    "contract_id",
                    "decision_prefix_position_count",
                    "latest_disposition_set_digest",
                    "latest_dispositions",
                    "launched_position_count",
                    "launched_position_set_digest",
                    "launched_positions",
                    "matrix",
                    "matrix_cell_count",
                    "normal_authorized",
                    "registration_decision_prefix",
                    "registration_digest",
                    "required_claim_manifest_digest",
                    "resources",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signer_authority_reference",
                    "signer_key_id",
                    "signer_person_id",
                    "statistical_close_receipt",
                    "terminal_matrix_digest",
                    "terminal_result_registry",
                    "terminal_result_set_digest",
                )
            ),
            None,
        ),
        "exceptional-deployment-authorization/v1": RawRootProfile(
            "contract_id",
            "exceptional-deployment-authorization",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "alpha_allocation_record_digest",
                    "artifact_kind",
                    "capsule_id",
                    "capsule_version",
                    "contract_id",
                    "expires_at_utc",
                    "freshness_policy",
                    "grants_new_statistical_pass",
                    "issuance_registry_availability_receipt_digest",
                    "issued_at_utc",
                    "last_verified_assurance_head_digest",
                    "last_verified_at_utc",
                    "last_verified_head_commit_proof_digest",
                    "maximum_age_basis",
                    "maximum_age_seconds",
                    "monitoring_automatic_stop_policy",
                    "nonce",
                    "nonce_generation_policy",
                    "nonce_store",
                    "normal_authorized",
                    "outage_predicate",
                    "permits_evidence_substitution",
                    "permits_protected_ref_rewind",
                    "permitted_operation",
                    "prior_normal_authorization_digest",
                    "prior_statistical_decision_digest",
                    "prior_successful_ordinary_release_receipt_digest",
                    "reconciliation_deadline_utc",
                    "reconciliation_policy",
                    "registration_projection_digest",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "signature_authority_policy",
                    "signers",
                    "subtype",
                    "superseded_unused_capsule_set_digest",
                    "supersession_policy",
                    "trusted_registry_descriptor_digest",
                )
            ),
            None,
        ),
        "model-identity/v1": RawRootProfile(
            "contract_id",
            "model-identity",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "attestation",
                    "authorization_effect",
                    "claim_assessments",
                    "consistency_evidence_references",
                    "contract_id",
                    "execution_envelope",
                    "execution_window",
                    "expires_at_utc",
                    "identity_class",
                    "issued_at_utc",
                    "limitations",
                    "model_name",
                    "observation_signature_references",
                    "provider_id",
                    "reported_version",
                    "revision",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "trust_snapshot_digest",
                )
            ),
            None,
        ),
        "optional-train-start-threshold-evaluation/v1": RawRootProfile(
            "contract_id",
            "optional-train-start-threshold-evaluation",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "adoption_and_repeated_use",
                    "artifact_kind",
                    "basis_assurance_head_and_external_commit_proof_digests",
                    "contract_id",
                    "criterion_results",
                    "decision_subject_digest",
                    "evidence_cutoff",
                    "exposure_floor_evaluation",
                    "exposure_floor_requirement",
                    "gate_purpose",
                    "hard_thresholds",
                    "input_snapshot",
                    "input_snapshot_role",
                    "metric_and_denominator_definition_digests",
                    "minimum_observation_window_seconds",
                    "observation_window_start",
                    "overall_result",
                    "portfolio_alternatives",
                    "qualified_demand",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "source_ledger_digest",
                    "target_sprint_and_train",
                    "threshold_definition_digest_and_signature_receipt",
                    "trusted_threshold_freeze_time",
                )
            ),
            None,
        ),
        "pilot-bundle/v1": RawRootProfile(
            "contract_id",
            "pilot-bundle",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate",
                    "candidate_producer_person_id",
                    "contract_id",
                    "digest_graph",
                    "environment_digest",
                    "instance_id",
                    "operator",
                    "operator_independence",
                    "pilot_equivalence_transfer_used",
                    "qualification",
                    "readiness",
                    "review",
                    "scenarios",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "source_configuration_digest",
                )
            ),
            None,
        ),
        "pilot-readiness/v1": RawRootProfile(
            "contract_id",
            "pilot-readiness",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "authorization_effect",
                    "candidate",
                    "checks",
                    "contract_id",
                    "decision_subject_digest",
                    "digest_graph",
                    "environment_digest",
                    "instance_id",
                    "invalidators",
                    "partner_contexts",
                    "pilot_execution_authorization",
                    "qualification",
                    "readiness_disposition",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signer",
                    "validity",
                )
            ),
            None,
        ),
        "preview-publication/v1": RawRootProfile(
            "contract_id",
            "preview-publication",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "assurance_profile_activated",
                    "authorization_effect",
                    "candidate",
                    "contract_id",
                    "digest_graph",
                    "downloaded_wheel",
                    "final_publication_ticket_id",
                    "github",
                    "install_verification",
                    "installed_metadata_version",
                    "installed_record_digest",
                    "instance_id",
                    "ordered_release_ticket_ids",
                    "policies",
                    "publisher_authorization",
                    "pypi",
                    "release_entry",
                    "release_plan",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "source_ticket_closure",
                    "source_ticket_closure_digest",
                    "verifier",
                    "version_selection",
                )
            ),
            None,
        ),
        "product-evidence-snapshot/v1": RawRootProfile(
            "contract_id",
            "product-evidence-snapshot",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "alternatives",
                    "artifact_kind",
                    "authorization_effect",
                    "basis_sprint_release_assurance_head_and_external_commit_proof_when_optional",
                    "contract_id",
                    "decision_subject_digest",
                    "evidence_cutoff",
                    "evidence_producer_identity",
                    "evidence_producer_signature",
                    "gate_purpose",
                    "intended_users_and_use_cases",
                    "operational_and_support_burden",
                    "preregistered_metric_thresholds",
                    "purpose_bindings",
                    "reviewer_reconstruction",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "snapshot_role",
                    "snapshot_signed_at",
                    "source_ledger",
                    "source_metric_and_assumption_digests",
                    "target_sprint_and_train",
                    "threshold_signed_at",
                    "trusted_time_order_contract_digest",
                )
            ),
            None,
        ),
        "product-exposure-floor-evaluation/v1": RawRootProfile(
            "contract_id",
            "product-exposure-floor-evaluation",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "all_failed_ineligible_censored_attempts_support_and_incidents",
                    "append_only_source_ledger_and_provenance_digest",
                    "artifact_kind",
                    "canonical_utc_start_and_cutoff_with_trusted_timestamp_provenance",
                    "contract_id",
                    "criterion_results_overall_result_signer_and_record_digest",
                    "decision_subject_digest",
                    "deduplicated_eligible_work_units_and_per_partner_counts",
                    "evidence_producer_identity",
                    "exact_candidate_or_decision_subject_digest",
                    "exact_initial_profile_instance_set_and_digest_when_optional",
                    "exposure_floor_profile_id_and_definition_digest",
                    "fresh_host_rehearsal_receipts",
                    "gate_purpose",
                    "input_snapshot",
                    "input_snapshot_role",
                    "partner_rows_with_consent_receipt_organization_and_context_ids",
                    "per_initial_profile_start_cutoff_elapsed_seconds_and_floor_results_when_optional",
                    "pilot_preview_start_basis",
                    "reconstruction_receipts_and_distinct_reviewer_identities",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "target_sprint_and_train",
                    "threshold_definition",
                )
            ),
            None,
        ),
        "product-gate-generation/v1": RawRootProfile(
            "contract_id",
            "product-gate-generation",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "accepted_status",
                    "artifact_kind",
                    "atomic_publication_transaction",
                    "contract_id",
                    "controller_basis",
                    "decision_subject_digest",
                    "fresh_evidence_cutoff",
                    "gate_purpose",
                    "gate_record",
                    "gate_signature_envelope_digest",
                    "generation",
                    "independent_acceptance_requirement",
                    "parent_generation",
                    "recomputation_evidence",
                    "recomputed_applicable_evaluation",
                    "recomputed_snapshot",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "series_id",
                    "signature_envelope",
                    "subject_work_package_id",
                    "supersession",
                    "target_sprint_and_train",
                )
            ),
            None,
        ),
        "product-gate-producer-consumer-binding/v1": RawRootProfile(
            "contract_id",
            "product-gate-producer-consumer-binding",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "artifact_kind",
                    "authority_profile",
                    "consumer",
                    "consumer_registry",
                    "consumer_registry_digest",
                    "contract_id",
                    "decision_signer_identity",
                    "decision_subject_digest",
                    "evidence_producer_identity",
                    "gate_consumer_required_fields",
                    "gate_producer_required_fields",
                    "gate_purpose",
                    "optional_train_consumer_required_fields",
                    "optional_train_producer_required_fields",
                    "producer",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "snapshot_consumer_required_fields",
                    "snapshot_producer_required_fields",
                    "source_subject_digest",
                    "target_sprint_and_train",
                    "wrong_missing_or_cross_purpose_binding_disposition",
                )
            ),
            None,
        ),
        "product-gate-record/v1": RawRootProfile(
            "contract_id",
            "product-gate-record",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "applicable_exposure_floor_or_threshold_evaluation_digest",
                    "artifact_kind",
                    "basis_mode_and_source_subject_digest",
                    "contract_id",
                    "controller_basis",
                    "controller_owned_sequence_head_atomic_commit",
                    "decision_and_reason",
                    "decision_subject_digest",
                    "evidence_snapshot_digest_and_cutoff",
                    "gate_purpose",
                    "gate_series_controller_digest",
                    "gate_series_id_generation_and_predecessor_gate_digest",
                    "invalidators",
                    "issue_and_expiry",
                    "issuer_role_competence_signature_and_identity_separation",
                    "producer_consumer_binding",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "stable_pilot_post_publication_observation_bundle_digest_when_applicable",
                    "target_sprint_and_train",
                    "threshold_definition",
                    "trusted_time_order_contract_digest",
                    "trusted_time_order_observation",
                )
            ),
            None,
        ),
        "product-gate-sequence-head/v1": RawRootProfile(
            "contract_id",
            "product-gate-sequence-head",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "artifact_kind",
                    "authenticated_controller_projection",
                    "contract_id",
                    "controller_digest",
                    "controller_revision",
                    "gate_digest",
                    "generation",
                    "generation_binding",
                    "predecessor_gate_digest",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "sequence_key",
                    "signature_envelope",
                    "state",
                )
            ),
            None,
        ),
        "product-gate-series-controller/v1": RawRootProfile(
            "contract_id",
            "product-gate-series-controller",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "accepted_generation",
                    "append_only_cas_backend_descriptor_digest",
                    "artifact_kind",
                    "bootstrap_configuration",
                    "co_publication_requirement",
                    "committed_transaction",
                    "contract_id",
                    "controller_authority",
                    "controller_revision",
                    "decision_subject_digest",
                    "expected_predecessor",
                    "gate_digest",
                    "gate_purpose",
                    "generation",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "sequence_key",
                    "series_id",
                    "signature_envelope",
                    "state",
                    "target_sprint_and_train",
                )
            ),
            None,
        ),
        "product-gate-trusted-time-order/v1": RawRootProfile(
            "contract_id",
            "product-gate-trusted-time-order",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "already_committed_predecessor_basis",
                    "applicable_evidence_window_start",
                    "artifact_kind",
                    "clock_format",
                    "clock_proof",
                    "contract_definition",
                    "contract_id",
                    "decision_subject_digest",
                    "evidence_cutoff",
                    "gate_expires_at",
                    "gate_issued_at",
                    "gate_purpose",
                    "maximum_evidence_cutoff_age_seconds",
                    "maximum_record_age_seconds",
                    "minimum_duration_seconds",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "snapshot_signed_at",
                    "target_sprint_and_train",
                    "threshold_definition",
                    "threshold_signature_evidence",
                    "threshold_signed_at",
                )
            ),
            None,
        ),
        "product-threshold-definition/v1": RawRootProfile(
            "contract_id",
            "product-threshold-definition",
            "1.0.0rc1",
            "self_digest",
            ("self_digest", "signature_envelope"),
            frozenset(
                (
                    "artifact_kind",
                    "authorization_effect",
                    "basis_assurance_head_and_external_commit_proof_digests",
                    "change_control_identity",
                    "change_control_policy_digest",
                    "contract_id",
                    "decision_subject_digest",
                    "evidence_producer_identity",
                    "gate_purpose",
                    "hard_thresholds",
                    "issuer_authority_and_signature",
                    "metric_and_denominator_definition_digests",
                    "minimum_observation_window_policy_id_and_floor_seconds",
                    "minimum_observation_window_seconds",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_envelope",
                    "signed_at",
                    "source_ledger_namespace_digest",
                    "target_sprint_and_train",
                )
            ),
            None,
        ),
        "profile-lifecycle-transition/v1": RawRootProfile(
            "contract_id",
            "profile-lifecycle-transition",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "authorization_scope_digest",
                    "contract_id",
                    "digest_graph",
                    "effective_at_utc",
                    "from_state",
                    "instance_id",
                    "migration_notice_digest",
                    "policy_owner",
                    "predecessor",
                    "profile_instance_id",
                    "profile_version",
                    "reason",
                    "replacement_profile_instance_id",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "subject",
                    "support_deadline_utc",
                    "to_state",
                    "transition_index",
                )
            ),
            None,
        ),
        "qualification-bundle/v1": RawRootProfile(
            "contract_id",
            "qualification-bundle",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate",
                    "contract_id",
                    "controls",
                    "digest_graph",
                    "execution_authorization",
                    "instance_id",
                    "method_id",
                    "model_identity",
                    "outcome",
                    "platform_id",
                    "profile_id",
                    "qualified_envelope",
                    "required_control_ids",
                    "review",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                )
            ),
            None,
        ),
        "release-candidate-manifest/v1": RawRootProfile(
            "contract_id",
            "release-candidate-manifest",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "build_environment_digest",
                    "build_recipe_digest",
                    "build_toolchain_digest",
                    "candidate",
                    "contract_id",
                    "digest_graph",
                    "input_attestations",
                    "instance_id",
                    "optional_profiles",
                    "ordered_promotion_intents",
                    "policies",
                    "schema_version",
                    "schemas",
                    "scope_digest",
                    "self_digest",
                    "staged_artifacts",
                    "working_tree_clean",
                )
            ),
            None,
        ),
        "required-claim-manifest/v1": RawRootProfile(
            "contract_id",
            "required-claim-manifest",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "candidate_subject_digest",
                    "compiler_profile_reference",
                    "compositions",
                    "contract_id",
                    "dependency_graph",
                    "policy_reference",
                    "record_id",
                    "requirements",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "signature_policy_reference",
                    "signature_profile",
                )
            ),
            None,
        ),
        "rollback-consumption-receipt/v1": RawRootProfile(
            "contract_id",
            "rollback-consumption-receipt",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "capsule_digest",
                    "contract_id",
                    "exact_committed_command",
                    "expected_issued_state",
                    "new_rollback_authorization",
                    "nonce",
                    "normal_authorized",
                    "observed_at_utc",
                    "outage_evaluation_receipt_digest",
                    "outage_predicate_contract_digest",
                    "request_disposition",
                    "request_id",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "verifier_id",
                    "verifier_trust_snapshot_digest",
                    "winning_cas_commit_evidence_digest",
                    "winning_consumed_state",
                )
            ),
            None,
        ),
        "rollback-nonce-state/v1": RawRootProfile(
            "contract_id",
            "rollback-nonce-state",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "capsule_digest",
                    "commit_tick",
                    "committed_at_utc",
                    "committed_command",
                    "contract_id",
                    "expected_store_version",
                    "nonce",
                    "predecessor_state_digest",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "sole_authorizer_id",
                    "state",
                    "store_descriptor_digest",
                    "store_version",
                    "transaction_intent_digest",
                )
            ),
            None,
        ),
        "signature-envelope/v1": RawRootProfile(
            "contract_id",
            "signature-envelope",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "claim",
                    "contract_id",
                    "dsse",
                    "payload_digest",
                    "schema_version",
                    "self_digest",
                )
            ),
            None,
        ),
        "source-event-identity/v1": RawRootProfile(
            "identity_contract_id",
            None,
            None,
            None,
            (),
            frozenset(
                (
                    "event_id",
                    "identity_contract_id",
                    "producer_epoch",
                    "producer_id",
                    "run_id",
                )
            ),
            None,
        ),
        "statistical-bundle-close-receipt/v1": RawRootProfile(
            "contract_id",
            "statistical-bundle-close-receipt",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "artifact_kind",
                    "atomic_close_publication_intent",
                    "authorization_effect",
                    "close_policy",
                    "close_tick",
                    "compiler_consumer_registry_digest",
                    "conclusion",
                    "consumer_instances",
                    "contract_id",
                    "drain_state",
                    "endpoint_registrations",
                    "endpoint_set_digest",
                    "endpoint_vector",
                    "final_checkpoint_digest",
                    "horizon",
                    "issued_at_utc",
                    "launched_position_set_digest",
                    "launched_positions",
                    "limitations",
                    "no_next_batch_gate_digest",
                    "predecessor_ledger_entry_digest",
                    "registration_decision_prefix",
                    "registration_digest",
                    "registration_index",
                    "registration_lifecycle_at_decision",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "signer_id",
                    "statistical_identity_digest",
                    "terminal_reason",
                )
            ),
            None,
        ),
        "statistical-checkpoint/v1": RawRootProfile(
            "contract_id",
            "statistical-checkpoint",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "allocation_context_digest",
                    "artifact_kind",
                    "atomic_publication_intent",
                    "authorization_effect",
                    "batch_assignment_digest",
                    "checkpoint_ordinal",
                    "checkpoint_tick",
                    "close_policy",
                    "committed_next_batch",
                    "consumed_prefix",
                    "consumed_prefix_head_digest",
                    "contract_id",
                    "endpoint_registrations",
                    "endpoint_set_digest",
                    "endpoints",
                    "expected_head_digest",
                    "full_filtration_contract_digest",
                    "issued_at_utc",
                    "ordered_clusters",
                    "ordered_source_ledger_digest",
                    "predecessor_checkpoint_digest",
                    "predecessor_registration_projection_digest",
                    "predictable_update_protocol_id",
                    "protocol",
                    "registration_digest",
                    "registration_index",
                    "registration_lifecycle",
                    "registration_stop_status",
                    "schedule",
                    "schedule_parameters_digest",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "signer_id",
                    "statistical_identity_digest",
                    "work_profile",
                    "writer_lease_receipt_digest",
                )
            ),
            None,
        ),
        "statistical-registration/v1": RawRootProfile(
            "contract_id",
            "statistical-registration",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "activation",
                    "artifact_kind",
                    "authorization_effect",
                    "baseline_manifest_digest",
                    "candidate_manifest_digest",
                    "close_policy",
                    "combination_rule",
                    "consumer_registry_digest",
                    "continuation_policy_digest",
                    "contract_id",
                    "endpoint_set_digest",
                    "endpoints",
                    "family_alpha_fail",
                    "family_alpha_pass",
                    "future_position_generator_digest",
                    "issued_at_utc",
                    "lifecycle",
                    "lifecycle_ledger_entry_digest",
                    "lifecycle_ledger_subject_digest",
                    "lifecycle_ledger_subject_kind",
                    "model_identity_digest",
                    "precedence",
                    "predecessor_ledger_entry_digest",
                    "protocol",
                    "qualification_envelope_digest",
                    "registration_index",
                    "registration_weight",
                    "registration_weight_rule",
                    "required_claim_manifest_digest",
                    "reservation_id",
                    "schedule",
                    "schema_version",
                    "scope",
                    "self_digest",
                    "signer_id",
                    "statistical_identity_digest",
                    "work_profile",
                )
            ),
            None,
        ),
        "structural-exploratory-topology-report/v1": RawRootProfile(
            "contract_id",
            "structural-exploratory-topology-report",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "advisory_limitations",
                    "analyzed_state_keys",
                    "artifact_kind",
                    "authorization_effect",
                    "components",
                    "contract_id",
                    "edges",
                    "evaluation_status",
                    "metrics",
                    "mutates_frozen_confirmatory_map",
                    "policies",
                    "resources",
                    "schema_version",
                    "scope_digest",
                    "self_digest",
                    "self_loops",
                    "source_set_digest",
                    "sources",
                    "states",
                    "two_cycles",
                    "unpooled",
                    "unpooled_edge_set_digest",
                    "unpooled_state_set_digest",
                    "veto_authority",
                )
            ),
            None,
        ),
        "veto-record/v1": RawRootProfile(
            "contract_id",
            "veto-record",
            "1.0.0rc1",
            "self_digest",
            ("self_digest",),
            frozenset(
                (
                    "admission_id",
                    "admission_reference",
                    "artifact_kind",
                    "authority_reference",
                    "candidate_subject_digest",
                    "claim_id",
                    "contract_id",
                    "decision_path_id",
                    "deny_only_profile_id",
                    "deny_only_validated_result",
                    "deny_only_validation_method",
                    "dependency_graph",
                    "evidence_mode_id",
                    "issuer_id",
                    "packet_reference",
                    "policy_reference",
                    "policy_rule_id",
                    "reason",
                    "reason_code",
                    "record_id",
                    "requirement_manifest_reference",
                    "schema_version",
                    "scope_applicability_proof_reference",
                    "scope_digest",
                    "self_digest",
                    "source_evidence_reference",
                    "source_obligation_id",
                    "source_result_reference",
                    "statistical_allocation",
                    "valid_from_utc",
                    "valid_until_utc",
                    "veto_kind",
                )
            ),
            None,
        ),
    }
)


def require_bounded_plain_json(value: object) -> object:
    """Bound the complete plain JSON tree before hashing; no models or semantics."""
    pending: list[tuple[object, int, bool]] = [(value, 0, False)]
    active: set[int] = set()
    nodes = 0
    text_bytes = 0
    while pending:
        item, depth, leaving = pending.pop()
        if leaving:
            active.remove(id(item))
            continue
        nodes += 1
        if nodes > MAX_V1_WIRE_NODES or depth > MAX_V1_WIRE_DEPTH:
            raise ValueError("v1 wire node or depth bound exceeded")
        if item is None or type(item) is bool:
            continue
        if type(item) is str:
            # Check the character bound first, before allocating UTF-8 bytes.
            if len(item) > MAX_V1_WIRE_TEXT_BYTES:
                raise ValueError("v1 wire string bound exceeded")
            require_unicode_scalars(item)
            text_bytes += len(item.encode("utf-8"))
            if text_bytes > MAX_V1_WIRE_TEXT_BYTES:
                raise ValueError("v1 aggregate wire text bound exceeded")
            continue
        if type(item) is int:
            if not -RFC8785_SAFE_INTEGER_MAX <= item <= RFC8785_SAFE_INTEGER_MAX:
                raise ValueError("v1 wire integer exceeds the RFC 8785 safe domain")
            continue
        if type(item) is not dict and type(item) is not list:
            raise ValueError("canonical v1 APIs require plain JSON values")
        if id(item) in active:
            raise ValueError("v1 wire input contains a cycle")
        container = cast(dict[object, object] | list[object], item)
        if len(container) > MAX_V1_WIRE_COLLECTION:
            raise ValueError("v1 wire collection bound exceeded")
        children = 2 * len(container) if type(container) is dict else len(container)
        if nodes + len(pending) + children > MAX_V1_WIRE_NODES:
            raise ValueError("v1 wire node bound exceeded")
        active.add(id(item))
        pending.append((item, depth, True))
        if type(container) is dict:
            for key, nested in container.items():
                if type(key) is not str:
                    raise ValueError("v1 wire object keys must be plain strings")
                pending.append((nested, depth + 1, False))
                pending.append((key, depth + 1, False))
        else:
            pending.extend((nested, depth + 1, False) for nested in container)
    return value


def _profile(contract_id: str) -> RawRootProfile:
    if type(contract_id) is not str:
        raise ValueError("raw v1 contract identity must be a plain string")
    try:
        return _ROOT_RAW_PROFILES[contract_id]
    except KeyError:
        raise ValueError("raw v1 root has no exact proposed profile") from None


def _require_digest_claim(value: object) -> None:
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in value[7:])
    ):
        raise ValueError("raw v1 root digest claim has invalid exact wire shape")


def raw_v1_root_projection_bytes(contract_id: str, value: object) -> bytes:
    """Recompute bounded raw content, not typed validity, closure or acceptance.

    All root wire keys/identity/claims and the complete raw JSON budget are
    checked before root-only exclusions. Nested branch/graph/policy semantics
    are checked separately by the full public model and actual closure verifier.
    This API returns bytes only and never constructs an accepted model.
    """
    profile = _profile(contract_id)
    if type(value) is not dict:
        raise ValueError("raw v1 projection requires a plain JSON object")
    require_bounded_plain_json(value)
    payload = cast(dict[str, object], value)
    if frozenset(payload) != profile.wire_fields:
        raise ValueError("raw v1 root requires all exact wire keys without extras")
    if payload[profile.identity_field] != contract_id:
        raise ValueError("raw v1 root contract identity differs from its profile")
    if profile.artifact_kind is not None and payload["artifact_kind"] != profile.artifact_kind:
        raise ValueError("raw v1 artifact kind differs from its profile")
    if profile.schema_version is not None and payload["schema_version"] != profile.schema_version:
        raise ValueError("raw v1 schema identity differs from its profile")
    for field in profile.excluded_root_fields:
        _require_digest_claim(payload[field])
    if profile.claimed_digest_field is None:
        for item in payload.values():
            if type(item) is not str or not 1 <= len(item) <= 512:
                raise ValueError("source identity components require bounded plain strings")
    if profile.maximum_full_canonical_bytes is not None:
        if len(canonical_bytes(payload)) > profile.maximum_full_canonical_bytes:
            raise ValueError("DISPATCH_CONTEXT_LIMIT_EXCEEDED")
    projected = {
        field: item for field, item in payload.items() if field not in profile.excluded_root_fields
    }
    return canonical_bytes(projected)


def raw_v1_root_digest(contract_id: str, value: object) -> str:
    """Return the raw recomputed digest; typed validation and acceptance are separate."""
    projection = raw_v1_root_projection_bytes(contract_id, value)
    return (
        "sha256:"
        + hashlib.sha256(
            ("agent-assure:" + contract_id).encode("ascii") + b"\x00" + projection
        ).hexdigest()
    )


def parse_v1_original_integer(text: str) -> int:
    """Bound a JSON decimal token before converting it to a Python integer.

    The host interpreter's mutable integer-string conversion policy supplies
    no wire work bound. Compare the exact decimal magnitude with the existing
    RFC8785 safe-integer ceiling before calling int, including negative values.
    JSON negative zero is accepted as zero, as required by canonicalization.
    """
    if type(text) is not str or not text:
        raise ValueError("v1 original integer requires an exact decimal token")
    digits = text[1:] if text[0] == "-" else text
    maximum = str(RFC8785_SAFE_INTEGER_MAX)
    if not 1 <= len(digits) <= len(maximum):
        raise ValueError("v1 original integer exceeds the safe decimal token bound")
    if any(character < "0" or character > "9" for character in digits):
        raise ValueError("v1 original integer has nondecimal token characters")
    if len(digits) > 1 and digits[0] == "0":
        raise ValueError("v1 original integer has a noncanonical leading zero")
    if len(digits) == len(maximum) and digits > maximum:
        raise ValueError("v1 original integer exceeds the RFC8785 safe range")
    return int(text)
