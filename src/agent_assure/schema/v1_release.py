"""Closed release assertion DTOs; no publisher, verifier, store or writer.

Field spellings/bounds are NEW SCHEMA-01D representation choices. Acceptance of
these values never establishes that a referenced proof is authentic or current.
The shared digest graph requires independent payload/authority resolution.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Literal, Self, TypeAlias

from pydantic import BeforeValidator, Field, StringConstraints, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1_SCHEMA_CONTRACT_IDS,
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1PositiveCount,
    V1Reason,
    V1Tuple,
    V1UtcTime,
)
from agent_assure.schema.v1_digest_graph import V1DigestGraph

MAX_RELEASE_ROWS = 1024
MAX_RELEASE_REFERENCES = 256
MAX_RELEASE_COMMANDS = 128
MAX_RELEASE_ARGUMENTS = 128
MAX_RELEASE_FILE_BYTES = 134_217_728
MAX_RELEASE_TOTAL_BYTES = 536_870_912


def _literal_true(value: object) -> object:
    if type(value) is not bool or value is not True:
        raise ValueError("the literal boolean true is required")
    return value


def _literal_false(value: object) -> object:
    if type(value) is not bool or value is not False:
        raise ValueError("the literal boolean false is required")
    return value


ReleaseTrue: TypeAlias = Annotated[Literal[True], BeforeValidator(_literal_true)]
ReleaseFalse: TypeAlias = Annotated[Literal[False], BeforeValidator(_literal_false)]
ReleaseOid: TypeAlias = Annotated[
    str, StringConstraints(strict=True, min_length=40, max_length=40, pattern=r"^[0-9a-f]{40}$")
]
ReleasePath: TypeAlias = Annotated[
    str, StringConstraints(strict=True, min_length=1, max_length=1024)
]
ReleaseVersion: TypeAlias = Annotated[
    str, StringConstraints(strict=True, min_length=1, max_length=128)
]
ReleaseChannel: TypeAlias = Literal["private_candidate_store", "github", "pypi"]
ReleaseFileKind: TypeAlias = Literal[
    "wheel",
    "sdist",
    "capability_manifest",
    "dependency_lock",
    "provenance",
    "sbom",
    "signature_bundle",
    "candidate_manifest",
    "attestation",
]
ReleaseState: TypeAlias = Literal[
    "staged", "active", "deprecated", "retired", "disabled_for_candidate"
]
_WINDOWS_RESERVED_STEMS = frozenset(("con", "prn", "aux", "nul", "conin$", "conout$")) | frozenset(
    f"{prefix}{digit}" for prefix in ("com", "lpt") for digit in "123456789\u00b9\u00b2\u00b3"
)


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _unique(values: tuple[str, ...], label: str) -> None:
    if len(values) != len(set(values)):
        raise ValueError(label + " must be unique")


def _relative_path(value: str) -> None:
    parts = value.split("/")
    if (
        "\\" in value
        or PurePosixPath(value).is_absolute()
        or any(part in {"", ".", ".."} for part in parts)
        or any(part.endswith((".", " ")) for part in parts)
        or any(ord(c) < 32 or c in '<>:"|?*' for c in value)
        or any(
            part.split(".", 1)[0].rstrip(" ").casefold() in _WINDOWS_RESERVED_STEMS
            for part in parts
        )
    ):
        raise ValueError("canonical bounded relative artifact path required")


class ReleaseCandidateSubject(V1ClosedValue):
    candidate_id: V1Identifier
    package_version: ReleaseVersion
    source_commit: ReleaseOid
    source_tree: ReleaseOid
    tenant_id: V1Identifier
    release_family_id: V1Identifier


class ReleaseCandidateBinding(V1ClosedValue):
    candidate_manifest_digest: V1Digest
    subject: ReleaseCandidateSubject


class ReleaseAuthorityReference(V1ClosedValue):
    person_id: V1Identifier
    key_id: V1Identifier
    role: V1Identifier
    competence_scope: V1Identifier
    scope_digest: V1Digest
    trust_snapshot_digest: V1Digest
    authority_receipt_digest: V1Digest
    signature_envelope_digest: V1Digest


class ReleaseExternalReference(V1ClosedValue):
    role: Literal[
        "execution_authorization",
        "independent_review",
        "golden_review",
        "release_approval",
        "publisher_authorization",
        "verifier_capability",
        "authenticated_readback",
        "source_ticket_completion",
        "release_plan",
        "release_entry",
        "revocation_policy",
        "registry_initialization",
        "profile_initialization",
        "ancestry_proof",
        "outage_policy",
        "rollback_policy",
        "freshness_policy",
        "signature_attestation",
        "qualified_method_result",
        "qualification_envelope",
        "identity_reachability",
        "data_controls",
        "resource_controls",
        "stop_controls",
        "pilot_protocol",
        "support_policy",
        "consent",
        "privacy_policy",
        "artifact_provenance",
        "registry_discovery",
        "clock_provenance",
    ]
    reference_contract_id: V1Identifier
    reference_digest: V1Digest
    subject_digest: V1Digest
    scope_digest: V1Digest
    authority: ReleaseAuthorityReference


class ReleaseCandidateReference(V1ClosedValue):
    contract_id: Literal[
        "candidate-install-verification/v1",
        "candidate-equivalence-transfer/v1",
        "qualification-bundle/v1",
        "pilot-readiness/v1",
        "pilot-bundle/v1",
        "profile-lifecycle-transition/v1",
        "product-gate-record/v1",
        "required-claim-manifest/v1",
        "model-identity/v1",
    ]
    instance_id: V1Identifier
    digest: V1Digest
    scope_digest: V1Digest
    candidate: ReleaseCandidateBinding


def _candidate_reference(
    value: ReleaseCandidateReference, contract_id: str, candidate: ReleaseCandidateBinding
) -> None:
    if value.contract_id != contract_id or value.candidate != candidate:
        raise ValueError("release reference has a wrong contract or candidate context")


class ReleaseIndependentReview(V1ClosedValue):
    reviewer: ReleaseAuthorityReference
    producer_person_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=32)]
    independence_receipt_digest: V1Digest
    reviewed_subject_digest: V1Digest
    review_result: Literal["accepted", "rejected", "pending"]

    @model_validator(mode="after")
    def require_distinct_people(self) -> Self:
        _unique(self.producer_person_ids, "review producers")
        if self.reviewer.person_id in self.producer_person_ids:
            raise ValueError("reviewer must be distinct from every declared producer")
        return self


class ReleaseValidity(V1ClosedValue):
    issued_at_utc: V1UtcTime
    expires_at_utc: V1UtcTime

    @model_validator(mode="after")
    def require_interval(self) -> Self:
        if _time(self.issued_at_utc) >= _time(self.expires_at_utc):
            raise ValueError("release validity interval is empty or reversed")
        return self


class ReleaseArtifact(V1Artifact):
    instance_id: V1Identifier
    scope_digest: V1Digest
    self_digest: V1Digest
    digest_graph: V1DigestGraph

    @model_validator(mode="after")
    def require_declared_graph_subject(self) -> Self:
        self.digest_graph.assert_subject(
            contract_id=self.contract_id,
            instance_id=self.instance_id,
            scope_digest=self.scope_digest,
        )
        return self


class ReleaseArtifactFile(V1ClosedValue):
    path: ReleasePath
    kind: ReleaseFileKind
    size: Annotated[V1Count, Field(le=MAX_RELEASE_FILE_BYTES)]
    sha256: V1Digest

    @model_validator(mode="after")
    def require_safe_path(self) -> Self:
        _relative_path(self.path)
        return self


def release_inventory_digest(entries: tuple[ReleaseArtifactFile, ...]) -> str:
    payload = [entry.model_dump(mode="json") for entry in entries]
    return (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:channel-artifact-inventory/v1\x00" + canonical_bytes(payload)
        ).hexdigest()
    )


class ReleaseArtifactInventory(V1ClosedValue):
    entries: Annotated[
        V1Tuple[ReleaseArtifactFile],
        Field(max_length=MAX_RELEASE_ROWS, json_schema_extra={"uniqueItems": True}),
    ]
    count: V1Count
    set_digest: V1Digest

    @model_validator(mode="after")
    def require_exact_inventory(self) -> Self:
        paths = tuple(entry.path for entry in self.entries)
        _unique(paths, "artifact paths")
        if paths != tuple(sorted(paths, key=lambda value: value.encode("utf-8"))):
            raise ValueError("artifact rows require canonical UTF-8 path order")
        # An inventory row is a file. Case aliases and a file used as another
        # row's parent cannot denote distinct portable artifact objects.
        portable = sorted(tuple(part.casefold() for part in path.split("/")) for path in paths)
        if any(
            following[: len(previous)] == previous
            for previous, following in zip(portable, portable[1:], strict=False)
        ):
            raise ValueError("artifact paths collide by portable case or parent")
        if self.count != len(self.entries):
            raise ValueError("artifact inventory count differs")
        if sum(entry.size for entry in self.entries) > MAX_RELEASE_TOTAL_BYTES:
            raise ValueError("artifact aggregate bound exceeded")
        if self.set_digest != release_inventory_digest(self.entries):
            raise ValueError("artifact inventory set digest differs")
        return self


class ReleaseSchemaBinding(V1ClosedValue):
    contract_id: V1Identifier
    resource_digest: V1Digest
    projection_digest: V1Digest
    compatibility_matrix_digest: V1Digest

    @model_validator(mode="after")
    def require_registered_contract(self) -> Self:
        if self.contract_id not in V1_SCHEMA_CONTRACT_IDS:
            raise ValueError("unknown production wire schema contract")
        return self


class ReleasePolicyBindings(V1ClosedValue):
    dependency_lock_digest: V1Digest
    platform_wheelhouse_digest: V1Digest
    sbom_digest: V1Digest
    build_provenance_digest: V1Digest
    schema_matrix_digest: V1Digest
    model_identity_requirements_digest: V1Digest
    method_registry_digest: V1Digest
    mapping_registry_digest: V1Digest
    adapter_instrumentation_digest: V1Digest
    privacy_policy_digest: V1Digest
    capability_manifest_digest: V1Digest
    release_profile_digest: V1Digest
    bounded_work_profile_digest: V1Digest
    qualification_policy_digest: V1Digest


class ReleaseOptionalProfile(V1ClosedValue):
    profile_instance_id: V1Identifier
    profile_version: ReleaseVersion
    module_paths: Annotated[V1Tuple[ReleasePath], Field(min_length=1, max_length=256)]
    resource_paths: Annotated[V1Tuple[ReleasePath], Field(max_length=256)]
    dependency_extra: V1Identifier
    dependency_lock_digest: V1Digest
    entry_point: V1Identifier
    availability_probe_argv: Annotated[V1Tuple[V1Reason], Field(min_length=1, max_length=128)]
    import_isolation_policy_digest: V1Digest
    absent_extra_disposition: Literal["unsupported"]
    declared_state: Literal["staged"]

    @model_validator(mode="after")
    def require_paths_and_topology(self) -> Self:
        for paths in (self.module_paths, self.resource_paths):
            _unique(paths, "profile topology paths")
            for path in paths:
                _relative_path(path)
        return self


class ReleasePromotionIntent(V1ClosedValue):
    profile_instance_id: V1Identifier
    intended_state: Literal["active", "disabled_for_candidate"]
    reason: V1Reason
    authorization_effect: Literal["none"]


class ReleaseCandidateManifest(ReleaseArtifact):
    contract_id: Literal["release-candidate-manifest/v1"]
    artifact_kind: Literal["release-candidate-manifest"]
    candidate: ReleaseCandidateSubject
    working_tree_clean: ReleaseTrue
    build_recipe_digest: V1Digest
    build_toolchain_digest: V1Digest
    build_environment_digest: V1Digest
    staged_artifacts: ReleaseArtifactInventory
    policies: ReleasePolicyBindings
    schemas: Annotated[V1Tuple[ReleaseSchemaBinding], Field(min_length=42, max_length=42)]
    optional_profiles: Annotated[V1Tuple[ReleaseOptionalProfile], Field(max_length=256)]
    ordered_promotion_intents: Annotated[V1Tuple[ReleasePromotionIntent], Field(max_length=256)]
    input_attestations: Annotated[V1Tuple[ReleaseExternalReference], Field(max_length=256)]

    @model_validator(mode="after")
    def require_staged_candidate_shape(self) -> Self:
        for kind in ("wheel", "sdist"):
            if sum(row.kind == kind for row in self.staged_artifacts.entries) != 1:
                raise ValueError("candidate requires exactly one staged wheel and sdist")
        if any(row.kind == "candidate_manifest" for row in self.staged_artifacts.entries):
            raise ValueError("candidate cannot include its own future exact-file bytes")
        if tuple(row.contract_id for row in self.schemas) != V1_SCHEMA_CONTRACT_IDS:
            raise ValueError("candidate must bind the exact ordered 42-contract schema inventory")
        if any(
            row.compatibility_matrix_digest != self.policies.schema_matrix_digest
            for row in self.schemas
        ):
            raise ValueError("candidate schema rows differ from the exact compatibility matrix")
        _unique(
            tuple(row.profile_instance_id for row in self.optional_profiles), "candidate profiles"
        )
        intent_ids = tuple(row.profile_instance_id for row in self.ordered_promotion_intents)
        _unique(intent_ids, "candidate promotion intent subjects")
        if not set(intent_ids) <= {row.profile_instance_id for row in self.optional_profiles}:
            raise ValueError("promotion intent names an undeclared optional profile")
        if any(row.role != "signature_attestation" for row in self.input_attestations):
            raise ValueError("candidate input attestations require their exact external role")
        if any(row.subject_digest == self.self_digest for row in self.input_attestations):
            raise ValueError("candidate cannot bind its own future signature attestation")
        return self


class ReleaseCommandEvidence(V1ClosedValue):
    command_role: Literal[
        "environment_create",
        "dependency_install",
        "wheel_install",
        "pip_check",
        "metadata_probe",
        "cli_probe",
        "qualification",
        "pilot_scenario",
        "readback",
    ]
    argv: Annotated[V1Tuple[V1Reason], Field(min_length=1, max_length=MAX_RELEASE_ARGUMENTS)]
    working_directory: ReleasePath
    sanitized_environment_digest: V1Digest
    exit_code: Annotated[int, Field(strict=True, ge=-2147483648, le=4294967295)]
    stdout_digest: V1Digest
    stderr_digest: V1Digest
    started_at_utc: V1UtcTime
    completed_at_utc: V1UtcTime

    @model_validator(mode="after")
    def require_command_order(self) -> Self:
        if _time(self.started_at_utc) > _time(self.completed_at_utc):
            raise ValueError("release command time order is reversed")
        return self


class ReleaseExecutionResources(V1ClosedValue):
    work_profile_digest: V1Digest
    wall_milliseconds: V1Count
    cpu_milliseconds: V1Count
    peak_memory_bytes: V1Count
    retained_output_bytes: V1Count
    resource_receipt_digest: V1Digest


class ReleaseInstallEnvironment(V1ClosedValue):
    path_flavour: Literal["windows", "posix"]
    environment_path: ReleasePath
    source_checkout_path: ReleasePath
    interpreter_path: ReleasePath
    imported_module_path: ReleasePath
    console_script_path: ReleasePath
    console_interpreter_path: ReleasePath
    interpreter_version: ReleaseVersion
    platform_id: V1Identifier
    no_system_site_packages: ReleaseTrue
    user_site_disabled: ReleaseTrue
    pythonpath_cleared: ReleaseTrue
    verifier_owned: ReleaseTrue
    environment_creation_receipt_digest: V1Digest

    @model_validator(mode="after")
    def require_declared_install_locations(self) -> Self:
        path_type = PureWindowsPath if self.path_flavour == "windows" else PurePosixPath
        root = path_type(self.environment_path)
        checkout = path_type(self.source_checkout_path)
        if (
            not root.is_absolute()
            or not checkout.is_absolute()
            or ".." in root.parts
            or ".." in checkout.parts
            or root.is_relative_to(checkout)
            or checkout.is_relative_to(root)
        ):
            raise ValueError("dedicated absolute install environment must be outside checkout")
        for value in (
            self.interpreter_path,
            self.imported_module_path,
            self.console_script_path,
            self.console_interpreter_path,
        ):
            path = path_type(value)
            if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(root):
                raise ValueError(
                    "installed package and console interpreter must stay in environment"
                )
        if self.console_interpreter_path != self.interpreter_path:
            raise ValueError("console entry point interpreter differs from installed interpreter")
        return self


class CandidateInstallVerification(ReleaseArtifact):
    contract_id: Literal["candidate-install-verification/v1"]
    artifact_kind: Literal["candidate-install-verification"]
    candidate: ReleaseCandidateBinding
    install_source_wheel_sha256: V1Digest
    install_source_wheel_path: ReleasePath
    wheelhouse_path: ReleasePath
    dependency_lock_path: ReleasePath
    dependency_lock_digest: V1Digest
    platform_wheelhouse_digest: V1Digest
    environment: ReleaseInstallEnvironment
    installed_metadata_version: ReleaseVersion
    cli_version: ReleaseVersion
    release_entry_version: ReleaseVersion
    installed_record_digest: V1Digest
    direct_url_evidence_digest: V1Digest
    installed_dependency_inventory_digest: V1Digest
    commands: Annotated[V1Tuple[ReleaseCommandEvidence], Field(min_length=1, max_length=128)]
    verifier: ReleaseAuthorityReference
    verifier_capability: ReleaseExternalReference
    outcome: Literal["verified", "failed", "unavailable"]
    candidate_integrity_acceptance: bool
    reasons: Annotated[V1Tuple[V1Reason], Field(max_length=128)]

    @model_validator(mode="after")
    def require_install_assertions_consistent(self) -> Self:
        if self.verifier_capability.role != "verifier_capability":
            raise ValueError("install needs its exact verifier capability reference")
        roles = tuple(row.command_role for row in self.commands)
        required = (
            "environment_create",
            "dependency_install",
            "wheel_install",
            "pip_check",
            "metadata_probe",
            "cli_probe",
        )
        if roles != required:
            raise ValueError("install evidence requires six unique ordered command stages")
        if self.outcome == "verified" and any(
            _time(previous.completed_at_utc) > _time(following.started_at_utc)
            for previous, following in zip(self.commands, self.commands[1:], strict=False)
        ):
            raise ValueError("verified install command stages overlap or are reversed")
        path_type = PureWindowsPath if self.environment.path_flavour == "windows" else PurePosixPath
        checkout_path = path_type(self.environment.source_checkout_path)
        for command in self.commands:
            working_directory = path_type(command.working_directory)
            if (
                not working_directory.is_absolute()
                or ".." in working_directory.parts
                or working_directory.is_relative_to(checkout_path)
            ):
                raise ValueError("install command working directory must be outside checkout")
        for path in (
            self.wheelhouse_path,
            self.dependency_lock_path,
            self.install_source_wheel_path,
        ):
            parsed = path_type(path)
            if not parsed.is_absolute() or ".." in parsed.parts:
                raise ValueError(
                    "install wheel and wheelhouse must be explicit local absolute paths"
                )
        if not self.install_source_wheel_path.endswith(".whl"):
            raise ValueError("install subject must be the exact staged wheel, not an sdist")
        create, dependencies, wheel, check, metadata, cli = self.commands
        base_interpreter = path_type(create.argv[0])
        if (
            not base_interpreter.is_absolute()
            or ".." in base_interpreter.parts
            or base_interpreter.is_relative_to(path_type(self.environment.source_checkout_path))
            or create.argv[1:]
            != (
                "-m",
                "venv",
                "--clear",
                self.environment.environment_path,
            )
        ):
            raise ValueError(
                "environment creation must use a base interpreter and exact clear command"
            )
        interpreter = self.environment.interpreter_path
        dependency_install_prefix = (
            interpreter,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            self.wheelhouse_path,
            "--require-hashes",
        )
        dependency_install_suffix = ("--no-deps", "--requirement", self.dependency_lock_path)
        # The preview verifier selects the binary-only dependency command.
        if dependencies.argv not in (
            dependency_install_prefix + dependency_install_suffix,
            dependency_install_prefix + ("--only-binary=:all:",) + dependency_install_suffix,
        ):
            raise ValueError(
                "dependency install differs from the exact offline wheelhouse and bound lock"
            )
        if wheel.argv != (
            interpreter,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            self.install_source_wheel_path,
        ):
            raise ValueError("wheel install differs from the exact staged offline wheel command")
        if check.argv != (interpreter, "-m", "pip", "check"):
            raise ValueError("pip check must execute in the exact installed environment")
        if metadata.argv[0] != interpreter or cli.argv[0] != self.environment.console_script_path:
            raise ValueError(
                "metadata and CLI probes must execute in the exact installed environment"
            )
        versions = (
            self.candidate.subject.package_version,
            self.installed_metadata_version,
            self.cli_version,
            self.release_entry_version,
        )
        success = (
            self.outcome == "verified"
            and len(set(versions)) == 1
            and all(row.exit_code == 0 for row in self.commands)
        )
        if self.candidate_integrity_acceptance and not success:
            raise ValueError(
                "failed or mismatched install cannot claim candidate integrity acceptance"
            )
        if self.outcome == "verified" and not success:
            raise ValueError("verified install assertion conflicts with commands or versions")
        if not success and not self.reasons:
            raise ValueError("failed or unavailable install requires explicit reasons")
        return self


class ReleaseImpactControl(V1ClosedValue):
    control_id: V1Identifier
    area: Literal[
        "owned_module",
        "shared_module",
        "entry_point",
        "schema_resource",
        "method_policy",
        "instrumentation",
        "build_toolchain",
        "dependencies_lock_sbom",
        "platform",
        "deployment_context",
    ]
    disposition: Literal["unchanged", "affected", "not_applicable", "unresolved"]
    source_binding_digest: V1Digest
    target_binding_digest: V1Digest
    evidence_digest: V1Digest
    residual_rerun: Annotated[V1Tuple[ReleaseCommandEvidence], Field(max_length=128)]
    reason: V1Reason


class CandidateEquivalenceTransfer(ReleaseArtifact):
    contract_id: Literal["candidate-equivalence-transfer/v1"]
    artifact_kind: Literal["candidate-equivalence-transfer"]
    source_candidate: ReleaseCandidateBinding
    target_candidate: ReleaseCandidateBinding
    predecessor_head_digest: V1Digest
    source_ancestry: ReleaseExternalReference
    impact_closure_digest: V1Digest
    controls: Annotated[V1Tuple[ReleaseImpactControl], Field(min_length=1, max_length=1024)]
    validity: ReleaseValidity
    invalidators: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=128)]
    review: ReleaseIndependentReview
    transfer_disposition: Literal["transfer_eligible", "full_rerun_required"]
    pilot_or_product_exposure_transferred: ReleaseFalse

    @model_validator(mode="after")
    def require_distinct_subject_and_complete_reruns(self) -> Self:
        if (
            self.source_candidate == self.target_candidate
            or self.source_candidate.candidate_manifest_digest
            == self.target_candidate.candidate_manifest_digest
        ):
            raise ValueError("candidate cannot transfer onto itself")
        if self.source_ancestry.role != "ancestry_proof":
            raise ValueError("equivalence transfer requires declared historical ancestry evidence")
        _unique(tuple(row.control_id for row in self.controls), "impact controls")
        unresolved = any(row.disposition == "unresolved" for row in self.controls)
        failed_rerun = any(
            row.disposition == "affected"
            and (
                not row.residual_rerun
                or any(command.exit_code != 0 for command in row.residual_rerun)
            )
            for row in self.controls
        )
        if self.transfer_disposition == "transfer_eligible" and (
            unresolved or failed_rerun or self.review.review_result != "accepted"
        ):
            raise ValueError("unresolved impact or unaccepted review requires a full rerun")
        return self


class QualificationControlResult(V1ClosedValue):
    control_id: V1Identifier
    method_result: ReleaseExternalReference
    golden_review: ReleaseExternalReference
    commands: Annotated[V1Tuple[ReleaseCommandEvidence], Field(min_length=1, max_length=128)]
    resources: ReleaseExecutionResources
    result: Literal["satisfied", "failed", "pending", "unavailable"]


class QualificationBundle(ReleaseArtifact):
    contract_id: Literal["qualification-bundle/v1"]
    artifact_kind: Literal["qualification-bundle"]
    candidate: ReleaseCandidateBinding
    model_identity: ReleaseCandidateReference
    method_id: V1Identifier
    profile_id: V1Identifier
    platform_id: V1Identifier
    qualified_envelope: ReleaseExternalReference
    execution_authorization: ReleaseExternalReference
    controls: Annotated[V1Tuple[QualificationControlResult], Field(min_length=1, max_length=1024)]
    required_control_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=1024)]
    review: ReleaseIndependentReview
    outcome: Literal["qualified", "failed", "pending", "unavailable"]

    @model_validator(mode="after")
    def require_exact_qualification_data(self) -> Self:
        _candidate_reference(self.model_identity, "model-identity/v1", self.candidate)
        if (
            self.execution_authorization.role != "execution_authorization"
            or self.qualified_envelope.role != "qualification_envelope"
        ):
            raise ValueError("qualification requires exact execution and envelope references")
        ids = tuple(row.control_id for row in self.controls)
        _unique(ids, "qualification controls")
        _unique(self.required_control_ids, "required qualification controls")
        if set(ids) != set(self.required_control_ids):
            raise ValueError("qualification must represent exactly the selected required controls")
        for row in self.controls:
            if (
                row.method_result.role != "qualified_method_result"
                or row.golden_review.role != "golden_review"
            ):
                raise ValueError("qualification result/golden evidence roles differ")
        if self.outcome == "qualified" and (
            self.review.review_result != "accepted"
            or any(
                row.result != "satisfied" or any(command.exit_code != 0 for command in row.commands)
                for row in self.controls
            )
        ):
            raise ValueError("pending, unreviewed or failed controls cannot assert qualification")
        return self


class PilotReadinessCheck(V1ClosedValue):
    control: Literal[
        "protocol",
        "identity",
        "rollback",
        "deactivation",
        "stop",
        "escalation",
        "data",
        "resource",
        "network",
        "credentials",
        "evidence_destination",
        "qualification",
    ]
    result: Literal["satisfied", "failed", "pending", "unavailable"]
    evidence: ReleaseExternalReference
    explanation: V1Reason


class PilotPartnerContext(V1ClosedValue):
    partner_id: V1Identifier
    deployment_context_id: V1Identifier
    model_identity: ReleaseCandidateReference
    required_claim_manifest: ReleaseCandidateReference
    identity_reachability: ReleaseExternalReference
    whole_manifest_reachable: bool


class PilotReadiness(ReleaseArtifact):
    contract_id: Literal["pilot-readiness/v1"]
    artifact_kind: Literal["pilot-readiness"]
    candidate: ReleaseCandidateBinding
    environment_digest: V1Digest
    decision_subject_digest: V1Digest
    qualification: ReleaseCandidateReference
    pilot_execution_authorization: ReleaseExternalReference
    checks: Annotated[V1Tuple[PilotReadinessCheck], Field(min_length=12, max_length=12)]
    partner_contexts: Annotated[V1Tuple[PilotPartnerContext], Field(min_length=1, max_length=256)]
    validity: ReleaseValidity
    invalidators: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=128)]
    readiness_disposition: Literal["READY", "NOT_READY"]
    signer: ReleaseAuthorityReference
    authorization_effect: Literal["none"]

    @model_validator(mode="after")
    def require_readiness_data(self) -> Self:
        _candidate_reference(self.qualification, "qualification-bundle/v1", self.candidate)
        if self.pilot_execution_authorization.role != "execution_authorization":
            raise ValueError("pilot needs its separate execution authorization")
        expected = {
            "protocol",
            "identity",
            "rollback",
            "deactivation",
            "stop",
            "escalation",
            "data",
            "resource",
            "network",
            "credentials",
            "evidence_destination",
            "qualification",
        }
        if {row.control for row in self.checks} != expected:
            raise ValueError("pilot readiness omits or duplicates required controls")
        contexts = [(row.partner_id, row.deployment_context_id) for row in self.partner_contexts]
        if len(contexts) != len(set(contexts)):
            raise ValueError("pilot partner/context rows must be unique")
        for row in self.partner_contexts:
            _candidate_reference(row.model_identity, "model-identity/v1", self.candidate)
            _candidate_reference(
                row.required_claim_manifest, "required-claim-manifest/v1", self.candidate
            )
            if row.identity_reachability.role != "identity_reachability":
                raise ValueError("pilot requires exact claim-local reachability evidence")
        if self.readiness_disposition == "READY" and (
            any(row.result != "satisfied" for row in self.checks)
            or any(not row.whole_manifest_reachable for row in self.partner_contexts)
        ):
            raise ValueError("missing control or unreachable manifest cannot assert READY")
        return self


class PilotMeasuredRate(V1ClosedValue):
    availability: Literal["available"]
    numerator: V1Count
    denominator: V1PositiveCount
    metric_definition_digest: V1Digest
    source_ledger_digest: V1Digest

    @model_validator(mode="after")
    def require_rate_counts(self) -> Self:
        if self.numerator > self.denominator:
            raise ValueError("pilot rate numerator exceeds denominator")
        return self


class PilotUnavailableRate(V1ClosedValue):
    availability: Literal["unavailable"]
    reason: V1Reason
    source_ledger_digest: V1Digest


PilotRate: TypeAlias = Annotated[
    PilotMeasuredRate | PilotUnavailableRate, Field(discriminator="availability")
]


class PilotScenarioReceipt(V1ClosedValue):
    scenario_id: V1Identifier
    scenario_kind: Literal[
        "valid_authorization", "process_violation", "observation_gap", "tamper_invalid"
    ]
    candidate: ReleaseCandidateBinding
    protocol_digest: V1Digest
    model_identity: ReleaseCandidateReference
    identity_preflight: ReleaseExternalReference
    environment_digest: V1Digest
    source_evidence_digest: V1Digest
    commands: Annotated[V1Tuple[ReleaseCommandEvidence], Field(min_length=1, max_length=128)]
    execution_status: Literal["completed", "invalid", "failed", "timeout"]
    conclusion: Literal["supported", "violated", "inconclusive", "not_evaluated"]
    authorized: bool
    authorization_artifact_digest: V1Digest | None
    output_digest: V1Digest
    output_equivalent_bypass: bool
    inconclusive_obligation_rate: PilotRate

    @model_validator(mode="after")
    def require_scenario_dimensions(self) -> Self:
        _candidate_reference(self.model_identity, "model-identity/v1", self.candidate)
        if self.identity_preflight.role != "identity_reachability":
            raise ValueError("pilot run requires its exact identity reachability preflight")
        if self.scenario_kind == "valid_authorization":
            if (
                not self.authorized
                or self.authorization_artifact_digest is None
                or self.execution_status != "completed"
                or self.conclusion != "supported"
                or self.output_equivalent_bypass
            ):
                raise ValueError(
                    "valid scenario must record supported authorization without a bypass"
                )
        elif self.authorized:
            raise ValueError("negative pilot scenario cannot claim authorization")
        if self.scenario_kind == "process_violation" and (
            self.execution_status != "completed"
            or self.conclusion != "violated"
            or not self.output_equivalent_bypass
        ):
            raise ValueError("substantive violation scenario must retain output-equivalent bypass")
        if self.scenario_kind == "observation_gap" and self.conclusion != "inconclusive":
            raise ValueError("observation gap must remain inconclusive nonauthorization")
        if self.scenario_kind == "tamper_invalid" and (
            self.execution_status != "invalid"
            or self.conclusion != "not_evaluated"
            or self.authorization_artifact_digest is not None
        ):
            raise ValueError("tamper is invalid input, never a substantive violation or artifact")
        return self


class PilotBundle(ReleaseArtifact):
    contract_id: Literal["pilot-bundle/v1"]
    artifact_kind: Literal["pilot-bundle"]
    candidate: ReleaseCandidateBinding
    readiness: ReleaseCandidateReference
    qualification: ReleaseCandidateReference
    candidate_producer_person_id: V1Identifier
    operator: ReleaseAuthorityReference
    operator_independence: ReleaseExternalReference
    source_configuration_digest: V1Digest
    environment_digest: V1Digest
    scenarios: Annotated[V1Tuple[PilotScenarioReceipt], Field(min_length=4, max_length=4)]
    review: ReleaseIndependentReview
    pilot_equivalence_transfer_used: ReleaseFalse

    @model_validator(mode="after")
    def require_four_distinct_candidate_scenarios(self) -> Self:
        _candidate_reference(self.readiness, "pilot-readiness/v1", self.candidate)
        _candidate_reference(self.qualification, "qualification-bundle/v1", self.candidate)
        if self.operator.person_id == self.candidate_producer_person_id:
            raise ValueError("pilot operator must be distinct from candidate producer")
        if self.operator_independence.role != "independent_review":
            raise ValueError(
                "pilot operator requires independently resolvable independence evidence"
            )
        expected = {"valid_authorization", "process_violation", "observation_gap", "tamper_invalid"}
        if {row.scenario_kind for row in self.scenarios} != expected:
            raise ValueError("pilot must contain four distinct required scenario classes")
        _unique(tuple(row.scenario_id for row in self.scenarios), "pilot scenarios")
        if any(row.candidate != self.candidate for row in self.scenarios):
            raise ValueError("pilot scenario is bound to another candidate")
        return self


class ReleaseInitialization(V1ClosedValue):
    binding_kind: Literal["initialization"]
    initialization_policy: ReleaseExternalReference
    trust_anchor_digest: V1Digest
    declared_initial_subject_digest: V1Digest


class ProfilePredecessor(V1ClosedValue):
    binding_kind: Literal["predecessor"]
    profile_instance_id: V1Identifier
    profile_version: ReleaseVersion
    transition_digest: V1Digest
    transition_index: V1Count
    state: ReleaseState
    effective_at_utc: V1UtcTime
    ancestry_proof: ReleaseExternalReference


ProfilePredecessorBinding: TypeAlias = Annotated[
    ReleaseInitialization | ProfilePredecessor, Field(discriminator="binding_kind")
]


class CandidateProfileSubject(V1ClosedValue):
    subject_kind: Literal["candidate"]
    candidate: ReleaseCandidateBinding


class ProfileReleaseRange(V1ClosedValue):
    subject_kind: Literal["release_range"]
    tenant_id: V1Identifier
    release_family_id: V1Identifier
    range_policy_digest: V1Digest
    first_release_version: ReleaseVersion
    last_release_version: ReleaseVersion
    exact_release_manifest_digests: Annotated[
        V1Tuple[V1Digest], Field(min_length=1, max_length=256)
    ]


ProfileSubject: TypeAlias = Annotated[
    CandidateProfileSubject | ProfileReleaseRange, Field(discriminator="subject_kind")
]


class ProfileLifecycleTransition(ReleaseArtifact):
    contract_id: Literal["profile-lifecycle-transition/v1"]
    artifact_kind: Literal["profile-lifecycle-transition"]
    profile_instance_id: V1Identifier
    profile_version: ReleaseVersion
    subject: ProfileSubject
    predecessor: ProfilePredecessorBinding
    transition_index: V1Count
    from_state: Literal[
        "absent", "staged", "active", "deprecated", "retired", "disabled_for_candidate"
    ]
    to_state: ReleaseState
    effective_at_utc: V1UtcTime
    authorization_scope_digest: V1Digest
    support_deadline_utc: V1UtcTime | None
    replacement_profile_instance_id: V1Identifier | None
    migration_notice_digest: V1Digest | None
    reason: V1Reason
    policy_owner: ReleaseAuthorityReference

    @model_validator(mode="after")
    def require_exact_lifecycle_transition(self) -> Self:
        allowed = {
            ("absent", "staged"),
            ("staged", "active"),
            ("staged", "disabled_for_candidate"),
            ("active", "deprecated"),
            ("active", "retired"),
            ("deprecated", "retired"),
        }
        if (self.from_state, self.to_state) not in allowed:
            raise ValueError("unknown lifecycle transition or terminal reactivation")
        if isinstance(self.predecessor, ReleaseInitialization):
            if (
                self.from_state != "absent"
                or self.to_state != "staged"
                or self.transition_index != 0
            ):
                raise ValueError(
                    "profile initialization is only the explicit absent-to-staged genesis"
                )
            if self.predecessor.initialization_policy.role != "profile_initialization":
                raise ValueError("profile genesis requires explicit initialization policy")
            if self.predecessor.declared_initial_subject_digest != self.authorization_scope_digest:
                raise ValueError("profile genesis binds its prior immutable authorization scope")
        else:
            prior = self.predecessor
            if (
                prior.profile_instance_id != self.profile_instance_id
                or prior.profile_version != self.profile_version
                or prior.state != self.from_state
                or prior.transition_digest == self.self_digest
                or self.transition_index != prior.transition_index + 1
                or _time(prior.effective_at_utc) > _time(self.effective_at_utc)
                or prior.ancestry_proof.role != "ancestry_proof"
            ):
                raise ValueError("profile predecessor subject/state/lineage differs")
        if self.to_state == "deprecated" and (
            self.support_deadline_utc is None
            or self.migration_notice_digest is None
            or _time(self.support_deadline_utc) <= _time(self.effective_at_utc)
        ):
            raise ValueError(
                "deprecated state requires a valid signed deadline and migration notice"
            )
        return self


class PrivateCandidateStoreTarget(V1ClosedValue):
    channel: Literal["private_candidate_store"]
    discovery_policy_digest: V1Digest
    service_id: V1Identifier
    repository_or_bucket_id: V1Identifier
    namespace: V1Identifier
    candidate_id: V1Identifier


class GitHubReleaseTarget(V1ClosedValue):
    channel: Literal["github"]
    discovery_policy_digest: V1Digest
    repository_node_id: V1Identifier
    tag: V1Identifier
    release_identity: V1Identifier


class PyPIPublisherSubject(V1ClosedValue):
    repository_node_id: V1Identifier
    workflow_path: ReleasePath
    environment_identity: V1Identifier
    oidc_subject: V1Identifier


class PyPIReleaseTarget(V1ClosedValue):
    channel: Literal["pypi"]
    discovery_policy_digest: V1Digest
    normalized_index_origin: Literal["https://pypi.org"]
    project: V1Identifier
    exact_version: ReleaseVersion
    trusted_publisher_subject: PyPIPublisherSubject


ReleaseChannelTarget: TypeAlias = Annotated[
    PrivateCandidateStoreTarget | GitHubReleaseTarget | PyPIReleaseTarget,
    Field(discriminator="channel"),
]


def _channel_target_context(
    target: ReleaseChannelTarget, candidate: ReleaseCandidateBinding
) -> None:
    if (
        isinstance(target, PrivateCandidateStoreTarget)
        and target.candidate_id != candidate.subject.candidate_id
    ):
        raise ValueError("private target names a different candidate")
    if (
        isinstance(target, PyPIReleaseTarget)
        and target.exact_version != candidate.subject.package_version
    ):
        raise ValueError("PyPI target version differs from candidate")


def _channel_inventory(target: ReleaseChannelTarget, inventory: ReleaseArtifactInventory) -> None:
    kinds = [row.kind for row in inventory.entries]
    if kinds.count("wheel") != 1 or kinds.count("sdist") != 1:
        raise ValueError("each selected channel requires the exact wheel and sdist")
    if target.channel == "pypi" and (len(kinds) != 2 or set(kinds) != {"wheel", "sdist"}):
        raise ValueError("PyPI inventory is exactly the declared wheel and sdist")
    if target.channel == "github" and not {
        "wheel",
        "sdist",
        "capability_manifest",
        "dependency_lock",
        "provenance",
        "sbom",
        "signature_bundle",
    } <= set(kinds):
        raise ValueError("GitHub inventory omits required content or signature bundle")


class ChannelArtifactManifest(ReleaseArtifact):
    contract_id: Literal["channel-artifact-manifest/v1"]
    artifact_kind: Literal["channel-artifact-manifest"]
    candidate: ReleaseCandidateBinding
    target: ReleaseChannelTarget
    expected_inventory: ReleaseArtifactInventory
    manifest_created_at_utc: V1UtcTime
    verifier_policy_digest: V1Digest
    signature_bundle_content_paths: Annotated[V1Tuple[ReleasePath], Field(max_length=1024)]

    @model_validator(mode="after")
    def require_channel_specific_inventory(self) -> Self:
        _channel_target_context(self.target, self.candidate)
        _channel_inventory(self.target, self.expected_inventory)
        covered = tuple(
            row.path for row in self.expected_inventory.entries if row.kind != "signature_bundle"
        )
        has_bundle = any(row.kind == "signature_bundle" for row in self.expected_inventory.entries)
        expected_paths = covered if has_bundle else ()
        if self.signature_bundle_content_paths != expected_paths:
            raise ValueError(
                "signature bundle must cover content only, excluding itself and channel manifests"
            )
        return self


class ReleaseVerifierExecutionSubject(V1ClosedValue):
    repository_node_id: V1Identifier
    workflow_path: ReleasePath
    workflow_definition_digest: V1Digest
    job_id: V1Identifier
    trigger_event: V1Identifier
    event_ref: V1Identifier
    environment_identity: V1Identifier
    verifier_principal_id: V1Identifier
    policy_trust_snapshot_digest: V1Digest


class ReleaseVerifierCapability(V1ClosedValue):
    capability_receipt_digest: V1Digest
    execution_subject: ReleaseVerifierExecutionSubject
    authorized_signer: ReleaseAuthorityReference
    validity: ReleaseValidity
    read_capabilities: Annotated[
        V1Tuple[
            Literal[
                "private_candidate_store_read",
                "github_releases_read",
                "pypi_read",
                "receipt_signing",
            ]
        ],
        Field(min_length=1, max_length=4),
    ]
    publisher_credentials_access: ReleaseFalse
    publisher_environment_access: ReleaseFalse
    publisher_secret_access: ReleaseFalse
    publish_or_upload_capability: ReleaseFalse

    @model_validator(mode="after")
    def require_unique_read_capabilities(self) -> Self:
        _unique(self.read_capabilities, "verifier capabilities")
        if "receipt_signing" not in self.read_capabilities:
            raise ValueError("verifier capability must authorize exact receipt signing")
        return self


class RemoteArtifactReadback(V1ClosedValue):
    path: ReleasePath
    immutable_remote_object_id: V1Identifier
    readback_evidence_digest: V1Digest


class ChannelPublicationFacts(V1ClosedValue):
    candidate: ReleaseCandidateBinding
    target: ReleaseChannelTarget
    target_manifest_digest: V1Digest
    target_manifest_created_at_utc: V1UtcTime
    expected_inventory: ReleaseArtifactInventory
    observed_inventory: ReleaseArtifactInventory
    inventory_equal: bool
    remote_objects: Annotated[V1Tuple[RemoteArtifactReadback], Field(max_length=1024)]
    publisher_person_id: V1Identifier
    verifier: ReleaseAuthorityReference
    verifier_capability: ReleaseVerifierCapability
    readback_started_at_utc: V1UtcTime
    readback_completed_at_utc: V1UtcTime
    trusted_clock_proof: ReleaseExternalReference
    terminal_state: Literal[
        "VERIFIED_INERT",
        "PUBLISHED_COMPLETE",
        "COMPLETE_VISIBLE_VERIFIED",
        "PENDING",
        "FAILED",
        "CONFLICT",
    ]
    outcome: Literal["complete", "partial", "failed", "conflict"]
    reasons: Annotated[V1Tuple[V1Reason], Field(max_length=128)]

    @model_validator(mode="after")
    def require_target_bound_independent_readback(self) -> Self:
        _channel_target_context(self.target, self.candidate)
        _channel_inventory(self.target, self.expected_inventory)
        equal = self.expected_inventory.entries == self.observed_inventory.entries
        if self.inventory_equal != equal:
            raise ValueError("declared readback equality disagrees with exact inventories")
        if self.publisher_person_id == self.verifier.person_id:
            raise ValueError("publisher and readback verifier must be distinct")
        if self.verifier_capability.authorized_signer != self.verifier:
            raise ValueError("readback signer differs from exact capability signer")
        needed = {
            "private_candidate_store": "private_candidate_store_read",
            "github": "github_releases_read",
            "pypi": "pypi_read",
        }[self.target.channel]
        if needed not in self.verifier_capability.read_capabilities:
            raise ValueError("readback capability omits the exact selected channel")
        if not (
            _time(self.target_manifest_created_at_utc)
            <= _time(self.readback_started_at_utc)
            <= _time(self.readback_completed_at_utc)
        ):
            raise ValueError("staged manifest must precede the complete readback")
        validity = self.verifier_capability.validity
        if not (
            _time(validity.issued_at_utc)
            <= _time(self.readback_started_at_utc)
            <= _time(self.readback_completed_at_utc)
            < _time(validity.expires_at_utc)
        ):
            raise ValueError("verifier capability does not cover every readback")
        if self.trusted_clock_proof.role != "clock_provenance":
            raise ValueError("readback requires explicit trusted clock provenance reference")
        _unique(tuple(row.path for row in self.remote_objects), "remote readback paths")
        expected_terminal = {
            "private_candidate_store": "VERIFIED_INERT",
            "github": "PUBLISHED_COMPLETE",
            "pypi": "COMPLETE_VISIBLE_VERIFIED",
        }[self.target.channel]
        if self.outcome == "complete" and (
            not equal
            or self.terminal_state != expected_terminal
            or {row.path for row in self.remote_objects}
            != {row.path for row in self.observed_inventory.entries}
        ):
            raise ValueError("complete publication requires exact channel terminal readback")
        if self.outcome != "complete" and not self.reasons:
            raise ValueError("partial or failed publication needs explicit reasons")
        return self


class ChannelPublicationReceipt(ReleaseArtifact):
    contract_id: Literal["channel-publication-receipt/v1"]
    artifact_kind: Literal["channel-publication-receipt"]
    publication: ChannelPublicationFacts
    signer: ReleaseAuthorityReference

    @model_validator(mode="after")
    def require_exact_readback_signer(self) -> Self:
        if self.signer != self.publication.verifier:
            raise ValueError("channel receipt signer differs from recorded verifier")
        return self


class ReleaseSourceTicketClosure(V1ClosedValue):
    ticket_id: V1Identifier
    receipt_digest: V1Digest
    receipt: ReleaseExternalReference
    source_commit: ReleaseOid
    source_tree: ReleaseOid
    accepted_status: Literal["accepted"]


class PreviewDownloadedWheel(V1ClosedValue):
    normalized_index_origin: Literal["https://pypi.org"]
    project: V1Identifier
    exact_version: ReleaseVersion
    filename: ReleasePath
    archive_sha256: V1Digest
    download_origin: V1Identifier
    download_evidence_digest: V1Digest


def _shared_wheel_sdist(channels: tuple[ChannelPublicationFacts, ...]) -> None:
    common: dict[str, tuple[int, str]] = {}
    for channel in channels:
        for row in channel.expected_inventory.entries:
            if row.kind in {"wheel", "sdist"}:
                value = (row.size, row.sha256)
                if row.kind in common and common[row.kind] != value:
                    raise ValueError("shared wheel/sdist bytes differ across selected channels")
                common[row.kind] = value


class PreviewVersionSelection(V1ClosedValue):
    selection: Literal["exact_pin", "explicit_opt_in"]
    project: V1Identifier
    package_version: ReleaseVersion
    exact_requirement: V1Reason | None
    opt_in_policy_digest: V1Digest | None

    @model_validator(mode="after")
    def require_canonical_prerelease_selection(self) -> Self:
        # NEW D canonical subset of PEP440: lowercase a/b/rc or .dev releases.
        number = r"(?:0|[1-9][0-9]*)"
        release = number + r"(?:\." + number + r"){0,15}"
        prerelease = (
            r"(?:(?:a|b|rc)"
            + number
            + r"(?:\.post"
            + number
            + r")?(?:\.dev"
            + number
            + r")?|\.dev"
            + number
            + r")"
        )
        local = r"(?:[a-z0-9]*[a-z][a-z0-9]*|" + number + r")"
        pattern = (
            r"(?:[1-9][0-9]*!)?"
            + release
            + prerelease
            + r"(?:\+"
            + local
            + r"(?:\."
            + local
            + r"){0,15})?"
        )
        if re.fullmatch(pattern, self.package_version) is None:
            raise ValueError("preview requires an explicit canonical PEP440 prerelease spelling")
        if self.selection == "exact_pin":
            if (
                self.exact_requirement != self.project + "==" + self.package_version
                or self.opt_in_policy_digest is not None
            ):
                raise ValueError(
                    "exact prerelease pin must name exactly the declared project/version"
                )
        elif self.exact_requirement is not None or self.opt_in_policy_digest is None:
            raise ValueError("explicit prerelease opt-in requires its exact policy binding")
        return self


class PreviewPublication(ReleaseArtifact):
    contract_id: Literal["preview-publication/v1"]
    artifact_kind: Literal["preview-publication"]
    candidate: ReleaseCandidateBinding
    version_selection: PreviewVersionSelection
    release_plan: ReleaseExternalReference
    release_entry: ReleaseExternalReference
    ordered_release_ticket_ids: Annotated[
        V1Tuple[V1Identifier], Field(min_length=2, max_length=256)
    ]
    final_publication_ticket_id: V1Identifier
    source_ticket_closure: Annotated[
        V1Tuple[ReleaseSourceTicketClosure], Field(min_length=1, max_length=255)
    ]
    source_ticket_closure_digest: V1Digest
    github: ChannelPublicationReceipt
    pypi: ChannelPublicationReceipt
    publisher_authorization: ReleaseExternalReference
    policies: ReleasePolicyBindings
    downloaded_wheel: PreviewDownloadedWheel
    install_verification: ReleaseCandidateReference
    installed_metadata_version: ReleaseVersion
    installed_record_digest: V1Digest
    verifier: ReleaseAuthorityReference
    authorization_effect: Literal["none"]
    assurance_profile_activated: ReleaseFalse

    @model_validator(mode="after")
    def require_exact_nonauthorizing_preview(self) -> Self:
        github = self.github.publication
        pypi = self.pypi.publication
        if (
            self.version_selection.package_version != self.candidate.subject.package_version
            or not isinstance(pypi.target, PyPIReleaseTarget)
            or self.version_selection.project != pypi.target.project
        ):
            raise ValueError("preview selection differs from the exact production candidate")
        if self.release_plan.role != "release_plan" or self.release_entry.role != "release_entry":
            raise ValueError("preview requires exact trusted release plan/entry bindings")
        _unique(self.ordered_release_ticket_ids, "release ticket IDs")
        if self.ordered_release_ticket_ids[-1] != self.final_publication_ticket_id:
            raise ValueError(
                "preview publication ticket must be the unique final release occurrence"
            )
        source_ids = tuple(row.ticket_id for row in self.source_ticket_closure)
        if source_ids != self.ordered_release_ticket_ids[:-1]:
            raise ValueError(
                "preview closure must exactly preserve ordered nonpublication source tickets"
            )
        for row in self.source_ticket_closure:
            if (
                row.receipt.role != "source_ticket_completion"
                or row.receipt.reference_digest != row.receipt_digest
                or row.source_commit != self.candidate.subject.source_commit
                or row.source_tree != self.candidate.subject.source_tree
            ):
                raise ValueError("preview source completion has wrong subject or receipt")
        _unique(
            tuple(row.receipt_digest for row in self.source_ticket_closure),
            "preview source-ticket completion receipt digests",
        )
        closure = [
            {"ticket_id": row.ticket_id, "receipt_digest": row.receipt_digest}
            for row in self.source_ticket_closure
        ]
        expected_closure = (
            "sha256:"
            + hashlib.sha256(
                b"agent-assure:source-ticket-closure/v1\x00" + canonical_bytes(closure)
            ).hexdigest()
        )
        if self.source_ticket_closure_digest != expected_closure:
            raise ValueError("preview ordered source closure digest differs")
        if github.target.channel != "github" or pypi.target.channel != "pypi":
            raise ValueError("preview requires exactly GitHub and production PyPI")
        for publication in (github, pypi):
            if publication.candidate != self.candidate or publication.outcome != "complete":
                raise ValueError("preview channel is partial or bound to another candidate")
            if publication.verifier != self.verifier:
                raise ValueError("preview channel verifier differs from exact completion verifier")
        _shared_wheel_sdist((github, pypi))
        if self.publisher_authorization.role != "publisher_authorization":
            raise ValueError("preview requires separate publisher authorization")
        _candidate_reference(
            self.install_verification, "candidate-install-verification/v1", self.candidate
        )
        wheel = next(row for row in pypi.expected_inventory.entries if row.kind == "wheel")
        if (
            self.downloaded_wheel.archive_sha256 != wheel.sha256
            or self.downloaded_wheel.filename != wheel.path
            or self.downloaded_wheel.exact_version != self.candidate.subject.package_version
            or self.installed_metadata_version != self.candidate.subject.package_version
            or not isinstance(pypi.target, PyPIReleaseTarget)
            or self.downloaded_wheel.project != pypi.target.project
        ):
            raise ValueError(
                "preview download/install does not bind exact production candidate wheel"
            )
        return self


def _require_registry_branch_ref(value: str) -> None:
    if not value.startswith("refs/heads/") or any(
        part in {"", ".", ".."} for part in value.split("/")
    ):
        raise ValueError("registry requires a canonical protected branch namespace")


class AssuranceRegistryDescriptor(ReleaseArtifact):
    contract_id: Literal["assurance-registry-descriptor/v1"]
    artifact_kind: Literal["assurance-registry-descriptor"]
    backend: Literal["protected-git-ref/v1"]
    tenant_id: V1Identifier
    release_family_id: V1Identifier
    discovery_origin: Literal["verifier_owned_policy"]
    discovery_reference: ReleaseExternalReference
    repository_node_id: V1Identifier
    authenticated_repository_locator: ReleasePath
    protected_ref: ReleasePath
    sole_writer_principal_id: V1Identifier
    writer_authority: ReleaseAuthorityReference
    trust_snapshot_digest: V1Digest
    authentication_policy_digest: V1Digest
    expected_predecessor_cas_policy_digest: V1Digest
    readback_policy_digest: V1Digest
    freshness_policy: ReleaseExternalReference
    outage_policy: ReleaseExternalReference
    rollback_policy: ReleaseExternalReference
    fork_disposition: Literal["stop_authorization"]
    outage_disposition: Literal["freshness_unavailable"]
    force_update_allowed: ReleaseFalse
    ref_rewind_allowed: ReleaseFalse
    ref_delete_allowed: ReleaseFalse

    @model_validator(mode="after")
    def require_explicit_registry_policy(self) -> Self:
        if self.discovery_reference.role != "registry_discovery":
            raise ValueError("registry cannot use candidate-supplied discovery")
        _require_registry_branch_ref(self.protected_ref)
        expected_roles = (
            (self.freshness_policy, "freshness_policy"),
            (self.outage_policy, "outage_policy"),
            (self.rollback_policy, "rollback_policy"),
        )
        if any(reference.role != role for reference, role in expected_roles):
            raise ValueError("registry policy reference has a wrong typed role")
        return self


class AssuranceHeadBinding(V1ClosedValue):
    contract_id: Literal["assurance-release-head/v1"]
    instance_id: V1Identifier
    digest: V1Digest
    scope_digest: V1Digest
    registry_descriptor_digest: V1Digest
    tenant_id: V1Identifier
    release_family_id: V1Identifier
    head_index: V1Count


class AssuranceHeadPredecessor(V1ClosedValue):
    binding_kind: Literal["predecessor"]
    head: AssuranceHeadBinding
    committed_oid: ReleaseOid
    ancestry_proof: ReleaseExternalReference


AssurancePredecessor: TypeAlias = Annotated[
    ReleaseInitialization | AssuranceHeadPredecessor, Field(discriminator="binding_kind")
]


class ResolvedReleaseProfile(V1ClosedValue):
    profile_instance_id: V1Identifier
    profile_version: ReleaseVersion
    state: ReleaseState
    last_transition_digest: V1Digest
    support_deadline_utc: V1UtcTime | None
    replacement_profile_instance_id: V1Identifier | None


def resolved_profile_map_digest(entries: tuple[ResolvedReleaseProfile, ...]) -> str:
    projection = [row.model_dump(mode="json") for row in entries]
    return (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:resolved-release-profile-map/v1\0" + canonical_bytes(projection)
        ).hexdigest()
    )


class AssuranceReleaseHead(ReleaseArtifact):
    contract_id: Literal["assurance-release-head/v1"]
    artifact_kind: Literal["assurance-release-head"]
    candidate: ReleaseCandidateBinding
    registry_descriptor_digest: V1Digest
    predecessor: AssurancePredecessor
    head_index: V1Count
    exact_artifact_inventory: ReleaseArtifactInventory
    required_claim_manifest: ReleaseCandidateReference
    install_verification: ReleaseCandidateReference
    qualification: ReleaseCandidateReference
    pilot: ReleaseCandidateReference
    product_gate: ReleaseCandidateReference
    qualification_evidence_origin: Literal["fresh_run", "equivalence_transfer"]
    equivalence_transfer: ReleaseCandidateReference | None
    release_approvals: Annotated[
        V1Tuple[ReleaseExternalReference], Field(min_length=1, max_length=32)
    ]
    channel_receipts: Annotated[
        V1Tuple[ChannelPublicationReceipt], Field(min_length=3, max_length=3)
    ]
    lifecycle_actions: Annotated[V1Tuple[ProfileLifecycleTransition], Field(max_length=256)]
    resolved_profiles: Annotated[V1Tuple[ResolvedReleaseProfile], Field(max_length=256)]
    resolved_profile_map_digest: V1Digest
    signed_at_utc: V1UtcTime
    signer: ReleaseAuthorityReference

    @model_validator(mode="after")
    def require_exact_precommit_head(self) -> Self:
        if isinstance(self.predecessor, ReleaseInitialization):
            if (
                self.head_index != 0
                or self.predecessor.initialization_policy.role != "registry_initialization"
            ):
                raise ValueError(
                    "head genesis requires explicit registry initialization, "
                    "never a fake prior head"
                )
            if self.predecessor.declared_initial_subject_digest != self.registry_descriptor_digest:
                raise ValueError("head genesis must bind the prior immutable registry descriptor")
        else:
            prior = self.predecessor.head
            if (
                prior.digest == self.self_digest
                or prior.instance_id == self.instance_id
                or prior.registry_descriptor_digest != self.registry_descriptor_digest
                or prior.tenant_id != self.candidate.subject.tenant_id
                or prior.release_family_id != self.candidate.subject.release_family_id
                or prior.scope_digest != self.scope_digest
                or self.head_index != prior.head_index + 1
                or self.predecessor.ancestry_proof.role != "ancestry_proof"
            ):
                raise ValueError("head predecessor registry/scope/index/ancestry differs")
        for reference, contract in (
            (self.required_claim_manifest, "required-claim-manifest/v1"),
            (self.install_verification, "candidate-install-verification/v1"),
            (self.qualification, "qualification-bundle/v1"),
            (self.pilot, "pilot-bundle/v1"),
            (self.product_gate, "product-gate-record/v1"),
        ):
            _candidate_reference(reference, contract, self.candidate)
        if self.qualification_evidence_origin == "fresh_run":
            if self.equivalence_transfer is not None:
                raise ValueError("fresh qualification does not silently consume a transfer receipt")
        else:
            if self.equivalence_transfer is None:
                raise ValueError("transferred qualification requires its exact transfer receipt")
            _candidate_reference(
                self.equivalence_transfer, "candidate-equivalence-transfer/v1", self.candidate
            )
        if any(row.role != "release_approval" for row in self.release_approvals):
            raise ValueError("head requires exact scoped release approvals")
        publications = tuple(row.publication for row in self.channel_receipts)
        if {row.target.channel for row in publications} != {
            "private_candidate_store",
            "github",
            "pypi",
        }:
            raise ValueError("GA head requires exactly three distinct GA channel receipts")
        for row in publications:
            if row.candidate != self.candidate or row.outcome != "complete":
                raise ValueError("GA head cannot consume partial or mismatched channel data")
            if _time(row.readback_completed_at_utc) > _time(self.signed_at_utc):
                raise ValueError("all GA channel readbacks must precede head signature")
        _shared_wheel_sdist(publications)
        for kind in ("wheel", "sdist"):
            head_files = [row for row in self.exact_artifact_inventory.entries if row.kind == kind]
            if len(head_files) != 1 or any(
                (row.size, row.sha256) != (head_files[0].size, head_files[0].sha256)
                for publication in publications
                for row in publication.expected_inventory.entries
                if row.kind == kind
            ):
                raise ValueError("head wheel/sdist bytes differ from the published channels")
        _unique(
            tuple(row.profile_instance_id for row in self.resolved_profiles),
            "resolved profile instances",
        )
        profile_ids = tuple(row.profile_instance_id for row in self.resolved_profiles)
        if profile_ids != tuple(sorted(profile_ids, key=lambda item: item.encode("utf-8"))):
            raise ValueError("resolved profile map must use canonical profile identifier order")
        if self.resolved_profile_map_digest != resolved_profile_map_digest(self.resolved_profiles):
            raise ValueError("resolved profile map digest differs from its exact rows")
        by_profile = {row.profile_instance_id: row for row in self.resolved_profiles}
        last_actions: dict[str, ProfileLifecycleTransition] = {}
        for action in self.lifecycle_actions:
            previous_action = last_actions.get(action.profile_instance_id)
            if previous_action is not None:
                predecessor = action.predecessor
                if (
                    not isinstance(predecessor, ProfilePredecessor)
                    or predecessor.transition_digest != previous_action.self_digest
                    or predecessor.transition_index != previous_action.transition_index
                    or predecessor.state != previous_action.to_state
                    or _time(predecessor.effective_at_utc)
                    != _time(previous_action.effective_at_utc)
                ):
                    raise ValueError(
                        "ordered profile actions must consume the prior immutable action"
                    )
            last_actions[action.profile_instance_id] = action
            if (
                isinstance(action.subject, CandidateProfileSubject)
                and action.subject.candidate != self.candidate
            ):
                raise ValueError("head lifecycle action names a different candidate")
        for profile_id, action in last_actions.items():
            resolved = by_profile.get(profile_id)
            if (
                resolved is None
                or resolved.last_transition_digest != action.self_digest
                or resolved.profile_version != action.profile_version
                or resolved.state != action.to_state
                or (
                    None
                    if resolved.support_deadline_utc is None
                    else _time(resolved.support_deadline_utc)
                )
                != (
                    None
                    if action.support_deadline_utc is None
                    else _time(action.support_deadline_utc)
                )
                or resolved.replacement_profile_instance_id
                != action.replacement_profile_instance_id
            ):
                raise ValueError(
                    "final ordered action differs from the complete resolved state declaration"
                )
        self.digest_graph.require_no_future_head_proof()
        return self


class RegistryRemoteReadback(V1ClosedValue):
    repository_node_id: V1Identifier
    protected_ref: ReleasePath
    observed_commit_oid: ReleaseOid
    observed_head_digest: V1Digest
    authenticated_readback: ReleaseExternalReference
    readback_at_utc: V1UtcTime


class AssuranceHeadCommitProof(ReleaseArtifact):
    contract_id: Literal["assurance-head-commit-proof/v1"]
    artifact_kind: Literal["assurance-head-commit-proof"]
    head: AssuranceHeadBinding
    registry_descriptor_digest: V1Digest
    predecessor: AssurancePredecessor
    expected_repository_node_id: V1Identifier
    expected_protected_ref: ReleasePath
    winning_commit_oid: ReleaseOid
    cas_result: Literal["committed"]
    head_signed_at_utc: V1UtcTime
    committed_at_utc: V1UtcTime
    remote_readback: RegistryRemoteReadback
    verified_at_utc: V1UtcTime
    verifier: ReleaseAuthorityReference
    trust_snapshot_digest: V1Digest

    @model_validator(mode="after")
    def require_postcommit_exact_readback_data(self) -> Self:
        if self.head.registry_descriptor_digest != self.registry_descriptor_digest:
            raise ValueError("commit proof changes registry descriptor")
        observed = self.remote_readback
        if (
            observed.repository_node_id != self.expected_repository_node_id
            or observed.protected_ref != self.expected_protected_ref
            or observed.observed_commit_oid != self.winning_commit_oid
            or observed.observed_head_digest != self.head.digest
            or observed.authenticated_readback.role != "authenticated_readback"
        ):
            raise ValueError("commit proof readback has a wrong repository/ref/commit/head")
        _require_registry_branch_ref(self.expected_protected_ref)
        if not (
            _time(self.head_signed_at_utc)
            <= _time(self.committed_at_utc)
            <= _time(observed.readback_at_utc)
            <= _time(self.verified_at_utc)
        ):
            raise ValueError("head signature/CAS/readback/verification order is reversed")
        if isinstance(self.predecessor, ReleaseInitialization):
            if (
                self.head.head_index != 0
                or self.predecessor.initialization_policy.role != "registry_initialization"
            ):
                raise ValueError("commit proof genesis lacks exact initialization basis")
            if self.predecessor.declared_initial_subject_digest != self.registry_descriptor_digest:
                raise ValueError("commit proof genesis binds the immutable registry descriptor")
        elif (
            self.predecessor.head.registry_descriptor_digest != self.registry_descriptor_digest
            or self.predecessor.head.digest == self.head.digest
            or self.predecessor.head.instance_id == self.head.instance_id
            or self.predecessor.head.tenant_id != self.head.tenant_id
            or self.predecessor.head.release_family_id != self.head.release_family_id
            or self.predecessor.head.scope_digest != self.head.scope_digest
            or self.head.head_index != self.predecessor.head.head_index + 1
            or self.predecessor.ancestry_proof.role != "ancestry_proof"
        ):
            raise ValueError("commit proof predecessor lineage differs")
        return self
