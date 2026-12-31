"""Prepare Sprint 4 preview manifests from exact distribution bytes.

The trusted authority adapter supplies verified claims. The caller handles
signatures and channel operations after preparation succeeds.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, TypeVar

from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    parse_sdist_filename,
    parse_wheel_filename,
)
from pydantic import TypeAdapter

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import inspect_v1_original_content, v1_root_digest
from agent_assure.schema.v1_base import V1Digest, require_utc_wire_time
from agent_assure.schema.v1_digest_graph import V1DigestGraph, V1DigestResolver
from agent_assure.schema.v1_release import (
    ChannelArtifactManifest,
    GitHubReleaseTarget,
    PreviewVersionSelection,
    PyPIReleaseTarget,
    ReleaseArtifact,
    ReleaseArtifactFile,
    ReleaseArtifactInventory,
    ReleaseCandidateBinding,
    ReleaseCandidateManifest,
    ReleaseExternalReference,
    ReleasePolicyBindings,
    ReleaseSchemaBinding,
    ReleaseSourceTicketClosure,
    ReleaseValidity,
    release_inventory_digest,
)

VERSION = "1.0.0a4"
PROJECT = "agent-assure"
REPOSITORY_NODE_ID = "R_kgDOTFjuOg"
SOURCE_TICKET_IDS = ("V1-EVID-01", "V1-TRUST-02", "V1-IO-01", "V1-NUM-02", "V1-STAT-01")
PUBLICATION_TICKET_ID = "V1-DIST-01"
RELEASE_TICKET_IDS = (*SOURCE_TICKET_IDS, PUBLICATION_TICKET_ID)
SCHEMA_CONSUMER = "V1-DIST-01/DIST-01A"
DIST_KINDS = frozenset(("wheel", "sdist"))
GITHUB_KINDS = DIST_KINDS | frozenset(
    ("capability_manifest", "dependency_lock", "provenance", "sbom", "signature_bundle")
)
_MANIFEST_CONTRACT = "channel-artifact-manifest/v1"
_CANDIDATE_CONTRACT = "release-candidate-manifest/v1"
_TRelease = TypeVar("_TRelease", bound=ReleaseArtifact)


class AlphaPreflightError(ValueError):
    """An exact preview preflight invariant failed."""


@dataclass(frozen=True)
class AlphaSelection:
    """Independent commitments supplied by the protected selection and trusted clock."""

    candidate: ReleaseCandidateBinding
    candidate_original_sha256: str
    source_tree_sha256: str
    scope_digest: str
    schema_receipt_digest: str
    schema_issuer_id: str
    release_plan_digest: str
    release_entry_digest: str
    github: GitHubReleaseTarget
    pypi: PyPIReleaseTarget
    verifier_policy_digest: str
    manifest_created_at_utc: str
    now: datetime


@dataclass(frozen=True)
class SchemaAcceptance:
    receipt_digest: str
    candidate: ReleaseCandidateBinding
    wheel_sha256: str
    sdist_sha256: str
    schemas: tuple[ReleaseSchemaBinding, ...]
    issuer_id: str
    issuer_role: str
    issuer_competence_scope: str
    consumer: str
    receipt_type: str
    disposition: str
    validity: ReleaseValidity


@dataclass(frozen=True)
class SourceClosure:
    row: ReleaseSourceTicketClosure
    source_tree_sha256: str


@dataclass(frozen=True)
class ReleaseEntryEvidence:
    release_plan: ReleaseExternalReference
    release_entry: ReleaseExternalReference
    candidate: ReleaseCandidateBinding
    source_tree_sha256: str
    ordered_ticket_ids: tuple[str, ...]
    closures: tuple[SourceClosure, ...]
    external_closure_digest: str


@dataclass(frozen=True)
class QualifiedDistribution:
    """Authenticated outputs of the selected qualification and supply-chain checks."""

    candidate: ReleaseCandidateBinding
    inventory: ReleaseArtifactInventory
    policies: ReleasePolicyBindings
    capability_source_tree_sha256: str
    sbom_distributions: tuple[ReleaseArtifactFile, ...]
    provenance_source_commit: str
    provenance_source_tree: str


@dataclass(frozen=True)
class PublicationApproval:
    authorization: ReleaseExternalReference
    candidate: ReleaseCandidateBinding
    github_manifest_digest: str
    pypi_manifest_digest: str
    publisher_target: PyPIReleaseTarget
    publisher_person_id: str
    validity: ReleaseValidity
    github_manifest_original_sha256: str | None = None
    pypi_manifest_original_sha256: str | None = None


class AlphaDraftAuthority(Protocol):
    """Verify current source and schema authority, signatures and claim provenance.

    Apply revocation, competence, exact signed payload and scope checks before
    returning each record. Release-entry verification includes auditor
    independence for every closure. Qualification verifies the hosted occurrence,
    lock/wheelhouse, SBOM, provenance and installed distribution evidence.
    """

    def qualification(self, selection: AlphaSelection) -> QualifiedDistribution: ...

    def schema_acceptances(self, selection: AlphaSelection) -> tuple[SchemaAcceptance, ...]: ...

    def release_entry(self, selection: AlphaSelection) -> ReleaseEntryEvidence: ...


class AlphaAuthority(AlphaDraftAuthority, Protocol):
    """Also verify the separate owner approval of the exact channel manifests."""

    def publication_approval(self, selection: AlphaSelection) -> PublicationApproval: ...


@dataclass(frozen=True)
class UnsignedChannelManifest:
    manifest: ChannelArtifactManifest
    original_bytes: bytes
    original_sha256: str


@dataclass(frozen=True)
class UnsignedAlphaManifestDraft:
    """Exact channel commitments for owner review, without publication authority."""

    github: UnsignedChannelManifest
    pypi: UnsignedChannelManifest


@dataclass(frozen=True)
class PreparedAlphaPublication:
    candidate: ReleaseCandidateBinding
    github: ChannelArtifactManifest
    pypi: ChannelArtifactManifest
    release_plan: ReleaseExternalReference
    release_entry: ReleaseExternalReference
    source_ticket_closure: tuple[ReleaseSourceTicketClosure, ...]
    source_ticket_closure_digest: str
    publisher_authorization: ReleaseExternalReference
    policies: ReleasePolicyBindings
    version_selection: PreviewVersionSelection
    publisher_person_id: str
    dependency_lock_digest: str
    platform_wheelhouse_digest: str
    publisher_validity: ReleaseValidity


@dataclass(frozen=True)
class _CheckedAlphaEvidence:
    candidate: ReleaseCandidateManifest
    distributions: tuple[ReleaseArtifactFile, ...]
    entry: ReleaseEntryEvidence
    closures: tuple[ReleaseSourceTicketClosure, ...]
    closure_digest: str


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise AlphaPreflightError(reason)


def _sha256(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _current(validity: ReleaseValidity, now: datetime) -> bool:
    return (
        datetime.fromisoformat(validity.issued_at_utc.replace("Z", "+00:00"))
        <= now
        < datetime.fromisoformat(validity.expires_at_utc.replace("Z", "+00:00"))
    )


def seal_release_root(model_type: type[_TRelease], payload: Mapping[str, object]) -> _TRelease:
    """Validate a constructed root and measure its canonical self-digest."""

    draft = model_type.model_validate({**payload, "self_digest": "sha256:" + "0" * 64})
    wire = draft.model_dump(mode="json")
    wire["self_digest"] = v1_root_digest(draft.contract_id, wire)
    return model_type.model_validate(wire)


def write_candidate_manifest(model: ReleaseCandidateManifest) -> bytes:
    """Serialize a release candidate manifest as canonical original bytes."""
    return canonical_bytes(model.model_dump(mode="json"))


def write_channel_manifest(model: ChannelArtifactManifest) -> bytes:
    """Serialize a channel manifest as canonical original bytes."""
    return canonical_bytes(model.model_dump(mode="json"))


def _inventory(entries: tuple[ReleaseArtifactFile, ...]) -> ReleaseArtifactInventory:
    return ReleaseArtifactInventory(
        entries=entries, count=len(entries), set_digest=release_inventory_digest(entries)
    )


def _check_distribution_names(entries: tuple[ReleaseArtifactFile, ...]) -> None:
    for row in entries:
        _require("/" not in row.path, "DISTRIBUTION_FILENAME_MISMATCH")
        try:
            if row.kind == "wheel":
                name, version, _, _ = parse_wheel_filename(row.path)
            else:
                name, version = parse_sdist_filename(row.path)
        except (InvalidWheelFilename, InvalidSdistFilename) as exc:
            raise AlphaPreflightError("DISTRIBUTION_FILENAME_MISMATCH") from exc
        _require(name == PROJECT and str(version) == VERSION, "DISTRIBUTION_FILENAME_MISMATCH")


def _manifest(
    selection: AlphaSelection,
    target: GitHubReleaseTarget | PyPIReleaseTarget,
    entries: tuple[ReleaseArtifactFile, ...],
    graph: V1DigestGraph,
) -> ChannelArtifactManifest:
    return seal_release_root(
        ChannelArtifactManifest,
        {
            "contract_id": _MANIFEST_CONTRACT,
            "artifact_kind": "channel-artifact-manifest",
            "schema_version": "1.0.0rc1",
            "instance_id": graph.subject.instance_id,
            "scope_digest": selection.scope_digest,
            "candidate": selection.candidate,
            "target": target,
            "expected_inventory": _inventory(entries),
            "manifest_created_at_utc": selection.manifest_created_at_utc,
            "verifier_policy_digest": selection.verifier_policy_digest,
            "signature_bundle_content_paths": (
                tuple(row.path for row in entries if row.kind != "signature_bundle")
                if target.channel == "github"
                else ()
            ),
            "digest_graph": graph,
        },
    )


def _check_selection(selection: AlphaSelection) -> None:
    _require(
        selection.now.tzinfo is not None and selection.now.utcoffset() is not None,
        "TRUSTED_PREFLIGHT_TIME_REQUIRED",
    )
    manifest_time = require_utc_wire_time(selection.manifest_created_at_utc)
    _require(
        datetime.fromisoformat(manifest_time.replace("Z", "+00:00")) <= selection.now,
        "CHANNEL_MANIFEST_FROM_FUTURE",
    )
    digest = TypeAdapter(V1Digest)
    for value in (
        selection.candidate_original_sha256,
        selection.source_tree_sha256,
        selection.scope_digest,
        selection.schema_receipt_digest,
        selection.release_plan_digest,
        selection.release_entry_digest,
        selection.verifier_policy_digest,
    ):
        digest.validate_python(value)
    _require(
        selection.candidate.subject.package_version == VERSION
        and selection.github.repository_node_id == REPOSITORY_NODE_ID
        and selection.github.tag == f"v{VERSION}"
        and selection.pypi.normalized_index_origin == "https://pypi.org"
        and selection.pypi.project == PROJECT
        and selection.pypi.exact_version == VERSION
        and selection.pypi.trusted_publisher_subject.repository_node_id == REPOSITORY_NODE_ID,
        "CHANNEL_TARGET_IDENTITY_INVALID",
    )


def _check_supply_chain(
    selection: AlphaSelection,
    candidate: ReleaseCandidateManifest,
    qualified: QualifiedDistribution,
    staged_bytes: Mapping[str, bytes],
) -> tuple[ReleaseArtifactFile, ...]:
    entries = candidate.staged_artifacts.entries
    _require(
        qualified.candidate == selection.candidate
        and qualified.inventory == candidate.staged_artifacts,
        "QUALIFIED_ARTIFACT_SUBJECT_MISMATCH",
    )
    _require(
        len(entries) == len(GITHUB_KINDS) and {row.kind for row in entries} == GITHUB_KINDS,
        "CANONICAL_ARTIFACT_SET_INVALID",
    )
    _require(set(staged_bytes) == {row.path for row in entries}, "STAGED_ARTIFACT_SET_MISMATCH")
    for row in entries:
        raw = staged_bytes[row.path]
        _require(
            type(raw) is bytes and len(raw) == row.size and _sha256(raw) == row.sha256,
            "STAGED_ARTIFACT_BYTES_MISMATCH",
        )
    by_kind = {row.kind: row.sha256 for row in entries}
    distributions = tuple(row for row in entries if row.kind in DIST_KINDS)
    _check_distribution_names(distributions)
    _require(
        qualified.capability_source_tree_sha256 == selection.source_tree_sha256
        and candidate.policies.capability_manifest_digest == by_kind["capability_manifest"]
        and qualified.policies.capability_manifest_digest == by_kind["capability_manifest"],
        "CAPABILITY_SOURCE_TREE_MISMATCH",
    )
    _require(
        qualified.sbom_distributions == distributions
        and candidate.policies.sbom_digest == by_kind["sbom"]
        and qualified.policies.sbom_digest == by_kind["sbom"],
        "SBOM_SUBJECT_MISMATCH",
    )
    _require(
        qualified.provenance_source_commit == selection.candidate.subject.source_commit
        and qualified.provenance_source_tree == selection.candidate.subject.source_tree
        and candidate.policies.build_provenance_digest == by_kind["provenance"]
        and qualified.policies.build_provenance_digest == by_kind["provenance"],
        "PROVENANCE_SOURCE_MISMATCH",
    )
    _require(
        candidate.policies.dependency_lock_digest == by_kind["dependency_lock"]
        and qualified.policies.dependency_lock_digest == by_kind["dependency_lock"]
        and qualified.policies.platform_wheelhouse_digest
        == candidate.policies.platform_wheelhouse_digest,
        "DEPENDENCY_LOCK_WHEELHOUSE_MISMATCH",
    )
    _require(qualified.policies == candidate.policies, "QUALIFICATION_POLICY_BINDINGS_MISMATCH")
    return distributions


def _check_schema_acceptance(
    selection: AlphaSelection,
    candidate: ReleaseCandidateManifest,
    distributions: tuple[ReleaseArtifactFile, ...],
    receipts: tuple[SchemaAcceptance, ...],
) -> None:
    _require(len(receipts) == 1, "EXACT_SCHEMA_ACCEPTANCE_REQUIRED")
    receipt = receipts[0]
    by_kind = {row.kind: row.sha256 for row in distributions}
    _require(
        receipt.receipt_digest == selection.schema_receipt_digest
        and receipt.issuer_id == selection.schema_issuer_id
        and receipt.issuer_role == "repository_maintainer"
        and receipt.issuer_competence_scope == "schema_compatibility"
        and receipt.consumer == SCHEMA_CONSUMER
        and receipt.receipt_type == "implementation_acceptance"
        and receipt.disposition == "accepted_for_development"
        and _current(receipt.validity, selection.now),
        "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
    )
    _require(
        receipt.candidate == selection.candidate
        and receipt.wheel_sha256 == by_kind["wheel"]
        and receipt.sdist_sha256 == by_kind["sdist"]
        and receipt.schemas == candidate.schemas,
        "SCHEMA_ACCEPTANCE_EXACT_SUBJECT_MISMATCH",
    )


def _check_source_closure(
    selection: AlphaSelection, entry: ReleaseEntryEvidence
) -> tuple[tuple[ReleaseSourceTicketClosure, ...], str]:
    _require(
        entry.candidate == selection.candidate
        and entry.source_tree_sha256 == selection.source_tree_sha256
        and entry.release_plan.role == "release_plan"
        and entry.release_plan.reference_digest == selection.release_plan_digest
        and entry.release_entry.role == "release_entry"
        and entry.release_entry.reference_digest == selection.release_entry_digest
        and entry.release_entry.scope_digest == selection.scope_digest
        and entry.release_entry.subject_digest == selection.candidate.candidate_manifest_digest,
        "RELEASE_ENTRY_BINDING_INVALID",
    )
    rows = tuple(closure.row for closure in entry.closures)
    _require(
        entry.ordered_ticket_ids == RELEASE_TICKET_IDS
        and tuple(row.ticket_id for row in rows) == SOURCE_TICKET_IDS,
        "SOURCE_TICKET_SET_INVALID",
    )
    _require(
        len({row.receipt_digest for row in rows}) == len(SOURCE_TICKET_IDS)
        and all(
            closure.source_tree_sha256 == selection.source_tree_sha256
            and row.source_commit == selection.candidate.subject.source_commit
            and row.source_tree == selection.candidate.subject.source_tree
            and row.accepted_status == "accepted"
            and row.receipt.role == "source_ticket_completion"
            and row.receipt.reference_digest == row.receipt_digest
            and row.receipt.scope_digest == selection.scope_digest
            and row.receipt.subject_digest == selection.candidate.candidate_manifest_digest
            for closure, row in zip(entry.closures, rows, strict=True)
        ),
        "SOURCE_COMPLETION_RECEIPT_INVALID",
    )
    projection = [
        {"ticket_id": row.ticket_id, "receipt_digest": row.receipt_digest} for row in rows
    ]
    # External roadmap and runtime digest profiles intentionally have distinct shapes.
    external = _sha256(
        canonical_bytes(
            {
                "domain": "agent-assure/source-ticket-closure/v1",
                "payload": {
                    "source_ticket_ids": list(SOURCE_TICKET_IDS),
                    "completion_receipt_rows": projection,
                },
            }
        )
    )
    _require(external == entry.external_closure_digest, "SOURCE_CLOSURE_PROJECTION_MISMATCH")
    return rows, _sha256(b"agent-assure:source-ticket-closure/v1\x00" + canonical_bytes(projection))


def _check_alpha_evidence(
    selection: AlphaSelection,
    candidate_original: bytes,
    staged_bytes: Mapping[str, bytes],
    *,
    authority: AlphaDraftAuthority,
    resolver: V1DigestResolver,
) -> _CheckedAlphaEvidence:
    _check_selection(selection)
    original = inspect_v1_original_content(
        candidate_original,
        expected_contract_id=_CANDIDATE_CONTRACT,
        expected_original_sha256=selection.candidate_original_sha256,
        expected_projection_digest=selection.candidate.candidate_manifest_digest,
    )
    candidate = ReleaseCandidateManifest.model_validate_json(original.canonical_original_bytes)
    _require(
        candidate.candidate == selection.candidate.subject
        and candidate.scope_digest == selection.scope_digest,
        "CANDIDATE_SUBJECT_MISMATCH",
    )
    candidate.digest_graph.require_resolved(resolver)
    distributions = _check_supply_chain(
        selection, candidate, authority.qualification(selection), staged_bytes
    )
    _check_schema_acceptance(
        selection, candidate, distributions, authority.schema_acceptances(selection)
    )
    entry = authority.release_entry(selection)
    rows, closure_digest = _check_source_closure(selection, entry)
    return _CheckedAlphaEvidence(candidate, distributions, entry, rows, closure_digest)


def _channel_manifests(
    selection: AlphaSelection,
    checked: _CheckedAlphaEvidence,
    github_graph: V1DigestGraph,
    pypi_graph: V1DigestGraph,
) -> tuple[ChannelArtifactManifest, ChannelArtifactManifest]:
    return (
        _manifest(
            selection, selection.github, checked.candidate.staged_artifacts.entries, github_graph
        ),
        _manifest(selection, selection.pypi, checked.distributions, pypi_graph),
    )


def _measure_unsigned_manifest(
    manifest: ChannelArtifactManifest, resolver: V1DigestResolver
) -> UnsignedChannelManifest:
    manifest.digest_graph.require_resolved(resolver)
    raw = write_channel_manifest(manifest)
    return UnsignedChannelManifest(manifest, raw, _sha256(raw))


def prepare_unsigned_alpha_manifests(
    selection: AlphaSelection,
    candidate_original: bytes,
    staged_bytes: Mapping[str, bytes],
    *,
    authority: AlphaDraftAuthority,
    resolver: V1DigestResolver,
    github_graph: V1DigestGraph,
    pypi_graph: V1DigestGraph,
) -> UnsignedAlphaManifestDraft:
    """Measure both exact target drafts for the owner's separate approval."""

    checked = _check_alpha_evidence(
        selection, candidate_original, staged_bytes, authority=authority, resolver=resolver
    )
    github, pypi = _channel_manifests(selection, checked, github_graph, pypi_graph)
    return UnsignedAlphaManifestDraft(
        _measure_unsigned_manifest(github, resolver), _measure_unsigned_manifest(pypi, resolver)
    )


def prepare_alpha_publication(
    selection: AlphaSelection,
    candidate_original: bytes,
    staged_bytes: Mapping[str, bytes],
    *,
    authority: AlphaAuthority,
    resolver: V1DigestResolver,
    github_graph: V1DigestGraph,
    pypi_graph: V1DigestGraph,
) -> PreparedAlphaPublication:
    """Check exact scoped evidence and prepare both approved channel manifests."""

    checked = _check_alpha_evidence(
        selection, candidate_original, staged_bytes, authority=authority, resolver=resolver
    )
    approval = authority.publication_approval(selection)
    _require(
        approval.candidate == selection.candidate
        and approval.publisher_target == selection.pypi
        and bool(approval.publisher_person_id)
        and approval.authorization.role == "publisher_authorization"
        and approval.authorization.scope_digest == selection.scope_digest
        and approval.authorization.subject_digest == selection.candidate.candidate_manifest_digest
        and _current(approval.validity, selection.now),
        "PUBLISHER_AUTHORIZATION_MISMATCH",
    )
    github, pypi = _channel_manifests(selection, checked, github_graph, pypi_graph)
    _require(
        approval.github_manifest_digest == github.self_digest
        and approval.pypi_manifest_digest == pypi.self_digest,
        "CHANNEL_MANIFEST_BINDING_INVALID",
    )
    github.digest_graph.require_resolved(resolver)
    pypi.digest_graph.require_resolved(resolver)
    for manifest, original_sha256 in (
        (github, approval.github_manifest_original_sha256),
        (pypi, approval.pypi_manifest_original_sha256),
    ):
        _require(original_sha256 is not None, "CHANNEL_MANIFEST_ORIGINAL_APPROVAL_REQUIRED")
        _require(
            _sha256(write_channel_manifest(manifest)) == original_sha256,
            "CHANNEL_MANIFEST_ORIGINAL_BINDING_INVALID",
        )
    return PreparedAlphaPublication(
        candidate=selection.candidate,
        github=github,
        pypi=pypi,
        release_plan=checked.entry.release_plan,
        release_entry=checked.entry.release_entry,
        source_ticket_closure=checked.closures,
        source_ticket_closure_digest=checked.closure_digest,
        publisher_authorization=approval.authorization,
        policies=checked.candidate.policies,
        version_selection=PreviewVersionSelection(
            selection="exact_pin",
            project=PROJECT,
            package_version=VERSION,
            exact_requirement=f"{PROJECT}=={VERSION}",
            opt_in_policy_digest=None,
        ),
        publisher_person_id=approval.publisher_person_id,
        dependency_lock_digest=checked.candidate.policies.dependency_lock_digest,
        platform_wheelhouse_digest=checked.candidate.policies.platform_wheelhouse_digest,
        publisher_validity=approval.validity,
    )
