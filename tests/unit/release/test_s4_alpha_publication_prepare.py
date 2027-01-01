"""Synthetic, independently projected inputs for the isolated S4 preview."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

import pytest

from agent_assure.alpha_publication_prepare import (
    PROJECT,
    PUBLICATION_TICKET_ID,
    RELEASE_TICKET_IDS,
    REPOSITORY_NODE_ID,
    SCHEMA_CONSUMER,
    SOURCE_TICKET_IDS,
    VERSION,
    AlphaPreflightError,
    AlphaSelection,
    PreparedAlphaPublication,
    PublicationApproval,
    QualifiedDistribution,
    ReleaseEntryEvidence,
    SchemaAcceptance,
    SourceClosure,
    UnsignedAlphaManifestDraft,
    prepare_alpha_publication,
    prepare_unsigned_alpha_manifests,
    write_candidate_manifest,
    write_channel_manifest,
)
from agent_assure.schema.v1_base import V1_SCHEMA_CONTRACT_IDS
from agent_assure.schema.v1_digest_graph import (
    V1DigestGraph,
    V1DigestNode,
    V1DigestSubject,
    V1HistoricalDependency,
)
from agent_assure.schema.v1_release import (
    GitHubReleaseTarget,
    PyPIReleaseTarget,
    ReleaseArtifactInventory,
    ReleaseCandidateBinding,
    ReleaseCandidateManifest,
    ReleaseExternalReference,
    ReleasePolicyBindings,
    ReleaseSourceTicketClosure,
    ReleaseValidity,
)

_MANIFEST = "channel-artifact-manifest/v1"
_CANDIDATE = "release-candidate-manifest/v1"


def fixture_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _json(value: object) -> bytes:
    # Fixture bodies use only ASCII text and small JSON integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _projection(domain: str, value: object) -> str:
    return fixture_digest(domain.encode("ascii") + b"\0" + _json(value))


def _inventory(rows: list[dict[str, object]]) -> dict[str, object]:
    return {
        "entries": rows,
        "count": len(rows),
        "set_digest": _projection("agent-assure:channel-artifact-inventory/v1", rows),
    }


def _external(role: str, subject: str, scope: str, person: str) -> ReleaseExternalReference:
    return ReleaseExternalReference.model_validate(
        {
            "role": role,
            "reference_contract_id": f"{role}/v1",
            "reference_digest": fixture_digest(f"{person}:{role}".encode()),
            "subject_digest": subject,
            "scope_digest": scope,
            "authority": {
                "person_id": person,
                "key_id": f"{person}-key",
                "role": role,
                "competence_scope": "s4-preview",
                "scope_digest": scope,
                "trust_snapshot_digest": fixture_digest(b"synthetic trust"),
                "authority_receipt_digest": fixture_digest(f"{person}:authority".encode()),
                "signature_envelope_digest": fixture_digest(f"{person}:signature".encode()),
            },
        }
    )


def _graph(contract: str, instance: str, scope: str) -> V1DigestGraph:
    reference = {
        "kind": "external",
        "dependency_kind": "schema",
        "instance_id": contract,
        "digest": fixture_digest(contract.encode("ascii")),
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }
    edge = {"kind": "external", "target": reference, "binding_role": "schema"}
    return V1DigestGraph.model_validate(
        {
            "subject": {
                "contract_id": contract,
                "instance_id": instance,
                "scope_digest": scope,
                "lineage_positions": [],
                "dependencies": [edge],
            },
            "nodes": [
                {
                    "reference": reference,
                    "scope_digest": None,
                    "lineage_positions": [],
                    "dependencies": [],
                }
            ],
            "edges": [{"source": {"kind": "subject"}, "dependency": edge}],
        }
    )


class _SyntheticResolver:
    def __init__(self, *graphs: V1DigestGraph) -> None:
        self._subjects = tuple(graph.subject for graph in graphs)
        self._nodes = tuple(node for graph in graphs for node in graph.nodes)

    def verify_subject(self, subject: V1DigestSubject) -> None:
        if subject not in self._subjects:
            raise ValueError("fixture subject was not selected")

    def verify_node(self, node: V1DigestNode) -> None:
        if node not in self._nodes:
            raise ValueError("fixture node was not resolved")

    def verify_historical(
        self,
        source: V1DigestSubject | V1DigestNode,
        target: V1DigestNode,
        ancestry_proof: V1DigestNode,
        binding: V1HistoricalDependency,
    ) -> None:
        raise ValueError("fixture declares no historical dependencies")


@dataclass(frozen=True)
class _SyntheticDraftAuthority:
    qualified: QualifiedDistribution
    schemas: tuple[SchemaAcceptance, ...]
    entry: ReleaseEntryEvidence

    def qualification(self, selection: AlphaSelection) -> QualifiedDistribution:
        return self.qualified

    def schema_acceptances(self, selection: AlphaSelection) -> tuple[SchemaAcceptance, ...]:
        return self.schemas

    def release_entry(self, selection: AlphaSelection) -> ReleaseEntryEvidence:
        return self.entry


@dataclass(frozen=True)
class _SyntheticAuthority(_SyntheticDraftAuthority):
    approval: PublicationApproval

    def publication_approval(self, selection: AlphaSelection) -> PublicationApproval:
        return self.approval


@dataclass(frozen=True)
class AlphaFixture:
    selection: AlphaSelection
    content: dict[str, bytes]
    candidate_original: bytes
    authority: _SyntheticAuthority
    resolver: _SyntheticResolver
    github_graph: V1DigestGraph
    pypi_graph: V1DigestGraph

    @property
    def draft(self) -> UnsignedAlphaManifestDraft:
        return prepare_unsigned_alpha_manifests(
            self.selection,
            self.candidate_original,
            self.content,
            authority=_SyntheticDraftAuthority(
                self.authority.qualified, self.authority.schemas, self.authority.entry
            ),
            resolver=self.resolver,
            github_graph=self.github_graph,
            pypi_graph=self.pypi_graph,
        )

    @property
    def prepared(self) -> PreparedAlphaPublication:
        return prepare_alpha_publication(
            self.selection,
            self.candidate_original,
            self.content,
            authority=self.authority,
            resolver=self.resolver,
            github_graph=self.github_graph,
            pypi_graph=self.pypi_graph,
        )


def _expected_manifest(
    selection: AlphaSelection,
    target: GitHubReleaseTarget | PyPIReleaseTarget,
    rows: list[dict[str, object]],
    graph: V1DigestGraph,
) -> tuple[str, str]:
    wire = {
        "contract_id": _MANIFEST,
        "artifact_kind": "channel-artifact-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": graph.subject.instance_id,
        "scope_digest": selection.scope_digest,
        "candidate": selection.candidate.model_dump(mode="json"),
        "target": target.model_dump(mode="json"),
        "expected_inventory": _inventory(rows),
        "manifest_created_at_utc": selection.manifest_created_at_utc,
        "verifier_policy_digest": selection.verifier_policy_digest,
        "signature_bundle_content_paths": (
            [row["path"] for row in rows if row["kind"] != "signature_bundle"]
            if target.channel == "github"
            else []
        ),
        "digest_graph": graph.model_dump(mode="json"),
    }
    projection_digest = _projection(f"agent-assure:{_MANIFEST}", wire)
    original_sha256 = fixture_digest(_json({**wire, "self_digest": projection_digest}))
    return projection_digest, original_sha256


def make_alpha_fixture(
    *,
    schema_graph_for: Callable[[str, str, str], V1DigestGraph] = _graph,
    channel_graph_for: Callable[[V1DigestGraph, ReleaseCandidateManifest], V1DigestGraph]
    | None = None,
) -> AlphaFixture:
    scope = fixture_digest(b"alpha fixture scope")
    tree_sha256 = fixture_digest(b"alpha fixture source tree")
    kinds = {
        f"agent_assure-{VERSION}-py3-none-any.whl": "wheel",
        f"agent_assure-{VERSION}.tar.gz": "sdist",
        "capabilities.json": "capability_manifest",
        "requirements.lock": "dependency_lock",
        "provenance.json": "provenance",
        "sbom.json": "sbom",
        "signatures.json": "signature_bundle",
    }
    content = {path: f"fixture payload for {kind}".encode("ascii") for path, kind in kinds.items()}
    rows: list[dict[str, object]] = [
        {
            "path": path,
            "kind": kinds[path],
            "size": len(content[path]),
            "sha256": fixture_digest(content[path]),
        }
        for path in sorted(content)
    ]
    row_hashes = {row["kind"]: row["sha256"] for row in rows}
    dist_rows = [row for row in rows if row["kind"] in ("wheel", "sdist")]
    candidate_graph = schema_graph_for(_CANDIDATE, "candidate-manifest", scope)
    policy = {
        **{key: fixture_digest(key.encode("ascii")) for key in ReleasePolicyBindings.model_fields},
        "capability_manifest_digest": row_hashes["capability_manifest"],
        "dependency_lock_digest": row_hashes["dependency_lock"],
        "build_provenance_digest": row_hashes["provenance"],
        "sbom_digest": row_hashes["sbom"],
    }
    candidate_wire = {
        "contract_id": _CANDIDATE,
        "artifact_kind": "release-candidate-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": candidate_graph.subject.instance_id,
        "scope_digest": scope,
        "digest_graph": candidate_graph.model_dump(mode="json"),
        "candidate": {
            "candidate_id": "s4-preview-fixture",
            "package_version": VERSION,
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "tenant_id": "synthetic",
            "release_family_id": "stable-1.0",
        },
        "working_tree_clean": True,
        "build_recipe_digest": fixture_digest(b"recipe"),
        "build_toolchain_digest": fixture_digest(b"toolchain"),
        "build_environment_digest": fixture_digest(b"build environment"),
        "staged_artifacts": _inventory(rows),
        "policies": policy,
        "schemas": [
            {
                "contract_id": contract,
                "resource_digest": fixture_digest(f"{contract}:schema".encode("ascii")),
                "projection_digest": fixture_digest(f"{contract}:projection".encode("ascii")),
                "compatibility_matrix_digest": policy["schema_matrix_digest"],
            }
            for contract in V1_SCHEMA_CONTRACT_IDS
        ],
        "optional_profiles": [],
        "ordered_promotion_intents": [],
        "input_attestations": [],
    }
    digest = _projection(f"agent-assure:{_CANDIDATE}", candidate_wire)
    original = _json({**candidate_wire, "self_digest": digest})
    candidate = ReleaseCandidateManifest.model_validate_json(original)
    github_graph = schema_graph_for(_MANIFEST, "github-manifest", scope)
    pypi_graph = schema_graph_for(_MANIFEST, "pypi-manifest", scope)
    if channel_graph_for is not None:
        github_graph = channel_graph_for(github_graph, candidate)
        pypi_graph = channel_graph_for(pypi_graph, candidate)
    binding = ReleaseCandidateBinding(candidate_manifest_digest=digest, subject=candidate.candidate)
    plan = _external("release_plan", fixture_digest(b"verified roadmap"), scope, "plan-authority")
    entry_ref = _external("release_entry", digest, scope, "plan-authority")
    closures = []
    for ticket in SOURCE_TICKET_IDS:
        receipt = _external("source_ticket_completion", digest, scope, f"{ticket}-reviewer")
        row = ReleaseSourceTicketClosure(
            ticket_id=ticket,
            receipt_digest=receipt.reference_digest,
            receipt=receipt,
            source_commit=binding.subject.source_commit,
            source_tree=binding.subject.source_tree,
            accepted_status="accepted",
        )
        closures.append(SourceClosure(row=row, source_tree_sha256=tree_sha256))
    closure_projection = {
        "domain": "agent-assure/source-ticket-closure/v1",
        "payload": {
            "source_ticket_ids": SOURCE_TICKET_IDS,
            "completion_receipt_rows": [
                {"ticket_id": closure.row.ticket_id, "receipt_digest": closure.row.receipt_digest}
                for closure in closures
            ],
        },
    }
    github = GitHubReleaseTarget(
        channel="github",
        discovery_policy_digest=fixture_digest(b"github discovery"),
        repository_node_id=REPOSITORY_NODE_ID,
        tag=f"v{VERSION}",
        release_identity="s4-preview-fixture-prerelease",
    )
    pypi = PyPIReleaseTarget.model_validate(
        {
            "channel": "pypi",
            "discovery_policy_digest": fixture_digest(b"pypi discovery"),
            "normalized_index_origin": "https://pypi.org",
            "project": PROJECT,
            "exact_version": VERSION,
            "trusted_publisher_subject": {
                "repository_node_id": REPOSITORY_NODE_ID,
                "workflow_path": ".github/workflows/fixture-preview.yml",
                "environment_identity": "fixture-pypi-preview",
                "oidc_subject": "s4-preview-fixture-oidc",
            },
        }
    )
    validity = ReleaseValidity(
        issued_at_utc="2026-11-10T10:00:00Z", expires_at_utc="2026-11-10T15:00:00Z"
    )
    schema = SchemaAcceptance(
        receipt_digest=fixture_digest(b"schema acceptance"),
        candidate=binding,
        wheel_sha256=str(row_hashes["wheel"]),
        sdist_sha256=str(row_hashes["sdist"]),
        schemas=candidate.schemas,
        issuer_id="schema-maintainer",
        issuer_role="repository_maintainer",
        issuer_competence_scope="schema_compatibility",
        consumer=SCHEMA_CONSUMER,
        receipt_type="implementation_acceptance",
        disposition="accepted_for_development",
        validity=validity,
    )
    selection = AlphaSelection(
        candidate=binding,
        candidate_original_sha256=fixture_digest(original),
        source_tree_sha256=tree_sha256,
        scope_digest=scope,
        schema_receipt_digest=schema.receipt_digest,
        schema_issuer_id=schema.issuer_id,
        release_plan_digest=plan.reference_digest,
        release_entry_digest=entry_ref.reference_digest,
        github=github,
        pypi=pypi,
        verifier_policy_digest=fixture_digest(b"verifier policy"),
        manifest_created_at_utc="2026-11-10T11:00:00Z",
        now=datetime(2026, 11, 10, 11, tzinfo=UTC),
    )
    qualified = QualifiedDistribution(
        candidate=binding,
        inventory=candidate.staged_artifacts,
        policies=candidate.policies,
        capability_source_tree_sha256=tree_sha256,
        sbom_distributions=ReleaseArtifactInventory.model_validate(_inventory(dist_rows)).entries,
        provenance_source_commit=binding.subject.source_commit,
        provenance_source_tree=binding.subject.source_tree,
    )
    github_projection, github_original = _expected_manifest(selection, github, rows, github_graph)
    pypi_projection, pypi_original = _expected_manifest(selection, pypi, dist_rows, pypi_graph)
    authority = _SyntheticAuthority(
        qualified,
        (schema,),
        ReleaseEntryEvidence(
            plan,
            entry_ref,
            binding,
            tree_sha256,
            RELEASE_TICKET_IDS,
            tuple(closures),
            fixture_digest(_json(closure_projection)),
        ),
        PublicationApproval(
            authorization=_external("publisher_authorization", digest, scope, "publication-owner"),
            candidate=binding,
            github_manifest_digest=github_projection,
            pypi_manifest_digest=pypi_projection,
            publisher_target=pypi,
            publisher_person_id="publisher",
            validity=validity,
            github_manifest_original_sha256=github_original,
            pypi_manifest_original_sha256=pypi_original,
        ),
    )
    return AlphaFixture(
        selection,
        content,
        original,
        authority,
        _SyntheticResolver(candidate_graph, github_graph, pypi_graph),
        github_graph,
        pypi_graph,
    )


def test_preflight_assembles_exact_alpha_manifests() -> None:
    fixture = make_alpha_fixture()
    result = fixture.prepared
    assert result.candidate == fixture.selection.candidate
    assert result.github.self_digest == fixture.authority.approval.github_manifest_digest
    assert result.pypi.self_digest == fixture.authority.approval.pypi_manifest_digest
    assert result.pypi.expected_inventory.entries == fixture.authority.qualified.sbom_distributions
    assert result.github.expected_inventory.entries == fixture.authority.qualified.inventory.entries
    assert all(path != "signatures.json" for path in result.github.signature_bundle_content_paths)
    assert result.pypi.signature_bundle_content_paths == ()
    assert tuple(row.ticket_id for row in result.source_ticket_closure) == SOURCE_TICKET_IDS
    rows = [
        {"ticket_id": row.ticket_id, "receipt_digest": row.receipt_digest}
        for row in result.source_ticket_closure
    ]
    assert result.source_ticket_closure_digest == _projection(
        "agent-assure:source-ticket-closure/v1", rows
    )
    assert result.source_ticket_closure_digest != fixture.authority.entry.external_closure_digest
    assert result.version_selection.exact_requirement == "agent-assure==1.0.0a4"


def test_unsigned_draft_measures_the_approved_manifest_bytes_without_publisher_access() -> None:
    fixture = make_alpha_fixture()
    draft = fixture.draft
    approved = fixture.prepared
    for measured, manifest in ((draft.github, approved.github), (draft.pypi, approved.pypi)):
        assert measured.manifest == manifest
        assert measured.original_bytes == _json(manifest.model_dump(mode="json"))
        assert measured.original_sha256 == fixture_digest(measured.original_bytes)
    later = replace(fixture.selection, now=datetime(2026, 11, 10, 12, tzinfo=UTC))
    assert replace(fixture, selection=later).draft == draft


def test_unsigned_draft_cannot_substitute_for_a_different_approval() -> None:
    fixture = make_alpha_fixture()
    approval = replace(
        fixture.authority.approval, github_manifest_digest=fixture_digest(b"another manifest")
    )
    changed = replace(fixture, authority=replace(fixture.authority, approval=approval))
    assert changed.draft == fixture.draft
    with pytest.raises(AlphaPreflightError, match="CHANNEL_MANIFEST_BINDING_INVALID"):
        _ = changed.prepared


def test_writers_reproduce_independently_measured_originals() -> None:
    fixture = make_alpha_fixture()
    candidate = ReleaseCandidateManifest.model_validate_json(fixture.candidate_original)
    assert write_candidate_manifest(candidate) == fixture.candidate_original

    draft = fixture.draft
    approved = fixture.prepared
    assert write_channel_manifest(approved.github) == draft.github.original_bytes
    assert write_channel_manifest(approved.pypi) == draft.pypi.original_bytes
    approval = fixture.authority.approval
    assert draft.github.original_sha256 == approval.github_manifest_original_sha256
    assert draft.pypi.original_sha256 == approval.pypi_manifest_original_sha256


@pytest.mark.parametrize("channel", ["github", "pypi"])
def test_preflight_rejects_changed_original_despite_matching_projection(channel: str) -> None:
    fixture = make_alpha_fixture()
    draft = fixture.draft
    # Trailing whitespace changes the original bytes but preserves the JSON projection.
    measured = draft.github if channel == "github" else draft.pypi
    changed_digest = fixture_digest(measured.original_bytes + b"\n")
    originals = {
        "github_manifest_original_sha256": draft.github.original_sha256,
        "pypi_manifest_original_sha256": draft.pypi.original_sha256,
    }
    originals[f"{channel}_manifest_original_sha256"] = changed_digest
    approval = replace(fixture.authority.approval, **originals)
    changed = replace(fixture, authority=replace(fixture.authority, approval=approval))
    with pytest.raises(AlphaPreflightError, match="CHANNEL_MANIFEST_ORIGINAL_BINDING_INVALID"):
        _ = changed.prepared


@pytest.mark.parametrize("github_only", [False, True])
def test_preflight_requires_both_original_approval_digests(github_only: bool) -> None:
    fixture = make_alpha_fixture()
    approval = replace(
        fixture.authority.approval,
        github_manifest_original_sha256=(
            fixture.authority.approval.github_manifest_original_sha256 if github_only else None
        ),
        pypi_manifest_original_sha256=None,
    )
    fixture = replace(fixture, authority=replace(fixture.authority, approval=approval))
    with pytest.raises(AlphaPreflightError, match="CHANNEL_MANIFEST_ORIGINAL_APPROVAL_REQUIRED"):
        _ = fixture.prepared


def test_unsigned_draft_holds_without_exact_schema_acceptance() -> None:
    fixture = make_alpha_fixture()
    changed = replace(fixture, authority=replace(fixture.authority, schemas=()))
    with pytest.raises(AlphaPreflightError, match="EXACT_SCHEMA_ACCEPTANCE_REQUIRED"):
        _ = changed.draft


def test_unsigned_draft_holds_unresolved_channel_graph() -> None:
    fixture = make_alpha_fixture()
    alternative = _graph(_MANIFEST, "different-manifest", fixture.selection.scope_digest)
    with pytest.raises(ValueError, match="fixture subject was not selected"):
        _ = replace(fixture, github_graph=alternative).draft


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda receipt: replace(receipt, issuer_role="build_engineer"),
            "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
        ),
        (
            lambda receipt: replace(receipt, issuer_competence_scope="workflow_administration"),
            "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
        ),
        (
            lambda receipt: replace(receipt, consumer="V1-DIST-01/production-publish"),
            "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
        ),
        (
            lambda receipt: replace(receipt, disposition="revoked"),
            "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
        ),
        (
            lambda receipt: replace(receipt, wheel_sha256=fixture_digest(b"other wheel")),
            "SCHEMA_ACCEPTANCE_EXACT_SUBJECT_MISMATCH",
        ),
        (
            lambda receipt: replace(receipt, sdist_sha256=fixture_digest(b"other sdist")),
            "SCHEMA_ACCEPTANCE_EXACT_SUBJECT_MISMATCH",
        ),
        (lambda receipt: replace(receipt, schemas=()), "SCHEMA_ACCEPTANCE_EXACT_SUBJECT_MISMATCH"),
        (
            lambda receipt: replace(
                receipt,
                validity=ReleaseValidity(
                    issued_at_utc="2026-11-10T10:00:00Z",
                    expires_at_utc="2026-11-10T11:00:00Z",
                ),
            ),
            "SCHEMA_ACCEPTANCE_AUTHORITY_OR_SCOPE_MISMATCH",
        ),
    ],
)
def test_preflight_requires_exact_schema_acceptance(
    change: Callable[[SchemaAcceptance], SchemaAcceptance], reason: str
) -> None:
    fixture = make_alpha_fixture()
    schema = change(fixture.authority.schemas[0])
    with pytest.raises(AlphaPreflightError, match=reason):
        _ = replace(fixture, authority=replace(fixture.authority, schemas=(schema,))).prepared


@pytest.mark.parametrize("count", [0, 2])
def test_preflight_requires_single_schema_acceptance(count: int) -> None:
    fixture = make_alpha_fixture()
    with pytest.raises(AlphaPreflightError, match="EXACT_SCHEMA_ACCEPTANCE_REQUIRED"):
        _ = replace(
            fixture, authority=replace(fixture.authority, schemas=fixture.authority.schemas * count)
        ).prepared


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("entry-tree", "RELEASE_ENTRY_BINDING_INVALID"),
        ("entry-ref", "RELEASE_ENTRY_BINDING_INVALID"),
        ("proper-subset", "SOURCE_TICKET_SET_INVALID"),
        ("empty", "SOURCE_TICKET_SET_INVALID"),
        ("another-entry", "SOURCE_TICKET_SET_INVALID"),
        ("reordered", "SOURCE_TICKET_SET_INVALID"),
        ("receipt-subject", "SOURCE_COMPLETION_RECEIPT_INVALID"),
        ("receipt-tree", "SOURCE_COMPLETION_RECEIPT_INVALID"),
        ("duplicate-receipt", "SOURCE_COMPLETION_RECEIPT_INVALID"),
        ("coordinated-closure", "SOURCE_CLOSURE_PROJECTION_MISMATCH"),
    ],
)
def test_preflight_holds_invalid_source_and_closures(source: str, reason: str) -> None:
    fixture = make_alpha_fixture()
    entry = fixture.authority.entry
    first, second, *tail = entry.closures
    if source == "entry-tree":
        entry = replace(entry, source_tree_sha256=fixture_digest(b"different tree"))
    elif source == "entry-ref":
        reference = entry.release_entry.model_copy(
            update={"reference_digest": fixture_digest(b"other entry")}
        )
        entry = replace(entry, release_entry=reference)
    elif source == "proper-subset":
        entry = replace(entry, closures=(second, *tail))
    elif source == "empty":
        entry = replace(entry, closures=(), ordered_ticket_ids=(PUBLICATION_TICKET_ID,))
    elif source == "another-entry":
        entry = replace(entry, ordered_ticket_ids=(*RELEASE_TICKET_IDS[:-1], "V1-DIST-99"))
    elif source == "reordered":
        entry = replace(entry, closures=(second, first, *tail))
    elif source == "receipt-subject":
        receipt = first.row.receipt.model_copy(
            update={"subject_digest": fixture_digest(b"wrong candidate")}
        )
        row = first.row.model_copy(update={"receipt": receipt})
        entry = replace(entry, closures=(replace(first, row=row), second, *tail))
    elif source == "receipt-tree":
        changed = replace(first, source_tree_sha256=fixture_digest(b"wrong external tree"))
        entry = replace(entry, closures=(changed, second, *tail))
    elif source == "duplicate-receipt":
        row = second.row.model_copy(
            update={"receipt": first.row.receipt, "receipt_digest": first.row.receipt_digest}
        )
        entry = replace(entry, closures=(first, replace(second, row=row), *tail))
    else:
        replacement = fixture_digest(b"coordinated closure roster")
        entry = replace(entry, external_closure_digest=replacement)
    with pytest.raises(AlphaPreflightError, match=reason):
        _ = replace(fixture, authority=replace(fixture.authority, entry=entry)).prepared


@pytest.mark.parametrize(
    ("field", "reason"),
    [
        ("github-target", "CHANNEL_TARGET_IDENTITY_INVALID"),
        ("bytes", "STAGED_ARTIFACT_BYTES_MISMATCH"),
        ("inventory", "STAGED_ARTIFACT_SET_MISMATCH"),
        ("capability", "CAPABILITY_SOURCE_TREE_MISMATCH"),
        ("sbom", "SBOM_SUBJECT_MISMATCH"),
        ("provenance", "PROVENANCE_SOURCE_MISMATCH"),
        ("wheelhouse", "DEPENDENCY_LOCK_WHEELHOUSE_MISMATCH"),
        ("publisher", "PUBLISHER_AUTHORIZATION_MISMATCH"),
        ("manifest", "CHANNEL_MANIFEST_BINDING_INVALID"),
    ],
)
def test_preflight_holds_manifest_and_supply_chain_mismatch(field: str, reason: str) -> None:
    fixture = make_alpha_fixture()
    authority = fixture.authority
    qualified = authority.qualified
    approval = authority.approval
    other = fixture_digest(b"coordinated other bytes")
    if field == "github-target":
        github = fixture.selection.github.model_copy(update={"tag": "v1.0.0a5"})
        fixture = replace(fixture, selection=replace(fixture.selection, github=github))
    elif field == "bytes":
        fixture.content["capabilities.json"] = b"substituted capability manifest"
    elif field == "inventory":
        fixture.content["Capabilities.json"] = fixture.content["capabilities.json"]
    elif field == "capability":
        qualified = replace(qualified, capability_source_tree_sha256=other)
    elif field == "sbom":
        qualified = replace(qualified, sbom_distributions=())
    elif field == "provenance":
        qualified = replace(qualified, provenance_source_commit="e" * 40)
    elif field == "wheelhouse":
        policies = qualified.policies.model_copy(update={"platform_wheelhouse_digest": other})
        qualified = replace(qualified, policies=policies)
    elif field == "publisher":
        altered_publisher = approval.publisher_target.trusted_publisher_subject.model_copy(
            update={"environment_identity": "another-environment"}
        )
        approval = replace(
            approval,
            publisher_target=approval.publisher_target.model_copy(
                update={"trusted_publisher_subject": altered_publisher}
            ),
        )
    else:
        approval = replace(approval, pypi_manifest_digest=other)
    with pytest.raises(AlphaPreflightError, match=reason):
        _ = replace(
            fixture, authority=replace(authority, qualified=qualified, approval=approval)
        ).prepared


def test_preflight_uses_independent_original_commitments() -> None:
    fixture = make_alpha_fixture()
    with pytest.raises(ValueError, match="raw bytes differ"):
        _ = replace(fixture, candidate_original=fixture.candidate_original + b"\n").prepared


def test_preflight_holds_without_verified_graph() -> None:
    fixture = make_alpha_fixture()
    with pytest.raises(ValueError, match="fixture subject was not selected"):
        _ = replace(fixture, resolver=_SyntheticResolver()).prepared
