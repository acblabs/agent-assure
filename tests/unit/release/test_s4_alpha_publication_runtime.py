"""Run the installed orchestration interfaces with synthetic channel authorities."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import pytest

from agent_assure.alpha_publication_authority import WriterCapture
from agent_assure.alpha_publication_runtime import PreparationInputs, draft, prepare, read_back
from agent_assure.alpha_publication_verify import InstallObservation, RemoteFile
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import V1ClosedValue
from agent_assure.schema.v1_digest_graph import (
    V1ContractReference,
    V1CurrentDependency,
    V1CurrentSubjectReference,
    V1DependencyEdge,
    V1DigestGraph,
    V1DigestNode,
    V1DigestSubject,
)
from agent_assure.schema.v1_release import (
    CandidateInstallVerification,
    ChannelPublicationFacts,
    ChannelPublicationReceipt,
    ReleaseArtifact,
    ReleaseCandidateManifest,
    ReleaseCandidateReference,
)
from tests.unit.release.test_s4_alpha_publication_prepare import (
    AlphaFixture,
    fixture_digest,
    make_alpha_fixture,
)
from tests.unit.release.test_s4_alpha_publication_verify import (
    _fixture_signature,
    _graph,
    _install_observation,
    make_readback_fixture,
)

_WRITER_ORDER = [
    "release-candidate-manifest/v1",
    "channel-artifact-manifest/v1",
    "channel-artifact-manifest/v1",
    "candidate-install-verification/v1",
    "channel-publication-receipt/v1",
    "channel-publication-receipt/v1",
    "preview-publication/v1",
]


def _inputs(fixture: AlphaFixture) -> PreparationInputs:
    return PreparationInputs(
        fixture.selection,
        fixture.candidate_original,
        fixture.content,
        fixture.github_graph,
        fixture.pypi_graph,
    )


def _wire_key(record: V1ClosedValue) -> bytes:
    return canonical_bytes(record.model_dump(mode="json"))


def _linked_graph(graph: V1DigestGraph, *predecessors: ReleaseArtifact) -> V1DigestGraph:
    """Copy the exact transitive declared graphs of synthetic predecessor originals."""
    nodes = {_wire_key(node.reference): node for node in graph.nodes}
    edges = {_wire_key(edge): edge for edge in graph.edges}
    subject = V1CurrentSubjectReference(kind="subject")
    dependencies = list(graph.subject.dependencies)
    for predecessor in predecessors:
        target = V1ContractReference(
            kind="contract",
            contract_id=predecessor.contract_id,
            instance_id=predecessor.instance_id,
            digest=predecessor.self_digest,
        )
        predecessor_graph = predecessor.digest_graph
        root_node = V1DigestNode(
            reference=target,
            scope_digest=predecessor.scope_digest,
            lineage_positions=predecessor_graph.subject.lineage_positions,
            dependencies=predecessor_graph.subject.dependencies,
        )
        for node in (root_node, *predecessor_graph.nodes):
            assert nodes.setdefault(_wire_key(node.reference), node) == node
        dependency = V1CurrentDependency(kind="current", target=target)
        dependencies.append(dependency)
        root_edge = V1DependencyEdge(source=subject, dependency=dependency)
        edges[_wire_key(root_edge)] = root_edge
        for edge in predecessor_graph.edges:
            if edge.source.kind == "subject":
                edge = V1DependencyEdge(source=target, dependency=edge.dependency)
            edges[_wire_key(edge)] = edge
    return V1DigestGraph(
        subject=graph.subject.model_copy(
            update={"dependencies": tuple(sorted(dependencies, key=_wire_key))}
        ),
        nodes=tuple(nodes[key] for key in sorted(nodes)),
        edges=tuple(edges[key] for key in sorted(edges)),
    )


class _ReadbackGraphRegistry:
    def __init__(self, *graphs: V1DigestGraph) -> None:
        self._subjects: dict[tuple[str, str], V1DigestSubject] = {}
        self._nodes: dict[bytes, V1DigestNode] = {}
        for graph in graphs:
            self.add(graph)

    def add(self, graph: V1DigestGraph) -> V1DigestGraph:
        subject = graph.subject
        identity = (subject.contract_id, subject.instance_id)
        assert self._subjects.setdefault(identity, subject) == subject
        for node in graph.nodes:
            assert self._nodes.setdefault(_wire_key(node.reference), node) == node
        return graph

    def verify_subject(self, subject: V1DigestSubject) -> None:
        assert subject == self._subjects[(subject.contract_id, subject.instance_id)]

    def verify_node(self, node: V1DigestNode) -> None:
        assert node == self._nodes[_wire_key(node.reference)]

    def verify_historical(self, *_args: object) -> None:
        raise AssertionError("synthetic release graph has no historical subjects")


def _record_round_trip(directory: Path, record: WriterCapture) -> None:
    fixture = make_alpha_fixture(schema_graph_for=_graph, channel_graph_for=_linked_graph)
    inputs = _inputs(fixture)
    approved = prepare(
        inputs, authority=fixture.authority, resolver=fixture.resolver, capture_writer=record
    )
    candidate = ReleaseCandidateManifest.model_validate_json(approved.candidate_original)
    manifests = {"github": approved.prepared.github, "pypi": approved.prepared.pypi}
    registry = _ReadbackGraphRegistry(
        candidate.digest_graph, fixture.github_graph, fixture.pypi_graph
    )
    install_records: dict[str, CandidateInstallVerification] = {}
    prepared, verifier, calls = make_readback_fixture(fixture)

    observe_install = verifier.read_install

    def read_install(wheel: RemoteFile) -> InstallObservation:
        observed = observe_install(wheel)
        draft_install = CandidateInstallVerification.model_validate_json(observed.record_bytes)
        install_graph = registry.add(_linked_graph(draft_install.digest_graph, candidate))
        linked = _install_observation(prepared, verifier.run, wheel, graph=install_graph)
        install_records[linked.expected_projection_digest] = (
            CandidateInstallVerification.model_validate_json(linked.record_bytes)
        )
        return linked

    def graph_for_payload(
        contract_id: str, instance_id: str, scope: str, payload: Mapping[str, object]
    ) -> V1DigestGraph:
        graph = _graph(contract_id, instance_id, scope)
        if contract_id == "channel-publication-receipt/v1":
            facts = payload["publication"]
            assert isinstance(facts, ChannelPublicationFacts)
            manifest = manifests[facts.target.channel]
            assert facts.target_manifest_digest == manifest.self_digest
            return registry.add(_linked_graph(graph, candidate, manifest))

        assert contract_id == "preview-publication/v1"
        github, pypi = payload["github"], payload["pypi"]
        install = payload["install_verification"]
        assert isinstance(github, ChannelPublicationReceipt)
        assert isinstance(pypi, ChannelPublicationReceipt)
        assert isinstance(install, ReleaseCandidateReference)
        return registry.add(
            _linked_graph(graph, *manifests.values(), github, pypi, install_records[install.digest])
        )

    verifier = replace(
        verifier,
        read_install=read_install,
        graph_resolver=registry,
        graph_for_payload=graph_for_payload,
        verify_signature=_fixture_signature(directory, verifier.run.signer),
    )
    result = read_back(
        inputs,
        approved.channel_originals,
        authority=fixture.authority,
        resolver=fixture.resolver,
        verifier=verifier,
        capture_writer=record,
    )
    assert calls == ["github", "pypi", "install"]
    assert result.github.outcome == result.pypi.outcome == "complete"
    assert result.install is not None
    assert result.completion is not None
    assert result.completion.authorization_effect == "none"
    assert result.completion.assurance_profile_activated is False


def record_writer_fixture(record: WriterCapture, *, directory: Path) -> None:
    """Call the same entry points from the isolated native measurement command."""
    _record_round_trip(directory, record)


def test_runtime_captures_exact_approved_and_signed_writes(tmp_path: Path) -> None:
    writes: list[tuple[str, bytes, V1DigestGraph]] = []

    def record(contract_id: str, raw: bytes, graph: V1DigestGraph) -> None:
        assert graph.subject.contract_id == contract_id
        writes.append((contract_id, raw, graph))

    _record_round_trip(tmp_path, record)
    assert [contract_id for contract_id, _, _ in writes] == _WRITER_ORDER
    assert len({raw for _, raw, _ in writes}) == len(_WRITER_ORDER)
    assert [
        sum(
            isinstance(dependency, V1CurrentDependency) for dependency in graph.subject.dependencies
        )
        for _, _, graph in writes
    ] == [0, 1, 1, 1, 2, 2, 5]

    completion = writes[-1][2]
    assert {
        node.reference.instance_id for node in completion.nodes if node.reference.kind == "contract"
    } == {graph.subject.instance_id for _, _, graph in writes[:-1]}


def test_draft_reproduces_both_originals_before_separate_approval() -> None:
    fixture = make_alpha_fixture()
    inputs = _inputs(fixture)
    first = draft(inputs, authority=fixture.authority, resolver=fixture.resolver)
    second = draft(inputs, authority=fixture.authority, resolver=fixture.resolver)
    assert first == second
    approved = prepare(inputs, authority=fixture.authority, resolver=fixture.resolver)
    assert approved.channel_originals.github == first.github.original_bytes
    assert approved.channel_originals.pypi == first.pypi.original_bytes


@pytest.mark.parametrize("channel", ["github", "pypi"])
def test_read_back_rebinds_serialized_originals_before_channel_access(channel: str) -> None:
    fixture = make_alpha_fixture()
    inputs = _inputs(fixture)
    approved = prepare(inputs, authority=fixture.authority, resolver=fixture.resolver)
    _, verifier, calls = make_readback_fixture()
    changed = getattr(approved.channel_originals, channel) + b"\n"
    original = replace(approved.channel_originals, **{channel: changed})
    with pytest.raises(ValueError, match="approved manifests"):
        read_back(
            inputs,
            original,
            authority=fixture.authority,
            resolver=fixture.resolver,
            verifier=verifier,
        )
    assert calls == []


def test_read_back_rechecks_approval_before_channel_access() -> None:
    fixture = make_alpha_fixture()
    inputs = _inputs(fixture)
    approved = prepare(inputs, authority=fixture.authority, resolver=fixture.resolver)
    _, verifier, calls = make_readback_fixture()
    changed = replace(
        fixture.authority,
        approval=replace(
            fixture.authority.approval,
            pypi_manifest_original_sha256=fixture_digest(b"changed approval"),
        ),
    )
    with pytest.raises(ValueError, match="CHANNEL_MANIFEST_ORIGINAL_BINDING_INVALID"):
        read_back(
            inputs,
            approved.channel_originals,
            authority=changed,
            resolver=fixture.resolver,
            verifier=verifier,
        )
    assert calls == []
