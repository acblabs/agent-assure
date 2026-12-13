"""Declared graph/proof DTO tests; no fixture establishes actual trust or admission."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agent_assure.canonical.v1 import (
    authorization_proof_bundle_digest,
    authorization_proof_bundle_projection_bytes,
    require_v1_root_self_digest,
    v1_root_digest,
    v1_root_projection_bytes,
)
from agent_assure.schema.v1_authorization import (
    AuthorizationProofBundle,
    AuthorizationProofBundleProjection,
    ImpossibilityCycleData,
    MatchingGraphProjection,
    SaturatingMatchingData,
    inspect_matching_original_content,
)
from agent_assure.schema.v1_digest_graph import (
    V1DigestGraph,
    V1DigestNode,
    V1DigestSubject,
    V1HistoricalDependency,
)


def _canonical(value: object) -> bytes:
    # Fixtures deliberately use only the ASCII/integer subset of RFC8785.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _digest(domain: str, value: object) -> str:
    payload = domain.encode("ascii") + b"\x00" + _canonical(value)
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _external(kind: str, instance: str, digit: str) -> dict[str, Any]:
    return {
        "kind": "external",
        "dependency_kind": kind,
        "instance_id": instance,
        "digest": "sha256:" + digit * 64,
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }


def _external_binding(reference: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "external", "target": reference, "binding_role": reference["dependency_kind"]}


def _node(reference: dict[str, Any], dependencies: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "reference": reference,
        "scope_digest": None if reference["kind"] == "external" else "sha256:" + "2" * 64,
        "lineage_positions": [],
        "dependencies": sorted(dependencies, key=_canonical),
    }


def _graph(
    contract: str,
    dependencies: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    subject = {
        "contract_id": contract,
        "instance_id": "subject-fixture",
        "scope_digest": "sha256:" + "2" * 64,
        "lineage_positions": [],
        "dependencies": sorted(dependencies, key=_canonical),
    }
    edges = [{"source": {"kind": "subject"}, "dependency": row} for row in dependencies]
    edges.extend(
        {"source": node["reference"], "dependency": row}
        for node in nodes
        for row in node["dependencies"]
    )
    return {
        "subject": subject,
        "nodes": sorted(nodes, key=lambda node: _canonical(node["reference"])),
        "edges": sorted(edges, key=_canonical),
    }


def _minimal_graph() -> dict[str, Any]:
    schema = _external("schema", "synthetic-schema", "a")
    return _graph("source-event-identity/v1", [_external_binding(schema)], [_node(schema, [])])


def test_declared_graph_requires_schema_registry_edges_and_exact_subject() -> None:
    value = _minimal_graph()
    graph = V1DigestGraph.model_validate(value)
    graph.assert_subject(
        contract_id="source-event-identity/v1",
        instance_id="subject-fixture",
        scope_digest="sha256:" + "2" * 64,
    )
    with pytest.raises(ValueError):
        graph.assert_subject(
            contract_id="model-identity/v1",
            instance_id="subject-fixture",
            scope_digest="sha256:" + "2" * 64,
        )
    assert graph.model_dump(mode="json") == value
    for change in ("nodes", "edges", "extra"):
        invalid = copy.deepcopy(value)
        if change == "extra":
            invalid["accepted"] = True
        else:
            invalid[change] = []
        with pytest.raises(ValidationError):
            V1DigestGraph.model_validate(invalid)


def test_graph_rejects_orphans_unknown_contracts_and_current_subject_alias() -> None:
    base = _minimal_graph()
    orphan = copy.deepcopy(base)
    orphan["nodes"].append(_node(_external("method", "unrelated", "b"), []))
    orphan["nodes"].sort(key=lambda node: _canonical(node["reference"]))
    with pytest.raises(ValidationError):
        V1DigestGraph.model_validate(orphan)
    unknown = copy.deepcopy(base)
    unknown["subject"]["contract_id"] = "unknown/v1"
    with pytest.raises(ValidationError):
        V1DigestGraph.model_validate(unknown)
    alias = copy.deepcopy(base)
    alias["nodes"].append(
        _node(
            {
                "kind": "contract",
                "contract_id": "source-event-identity/v1",
                "instance_id": "subject-fixture",
                "digest": "sha256:" + "b" * 64,
            },
            alias["subject"]["dependencies"],
        )
    )
    alias["nodes"].sort(key=lambda node: _canonical(node["reference"]))
    with pytest.raises(ValidationError):
        V1DigestGraph.model_validate(alias)


def test_graph_checks_external_cycles_in_the_complete_registry() -> None:
    first, second = _external("schema", "first", "a"), _external("schema", "second", "b")
    value = _graph(
        "source-event-identity/v1",
        [_external_binding(first)],
        [_node(first, [_external_binding(second)]), _node(second, [_external_binding(first)])],
    )
    with pytest.raises(ValidationError, match="cycle"):
        V1DigestGraph.model_validate(value)


def _historical_graph(
    *,
    contract: str = "assurance-release-head/v1",
    binding_role: str = "expected_predecessor",
    scope_kind: str = "registry",
) -> dict[str, Any]:
    schema = _external("schema", "head-schema", "a")
    proof = _external("source-ledger", "synthetic-ancestry", "b")
    scope = {"scope_kind": scope_kind, "scope_id": "lineage-fixture"}
    predecessor = {
        "kind": "contract",
        "contract_id": contract,
        "instance_id": "earlier-head",
        "digest": "sha256:" + "c" * 64,
    }
    history = {
        "kind": "historical",
        "target": predecessor,
        "binding_role": binding_role,
        "scope": scope,
        "source_index": 2,
        "target_index": 1,
        "ancestry_proof": proof,
    }
    node = _node(predecessor, [_external_binding(schema)])
    node["lineage_positions"] = [{"scope": scope, "index": 1}]
    value = _graph(
        contract,
        [_external_binding(schema), _external_binding(proof), history],
        [_node(schema, []), _node(proof, []), node],
    )
    value["subject"]["lineage_positions"] = [{"scope": scope, "index": 2}]
    return value


@pytest.mark.parametrize(
    ("contract", "binding_role", "scope_kind", "counterfeit_kind"),
    (
        ("assurance-release-head/v1", "expected_predecessor", "registry", "family"),
        ("product-gate-generation/v1", "parent_generation", "series", "registry"),
        ("product-gate-series-controller/v1", "expected_predecessor", "series", "registry"),
        ("statistical-checkpoint/v1", "accepted_predecessor_checkpoint", "family", "registry"),
    ),
)
def test_explicit_historical_scope_kind_rejects_consistent_counterfeit_graph(
    contract: str,
    binding_role: str,
    scope_kind: str,
    counterfeit_kind: str,
) -> None:
    original = _historical_graph(
        contract=contract, binding_role=binding_role, scope_kind=scope_kind
    )
    V1DigestGraph.model_validate(original)
    # Break fixture aliases so every occurrence must be changed as in a JSON
    # payload; matching positions alone must not legitimize a false scope kind.
    counterfeit = json.loads(json.dumps(original))
    history = next(
        row for row in counterfeit["subject"]["dependencies"] if row["kind"] == "historical"
    )
    history["scope"]["scope_kind"] = counterfeit_kind
    counterfeit["subject"]["lineage_positions"][0]["scope"]["scope_kind"] = counterfeit_kind
    predecessor_node = next(
        node for node in counterfeit["nodes"] if node["reference"].get("contract_id") == contract
    )
    predecessor_node["lineage_positions"][0]["scope"]["scope_kind"] = counterfeit_kind
    edge = next(row for row in counterfeit["edges"] if row["dependency"]["kind"] == "historical")
    edge["dependency"]["scope"]["scope_kind"] = counterfeit_kind
    counterfeit["subject"]["dependencies"].sort(key=_canonical)
    counterfeit["edges"].sort(key=_canonical)
    with pytest.raises(ValidationError, match="incorrect lineage scope kind"):
        V1DigestGraph.model_validate(counterfeit)


@pytest.mark.parametrize("change", ("same_generation", "scope", "role", "proof"))
def test_historical_edges_require_exact_role_scope_strict_order_and_proof_node(change: str) -> None:
    value = _historical_graph()
    V1DigestGraph.model_validate(value)
    invalid = copy.deepcopy(value)
    history = next(row for row in invalid["subject"]["dependencies"] if row["kind"] == "historical")
    if change == "same_generation":
        history["target_index"] = 2
    elif change == "scope":
        history["scope"] = {**history["scope"], "scope_id": "wrong-registry"}
    elif change == "role":
        history["binding_role"] = "source_candidate"
    else:
        invalid["nodes"] = [
            node
            for node in invalid["nodes"]
            if node["reference"].get("instance_id") != "synthetic-ancestry"
        ]
    invalid["subject"]["dependencies"].sort(key=_canonical)
    with pytest.raises(ValidationError):
        V1DigestGraph.model_validate(invalid)


def test_opaque_registry_never_replaces_required_payload_and_ancestry_resolution() -> None:
    graph = V1DigestGraph.model_validate(_historical_graph())

    class RejectingResolver:
        def verify_subject(self, _subject: object) -> object:
            raise ValueError("actual subject payload is unavailable")

        def verify_node(self, _node: object) -> None:
            raise AssertionError("resolver continued after subject failure")

        def verify_historical(self, *_args: object) -> None:
            raise AssertionError("resolver continued after subject failure")

    with pytest.raises(ValueError, match="unavailable"):
        graph.require_resolved(RejectingResolver())

    class FlagResolver(RejectingResolver):
        def verify_subject(self, _subject: object) -> bool:
            return True

    with pytest.raises(ValueError, match="flag"):
        graph.require_resolved(FlagResolver())


def _bundle_projection() -> dict[str, Any]:
    schema = _external("schema", "synthetic-bundle-schema", "a")
    facts = _external("source-ledger", "synthetic-accepted-facts", "0")
    method = _external("method", "synthetic-method-profile", "b")
    universe = {
        "contract_id": "complete-pair-universe/v1",
        "approval_use_semantics": "allocation_feasibility",
        "edge_uncertainty_contract_id": "strict-precedence-only/v1",
        "vertex_identity_contract_id": "source-event-identity/v1",
        "approval_vertex_keys": [],
        "action_vertex_keys": [],
        "fixed_non_order_eligible_pairs": [],
        "omitted_pairs_semantics": "fixed_ineligible",
        "fixed_pair_universe_complete": True,
    }
    universe_digest = _digest("agent-assure:complete-pair-universe/v1", universe)
    graphs = [
        {
            "contract_id": "matching-graph/v1",
            "graph_role": role,
            "accepted_facts_digest": facts["digest"],
            "fixed_pair_universe_digest": universe_digest,
            "approval_vertex_keys": [],
            "action_vertex_keys": [],
            "edges": [],
        }
        for role in ("must", "may")
    ]
    graph_digests = [_digest("agent-assure:matching-graph/v1", value) for value in graphs]
    refs = [
        {
            "kind": "projection",
            "projection_id": "complete-pair-universe/v1",
            "digest": universe_digest,
        },
        *[
            {"kind": "projection", "projection_id": "matching-graph/v1", "digest": digest}
            for digest in graph_digests
        ],
    ]
    dependencies = [
        *[_external_binding(reference) for reference in (schema, facts, method)],
        *[{"kind": "projection", "target": reference} for reference in refs],
    ]
    nodes = [_node(reference, []) for reference in (schema, facts, method)]
    nodes.append(_node(refs[0], [_external_binding(schema)]))
    nodes.extend(
        _node(
            reference,
            [
                _external_binding(schema),
                _external_binding(facts),
                {"kind": "projection", "target": refs[0]},
            ],
        )
        for reference in refs[1:]
    )
    graph = _graph("approval-allocation-proof-bundle/v1", dependencies, nodes)
    return {
        "contract_id": "approval-allocation-proof-bundle/v1",
        "artifact_kind": "approval-allocation-proof-bundle",
        "schema_version": "1.0.0rc1",
        "bundle_id": "subject-fixture",
        "subject_id": "synthetic-subject",
        "scope_digest": "sha256:" + "2" * 64,
        "method_id": "edge-monotone-box/v1",
        "completion_domain_id": "strict-precedence-only/v1",
        "order_algorithm_id": "lexicographic-kahn/v1",
        "cycle_algorithm_id": "ordered-dfs-cycle/v1",
        "certificate_algorithm_id": "approval-allocation-proof-bundle/v1",
        "accepted_facts_digest": facts["digest"],
        "accepted_facts_reference": facts,
        "method_profile_reference": method,
        "schema_reference": schema,
        "pair_universe": universe,
        "fixed_pair_universe_digest": universe_digest,
        "must_graph": graphs[0],
        "must_graph_digest": graph_digests[0],
        "may_graph": graphs[1],
        "may_graph_digest": graph_digests[1],
        "classification_basis": "must-saturation",
        "canonical_certificate": {
            "kind": "must-saturation",
            "must_matching": {
                "graph_role": "must",
                "graph_digest": graph_digests[0],
                "matching": [],
            },
        },
        "dependency_graph": graph,
    }


def _middle_bundle_projection() -> dict[str, Any]:
    """A structural 1x1 middle case; no history truth or DAG proof is asserted."""
    value = _bundle_projection()
    approval_identity = {
        "identity_contract_id": "source-event-identity/v1",
        "run_id": "fixture-run",
        "producer_id": "fixture-producer",
        "producer_epoch": "fixture-epoch",
        "event_id": "approval-p",
    }
    action_identity = {**approval_identity, "event_id": "action-a"}
    approval = ["approval", approval_identity]
    action = ["action", action_identity]
    pair = [approval, action]
    universe = value["pair_universe"]
    universe.update(
        approval_vertex_keys=[approval],
        action_vertex_keys=[action],
        fixed_non_order_eligible_pairs=[pair],
    )
    value["fixed_pair_universe_digest"] = _digest(
        "agent-assure:complete-pair-universe/v1", universe
    )
    for graph, edges in ((value["must_graph"], []), (value["may_graph"], [pair])):
        graph.update(
            fixed_pair_universe_digest=value["fixed_pair_universe_digest"],
            approval_vertex_keys=[approval],
            action_vertex_keys=[action],
            edges=edges,
        )
    for role in ("must", "may"):
        value[f"{role}_graph_digest"] = _digest(
            "agent-assure:matching-graph/v1", value[f"{role}_graph"]
        )

    def witness(witness_class: str, ordered: list[list[Any]]) -> dict[str, Any]:
        history = {
            "contract_id": "matching-history-projection/v1",
            "completion_domain_id": "strict-precedence-only/v1",
            "accepted_facts_digest": value["accepted_facts_digest"],
            "fixed_pair_universe_digest": value["fixed_pair_universe_digest"],
            "ordered_vertex_keys": ordered,
        }
        return {
            "witness_class": witness_class,
            "history_projection": history,
            "history_digest": _digest("agent-assure:matching-history-witness/v1", history),
        }

    failing = witness("failing", [action, approval])
    passing = witness("passing", [approval, action])
    value["classification_basis"] = "unresolved-middle"
    value["canonical_certificate"] = {
        "kind": "unresolved-middle",
        "must_deficiency": {
            "graph_role": "must",
            "graph_digest": value["must_graph_digest"],
            "actions": [action],
            "neighbors": [],
            "deficiency": 1,
        },
        "may_matching": {
            "graph_role": "may",
            "graph_digest": value["may_graph_digest"],
            "matching": [pair],
        },
        "unresolved_pairs": [pair],
        "failing_witness": failing,
        "passing_witness": passing,
        "cycles": [],
        "fallback_candidates": None,
        "fallback_candidate_set_digest": None,
        "method_completeness": "complete",
        "reason_code": None,
    }

    schema = value["schema_reference"]
    facts = value["accepted_facts_reference"]
    method = value["method_profile_reference"]
    identity_refs = []
    for identity in (approval_identity, action_identity):
        digest = _digest("agent-assure:source-event-identity/v1", identity)
        identity_refs.append(
            {
                "kind": "contract",
                "contract_id": "source-event-identity/v1",
                "instance_id": digest,
                "digest": digest,
            }
        )
    universe_ref = {
        "kind": "projection",
        "projection_id": "complete-pair-universe/v1",
        "digest": value["fixed_pair_universe_digest"],
    }
    graph_refs = [
        {
            "kind": "projection",
            "projection_id": "matching-graph/v1",
            "digest": value[f"{role}_graph_digest"],
        }
        for role in ("must", "may")
    ]
    history_refs = [
        {
            "kind": "projection",
            "projection_id": "matching-history-projection/v1",
            "digest": row["history_digest"],
        }
        for row in (failing, passing)
    ]
    source_bindings = [{"kind": "projection", "target": ref} for ref in identity_refs]
    subject_bindings = [
        *[_external_binding(ref) for ref in (schema, facts, method)],
        *[{"kind": "current", "target": ref} for ref in identity_refs],
        *[
            {"kind": "projection", "target": ref}
            for ref in (universe_ref, *graph_refs, *history_refs)
        ],
    ]
    nodes = [_node(ref, []) for ref in (schema, facts, method)]
    nodes.extend(_node(ref, [_external_binding(schema)]) for ref in identity_refs)
    nodes.append(_node(universe_ref, [_external_binding(schema), *source_bindings]))
    nodes.extend(
        _node(
            ref,
            [
                _external_binding(schema),
                _external_binding(facts),
                {"kind": "projection", "target": universe_ref},
                *source_bindings,
            ],
        )
        for ref in (*graph_refs, *history_refs)
    )
    value["dependency_graph"] = _graph(
        "approval-allocation-proof-bundle/v1", subject_bindings, nodes
    )
    return value


def test_middle_bundle_checks_exact_hall_matching_and_unresolved_edges() -> None:
    base = _middle_bundle_projection()
    assert authorization_proof_bundle_projection_bytes(base) == _canonical(base)
    certificate = base["canonical_certificate"]
    assert certificate["must_deficiency"]["deficiency"] == 1
    assert certificate["may_matching"]["matching"] == certificate["unresolved_pairs"]
    for change in ("hall_neighbors", "hall_deficiency", "unresolved", "same_history"):
        invalid = copy.deepcopy(base)
        certificate = invalid["canonical_certificate"]
        if change == "hall_neighbors":
            certificate["must_deficiency"]["neighbors"] = invalid["must_graph"][
                "approval_vertex_keys"
            ]
        elif change == "hall_deficiency":
            certificate["must_deficiency"]["deficiency"] = 2
        elif change == "unresolved":
            certificate["unresolved_pairs"] = []
        else:
            certificate["passing_witness"]["history_projection"] = copy.deepcopy(
                certificate["failing_witness"]["history_projection"]
            )
            certificate["passing_witness"]["history_digest"] = certificate["failing_witness"][
                "history_digest"
            ]
        with pytest.raises(ValueError):
            authorization_proof_bundle_projection_bytes(invalid)


def test_matching_certificate_rejects_reused_approval_capacity() -> None:
    """Isolate capacity reuse from duplicate-pair and duplicate-action checks."""
    base = _middle_bundle_projection()
    approval_one = base["must_graph"]["approval_vertex_keys"][0]
    action_one = base["must_graph"]["action_vertex_keys"][0]
    approval_two = ["approval", {**approval_one[1], "event_id": "approval-q"}]
    action_two = ["action", {**action_one[1], "event_id": "action-b"}]
    edges = [
        [approval_one, action_one],
        [approval_one, action_two],
        [approval_two, action_two],
    ]
    graph_wire = {
        "contract_id": "matching-graph/v1",
        "graph_role": "may",
        "accepted_facts_digest": base["accepted_facts_digest"],
        "fixed_pair_universe_digest": base["fixed_pair_universe_digest"],
        "approval_vertex_keys": [approval_one, approval_two],
        "action_vertex_keys": [action_one, action_two],
        "edges": edges,
    }
    graph = MatchingGraphProjection.model_validate(graph_wire)
    graph_digest = _digest("agent-assure:matching-graph/v1", graph_wire)
    reused = SaturatingMatchingData.model_validate(
        {
            "graph_role": "may",
            "graph_digest": graph_digest,
            "matching": edges[:2],
        }
    )
    with pytest.raises(ValueError, match="reuses approval"):
        AuthorizationProofBundleProjection.model_construct()._check_matching_data(
            reused, graph, graph_digest
        )


def test_impossibility_cycle_rejects_one_vertex_self_loop() -> None:
    base = _middle_bundle_projection()
    approval = base["must_graph"]["approval_vertex_keys"][0]
    action = base["must_graph"]["action_vertex_keys"][0]
    # The two distinct vertices are only a closed structural shape; this test
    # does not claim an edge, an accepted DAG, or a canonical DFS cycle.
    two_vertex_cycle = {"graph_role": "must", "vertices": [action, approval, action]}
    self_loop = {"graph_role": "must", "vertices": [action, action]}
    schema_validator = Draft202012Validator(ImpossibilityCycleData.model_json_schema())
    assert ImpossibilityCycleData.model_validate(two_vertex_cycle)
    assert schema_validator.is_valid(two_vertex_cycle)
    with pytest.raises(ValidationError):
        ImpossibilityCycleData.model_validate(self_loop)
    assert not schema_validator.is_valid(self_loop)


def test_proof_bundle_uses_exact_root_and_self_excluding_subject_with_no_authorization() -> None:
    projection = _bundle_projection()
    expected_bytes = _canonical(projection)
    expected_digest = _digest("agent-assure:approval-allocation-proof-bundle/v1", projection)
    assert authorization_proof_bundle_projection_bytes(projection) == expected_bytes
    assert authorization_proof_bundle_digest(projection) == expected_digest
    full = {**projection, "proof_bundle_digest": expected_digest}
    parsed = AuthorizationProofBundle.model_validate(full)
    assert parsed.model_dump(mode="json") == full
    assert authorization_proof_bundle_projection_bytes(full) == expected_bytes
    assert v1_root_projection_bytes("approval-allocation-proof-bundle/v1", full) == expected_bytes
    assert v1_root_digest("approval-allocation-proof-bundle/v1", full) == expected_digest
    require_v1_root_self_digest("approval-allocation-proof-bundle/v1", full)
    assert not hasattr(parsed, "authorized")
    assert "conclusion" not in full
    for field in ("contract_id", "artifact_kind", "schema_version", "proof_bundle_digest"):
        invalid = {key: value for key, value in full.items() if key != field}
        with pytest.raises(ValidationError):
            AuthorizationProofBundle.model_validate(invalid)
    with pytest.raises(ValidationError):
        AuthorizationProofBundle.model_validate(
            {**full, "proof_bundle_digest": "sha256:" + "f" * 64}
        )
    with pytest.raises(ValidationError):
        AuthorizationProofBundle.model_validate({**full, "signature_envelope": {}})

    stale = {**full, "proof_bundle_digest": "sha256:" + "f" * 64}
    assert v1_root_digest("approval-allocation-proof-bundle/v1", stale) == expected_digest
    with pytest.raises(ValueError, match="self-digest"):
        require_v1_root_self_digest("approval-allocation-proof-bundle/v1", stale)
    with pytest.raises(ValidationError):
        AuthorizationProofBundle.model_validate(stale)
    with pytest.raises(ValidationError):
        v1_root_projection_bytes(
            "approval-allocation-proof-bundle/v1",
            {**full, "proof_bundle_digest": "not-a-digest"},
        )


def test_proof_bundle_rejects_stale_embedded_graphs_and_omitted_registry_dependencies() -> None:
    base = _bundle_projection()
    for change in ("graph_digest", "graph_role", "facts", "classification", "registry"):
        invalid = copy.deepcopy(base)
        if change == "graph_digest":
            invalid["must_graph_digest"] = "sha256:" + "f" * 64
        elif change == "graph_role":
            invalid["must_graph"]["graph_role"] = "may"
        elif change == "facts":
            invalid["accepted_facts_reference"]["digest"] = "sha256:" + "f" * 64
        elif change == "classification":
            invalid["classification_basis"] = "may-deficiency"
        else:
            invalid["dependency_graph"]["nodes"] = [
                node
                for node in invalid["dependency_graph"]["nodes"]
                if node["reference"].get("projection_id") != "complete-pair-universe/v1"
            ]
        with pytest.raises(ValueError):
            authorization_proof_bundle_projection_bytes(invalid)


def test_proof_bundle_rejects_unrelated_projection_source_identity() -> None:
    projection = _bundle_projection()
    graph = projection["dependency_graph"]
    identity = {
        "identity_contract_id": "source-event-identity/v1",
        "run_id": "fixture-run",
        "producer_id": "fixture-producer",
        "producer_epoch": "fixture-epoch",
        "event_id": "unrelated-event",
    }
    identity_digest = _digest("agent-assure:source-event-identity/v1", identity)
    source_reference = {
        "kind": "contract",
        "contract_id": "source-event-identity/v1",
        "instance_id": identity_digest,
        "digest": identity_digest,
    }
    must_node = next(
        node
        for node in graph["nodes"]
        if node["reference"].get("digest") == projection["must_graph_digest"]
    )
    must_node["dependencies"].append({"kind": "projection", "target": source_reference})
    must_node["dependencies"].sort(key=_canonical)
    graph["nodes"].append(
        _node(source_reference, [_external_binding(projection["schema_reference"])])
    )
    projection["dependency_graph"] = _graph(
        "approval-allocation-proof-bundle/v1",
        graph["subject"]["dependencies"],
        graph["nodes"],
    )
    with pytest.raises(ValueError, match="unexpected projection reference"):
        authorization_proof_bundle_projection_bytes(projection)


def _contract_reference(contract: str, instance: str, digit: str) -> dict[str, Any]:
    return {
        "kind": "contract",
        "contract_id": contract,
        "instance_id": instance,
        "digest": "sha256:" + digit * 64,
    }


def _current_binding(target: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "current", "target": target}


def _prior_proof_graph(*, make_own_proof_cycle: bool) -> dict[str, Any]:
    schema = _external("schema", "release-schema", "a")
    ancestry = _external("source-ledger", "prior-head-ancestry", "b")
    scope = {"scope_kind": "registry", "scope_id": "registry-fixture"}

    old_head = _contract_reference("assurance-release-head/v1", "head1", "1")
    new_head = _contract_reference("assurance-release-head/v1", "head2", "2")
    registry = _contract_reference("assurance-registry-descriptor/v1", "registry", "3")
    proof = _contract_reference("assurance-head-commit-proof/v1", "proof", "4")
    gate = _contract_reference("product-gate-record/v1", "gate", "5")
    order = _contract_reference("product-gate-trusted-time-order/v1", "time-order", "6")
    prior = {
        "kind": "historical",
        "target": old_head,
        "binding_role": "expected_predecessor",
        "scope": scope,
        "source_index": 2,
        "target_index": 1,
        "ancestry_proof": ancestry,
    }
    basis = {
        "kind": "historical",
        "target": proof,
        "binding_role": "already_committed_basis_time",
        "scope": scope,
        "source_index": 2,
        "target_index": 1,
        "ancestry_proof": ancestry,
    }
    head_dependencies = [
        _external_binding(schema),
        _external_binding(ancestry),
        prior,
        _current_binding(gate),
    ]
    nodes = [
        _node(schema, []),
        _node(ancestry, []),
        _node(old_head, [_external_binding(schema)]),
        _node(registry, [_external_binding(schema)]),
        _node(
            proof,
            [
                _external_binding(schema),
                _current_binding(registry),
                _current_binding(new_head if make_own_proof_cycle else old_head),
            ],
        ),
        _node(gate, [_external_binding(schema), _current_binding(order)]),
        _node(order, [_external_binding(schema), _external_binding(ancestry), basis]),
    ]
    for node in nodes:
        instance = node["reference"].get("instance_id")
        if instance in {"head1", "proof"}:
            node["lineage_positions"] = [{"scope": scope, "index": 1}]
        elif instance == "time-order":
            node["lineage_positions"] = [{"scope": scope, "index": 2}]
    if make_own_proof_cycle:
        head_node = _node(new_head, head_dependencies)
        head_node["lineage_positions"] = [{"scope": scope, "index": 2}]
        nodes.append(head_node)
        return _graph(
            "authorization-artifact/v1",
            [_external_binding(schema), _current_binding(new_head)],
            nodes,
        )
    graph = _graph("assurance-release-head/v1", head_dependencies, nodes)
    graph["subject"]["lineage_positions"] = [{"scope": scope, "index": 2}]
    return graph


def test_prior_head_proof_is_allowed_but_own_transitive_postcas_proof_is_rejected() -> None:
    prior = V1DigestGraph.model_validate(_prior_proof_graph(make_own_proof_cycle=False))
    prior.require_no_future_head_proof()
    with pytest.raises(ValidationError, match="own future"):
        V1DigestGraph.model_validate(_prior_proof_graph(make_own_proof_cycle=True))


def test_historical_lookups_reuse_the_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    original_registry = V1DigestGraph._registry
    original_positions = V1DigestGraph._require_unique_positions
    registry_builds = 0
    position_checks = 0

    def count_registry(graph: V1DigestGraph) -> dict[bytes, V1DigestNode]:
        nonlocal registry_builds
        registry_builds += 1
        return original_registry(graph)

    def count_positions(graph: V1DigestGraph, source: V1DigestSubject | V1DigestNode) -> None:
        nonlocal position_checks
        position_checks += 1
        original_positions(graph, source)

    monkeypatch.setattr(V1DigestGraph, "_registry", count_registry)
    monkeypatch.setattr(V1DigestGraph, "_require_unique_positions", count_positions)
    graph = V1DigestGraph.model_validate(_prior_proof_graph(make_own_proof_cycle=False))
    # Validation, topological traversal, and the single future-proof reachability check.
    assert registry_builds == 3
    assert position_checks == len(graph.nodes) + 1
    registry_builds = 0
    historical_sources: list[V1DigestSubject | V1DigestNode] = []

    class RecordingResolver:
        def verify_subject(self, subject: V1DigestSubject) -> None:
            assert subject is graph.subject

        def verify_node(self, node: V1DigestNode) -> None:
            assert any(node is registered for registered in graph.nodes)

        def verify_historical(
            self,
            source: V1DigestSubject | V1DigestNode,
            target: V1DigestNode,
            ancestry_proof: V1DigestNode,
            binding: V1HistoricalDependency,
        ) -> None:
            assert target.reference == binding.target
            assert ancestry_proof.reference == binding.ancestry_proof
            historical_sources.append(source)

    graph.require_resolved(RecordingResolver())
    assert registry_builds == 1
    assert len(historical_sources) == 2
    assert any(source is graph.subject for source in historical_sources)
    nested_source = next(
        node
        for node in graph.nodes
        if node.reference.kind == "contract" and node.reference.instance_id == "time-order"
    )
    assert any(source is nested_source for source in historical_sources)


def test_future_head_proof_scan_builds_adjacency_once(monkeypatch: pytest.MonkeyPatch) -> None:
    schema = _external("schema", "release-schema", "a")
    schema_binding = _external_binding(schema)
    registry = _contract_reference("assurance-registry-descriptor/v1", "registry", "b")
    nodes = [_node(schema, []), _node(registry, [schema_binding])]
    dependencies = [schema_binding]
    for index in range(6):
        head = _contract_reference("assurance-release-head/v1", f"head-{index}", "c")
        proof = _contract_reference("assurance-head-commit-proof/v1", f"proof-{index}", "d")
        nodes.extend(
            [
                _node(head, [schema_binding]),
                _node(proof, [schema_binding, _current_binding(head), _current_binding(registry)]),
            ]
        )
        dependencies.append(_current_binding(proof))
    graph = V1DigestGraph.model_validate(_graph("authorization-artifact/v1", dependencies, nodes))

    build_adjacency = V1DigestGraph._adjacency
    calls = 0

    def counted(instance: V1DigestGraph) -> dict[bytes, set[bytes]]:
        nonlocal calls
        calls += 1
        return build_adjacency(instance)

    monkeypatch.setattr(V1DigestGraph, "_adjacency", counted)
    graph.require_no_future_head_proof()
    assert calls == 1


def _middle_fallback_bundle_projection() -> dict[str, Any]:
    """Coherent DTO fixture, without a history-truth or source-acceptance claim."""
    value = _middle_bundle_projection()
    certificate = value["canonical_certificate"]
    approval = value["must_graph"]["approval_vertex_keys"][0]
    action = value["must_graph"]["action_vertex_keys"][0]
    certificate["cycles"] = [{"graph_role": "must", "vertices": [action, approval, action]}]
    candidates = {
        "contract_id": "matching-witness-candidate-set/v1",
        "completion_domain_id": value["completion_domain_id"],
        "accepted_facts_digest": value["accepted_facts_digest"],
        "fixed_pair_universe_digest": value["fixed_pair_universe_digest"],
        "candidates": [certificate["failing_witness"], certificate["passing_witness"]],
    }
    digest = _digest("agent-assure:matching-witness-candidate-set/v1", candidates)
    certificate["fallback_candidates"] = candidates
    certificate["fallback_candidate_set_digest"] = digest
    reference = {
        "kind": "projection",
        "projection_id": "matching-witness-candidate-set/v1",
        "digest": digest,
    }
    graph = value["dependency_graph"]
    dependencies = [*graph["subject"]["dependencies"], {"kind": "projection", "target": reference}]
    histories = [
        {
            "kind": "projection",
            "target": {
                "kind": "projection",
                "projection_id": "matching-history-projection/v1",
                "digest": candidate["history_digest"],
            },
        }
        for candidate in candidates["candidates"]
    ]
    nodes = [
        *graph["nodes"],
        _node(
            reference,
            [
                _external_binding(value["schema_reference"]),
                _external_binding(value["accepted_facts_reference"]),
                {
                    "kind": "projection",
                    "target": {
                        "kind": "projection",
                        "projection_id": "complete-pair-universe/v1",
                        "digest": value["fixed_pair_universe_digest"],
                    },
                },
                *histories,
            ],
        ),
    ]
    value["dependency_graph"] = _graph("approval-allocation-proof-bundle/v1", dependencies, nodes)
    return value


def _at_payload_path(value: Any, path: tuple[str | int, ...]) -> Any:
    for part in path:
        value = value[part]
    return value


def test_matching_occurrences_preserve_actual_identity_paths_and_original_five_fields() -> None:
    value = _middle_bundle_projection()
    before = _canonical(value)
    model = AuthorizationProofBundleProjection.model_validate(value)
    rows = model.extract_matching_payload_dependencies()
    subject_identities = [
        row for row in rows if row.source.kind == "subject" and row.role.endswith("_identity")
    ]
    assert len(subject_identities) == 19
    assert len({row.path for row in subject_identities}) == 19
    assert len({row.dependency.target.digest for row in subject_identities}) == 2
    for row in rows:
        if not row.role.endswith("_identity"):
            continue
        identity = _at_payload_path(value, row.path)
        assert set(identity) == {
            "identity_contract_id",
            "run_id",
            "producer_id",
            "producer_epoch",
            "event_id",
        }
        digest = _digest("agent-assure:source-event-identity/v1", identity)
        target = row.dependency.target
        assert target.kind == "contract"
        assert target.contract_id == "source-event-identity/v1"
        assert target.digest == target.instance_id == digest
    assert _canonical(model.model_dump(mode="json")) == before == _canonical(value)


def test_matching_occurrences_preserve_repeated_witness_and_fallback_roles() -> None:
    value = _middle_fallback_bundle_projection()
    model = AuthorizationProofBundleProjection.model_validate(value)
    rows = model.extract_matching_payload_dependencies()
    histories = [
        row
        for row in rows
        if row.source.kind == "subject"
        and row.role
        in {"failing_witness_history", "passing_witness_history", "fallback_candidate_history"}
    ]
    assert len(histories) == len({row.path for row in histories}) == 4
    assert len({row.dependency.target.digest for row in histories}) == 2
    for row in histories:
        history = _at_payload_path(value, row.path)
        assert row.dependency.target.digest == _digest(
            "agent-assure:matching-history-witness/v1", history
        )
    candidate_history_edges = [row for row in rows if row.role == "candidate_history"]
    assert len(candidate_history_edges) == 2
    assert {row.path for row in candidate_history_edges} == {
        ("canonical_certificate", "fallback_candidates", "candidates", index, "history_projection")
        for index in (0, 1)
    }
    assert _canonical(model.model_dump(mode="json")) == _canonical(value)


def test_matching_occurrence_null_branches_and_certificate_graph_mirror_are_explicit() -> None:
    empty = AuthorizationProofBundleProjection.model_validate(_bundle_projection())
    rows = empty.extract_matching_payload_dependencies()
    assert not any("witness" in row.role or "candidate" in row.role for row in rows)
    mirrors = [row for row in rows if row.role.endswith("_graph_mirror")]
    assert len(mirrors) == 1
    assert mirrors[0].path == ("canonical_certificate", "must_matching", "graph_digest")
    assert mirrors[0].dependency.target.digest == empty.must_graph_digest
    value = _middle_bundle_projection()
    certificate = value["canonical_certificate"]
    certificate.update(
        failing_witness=None,
        passing_witness=None,
        method_completeness="incomplete",
        reason_code="PARTIAL_MATCHING_DOMAIN_UNSUPPORTED",
    )
    # Rebuild the graph without only the absent history inputs; retain all other bindings.
    graph = value["dependency_graph"]

    def is_history(reference: dict[str, Any]) -> bool:
        return reference.get("projection_id") == "matching-history-projection/v1"

    dependencies = [
        row for row in graph["subject"]["dependencies"] if not is_history(row["target"])
    ]
    nodes = [row for row in graph["nodes"] if not is_history(row["reference"])]
    value["dependency_graph"] = _graph("approval-allocation-proof-bundle/v1", dependencies, nodes)
    model = AuthorizationProofBundleProjection.model_validate(value)
    rows = model.extract_matching_payload_dependencies()
    assert not any("witness" in row.role or "candidate" in row.role for row in rows)
    assert {row.role for row in rows if row.role.endswith("_graph_mirror")} == {
        "must_deficiency_graph_mirror",
        "may_matching_graph_mirror",
    }


@pytest.mark.parametrize("change", ("identity_schema_only", "projection_scope", "embedded_digest"))
def test_matching_occurrence_route_never_repairs_bindings(change: str) -> None:
    value = _middle_bundle_projection()
    graph = value["dependency_graph"]
    if change == "identity_schema_only":
        # Keep the actual source node, but remove its required projection binding.
        universe = next(
            row
            for row in graph["nodes"]
            if row["reference"].get("projection_id") == "complete-pair-universe/v1"
        )
        universe["dependencies"] = [
            row
            for row in universe["dependencies"]
            if row["target"].get("contract_id") != "source-event-identity/v1"
        ]
        value["dependency_graph"] = _graph(
            "approval-allocation-proof-bundle/v1", graph["subject"]["dependencies"], graph["nodes"]
        )
    elif change == "projection_scope":
        next(
            row
            for row in graph["nodes"]
            if row["reference"].get("projection_id") == "matching-graph/v1"
        )["scope_digest"] = "sha256:" + "9" * 64
    else:
        value["canonical_certificate"]["failing_witness"]["history_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ValueError):
        model = AuthorizationProofBundleProjection.model_validate(value)
        model.extract_matching_payload_dependencies()


def test_matching_occurrence_comparison_does_not_erase_duplicate_paths() -> None:
    model = AuthorizationProofBundleProjection.model_validate(_middle_bundle_projection())
    rows = model.extract_matching_payload_dependencies()
    with pytest.raises(ValueError, match="repeats the same source/path/role"):
        model.dependency_graph._require_payload_dependency_occurrences(
            (*rows, rows[0]), projection_sources=()
        )


def _replace_fixture_digests(value: Any, replacements: dict[str, str]) -> Any:
    if type(value) is dict:
        return {key: _replace_fixture_digests(item, replacements) for key, item in value.items()}
    if type(value) is list:
        return [_replace_fixture_digests(item, replacements) for item in value]
    return replacements.get(value, value) if type(value) is str else value


def _raw_original_fixture(
    factory: Any = _middle_fallback_bundle_projection,
    *,
    external_domain: bool = False,
    lineage: bool = False,
) -> dict[str, Any]:
    """Actual synthetic byte originals; none is schema/method/trust acceptance."""
    value = factory()
    external_bytes = {
        value["schema_reference"]["instance_id"]: b"unit schema original, no acceptance",
        value["method_profile_reference"]["instance_id"]: b"unit method original, no method truth",
        value["accepted_facts_reference"]["instance_id"]: b"unit facts original, no authentication",
    }
    replacements = {
        value[field]["digest"]: "sha256:"
        + hashlib.sha256(external_bytes[value[field]["instance_id"]]).hexdigest()
        for field in ("schema_reference", "method_profile_reference", "accepted_facts_reference")
    }
    value = _replace_fixture_digests(value, replacements)
    replacement_projections: dict[str, str] = {}
    for role in ("must", "may"):
        replacement_projections[value[role + "_graph_digest"]] = _digest(
            "agent-assure:matching-graph/v1", value[role + "_graph"]
        )
    certificate = value["canonical_certificate"]
    histories = []
    for field in ("failing_witness", "passing_witness"):
        if certificate.get(field) is not None:
            histories.append(certificate[field])
    candidates = certificate.get("fallback_candidates")
    if candidates is not None:
        histories.extend(candidates["candidates"])
    for witness in histories:
        replacement_projections[witness["history_digest"]] = _digest(
            "agent-assure:matching-history-witness/v1", witness["history_projection"]
        )
    value = _replace_fixture_digests(value, replacement_projections)
    candidates = value["canonical_certificate"].get("fallback_candidates")
    if candidates is not None:
        old = value["canonical_certificate"]["fallback_candidate_set_digest"]
        value = _replace_fixture_digests(
            value, {old: _digest("agent-assure:matching-witness-candidate-set/v1", candidates)}
        )
    if external_domain:
        pending = [value]
        while pending:
            item = pending.pop()
            if type(item) is dict:
                if item.get("kind") == "external" and item.get("dependency_kind") == "method":
                    item.update(
                        digest_basis="domain-separated-projection",
                        projection_domain="unit-unsupported-method-domain/v1",
                    )
                pending.extend(item.values())
            elif type(item) is list:
                pending.extend(item)
    graph = value["dependency_graph"]
    for node in graph["nodes"]:
        node["dependencies"] = sorted(node["dependencies"], key=_canonical)
    value["dependency_graph"] = _graph(
        "approval-allocation-proof-bundle/v1", graph["subject"]["dependencies"], graph["nodes"]
    )
    if lineage:
        value["dependency_graph"]["subject"]["lineage_positions"] = [
            {
                "scope": {"scope_kind": "series", "scope_id": "unit-unproved-lineage"},
                "index": 0,
            }
        ]
    value["proof_bundle_digest"] = _digest(
        "agent-assure:approval-allocation-proof-bundle/v1", value
    )
    expected = {
        "kind": "contract",
        "contract_id": value["contract_id"],
        "instance_id": value["bundle_id"],
        "digest": value["proof_bundle_digest"],
    }
    domains = {
        "complete-pair-universe/v1": "agent-assure:complete-pair-universe/v1",
        "matching-graph/v1": "agent-assure:matching-graph/v1",
        "matching-history-projection/v1": "agent-assure:matching-history-witness/v1",
        "matching-witness-candidate-set/v1": "agent-assure:matching-witness-candidate-set/v1",
    }
    payloads = {}
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            contract = item.get("contract_id")
            if contract in domains:
                reference = {
                    "kind": "projection",
                    "projection_id": contract,
                    "digest": _digest(domains[contract], item),
                }
                payloads[_canonical(reference)] = json.dumps(item, indent=1).encode()
            elif item.get("identity_contract_id") == "source-event-identity/v1":
                digest = _digest("agent-assure:source-event-identity/v1", item)
                reference = {
                    "kind": "contract",
                    "contract_id": "source-event-identity/v1",
                    "instance_id": digest,
                    "digest": digest,
                }
                payloads[_canonical(reference)] = json.dumps(item, indent=1).encode()
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
    originals = []
    for node in value["dependency_graph"]["nodes"]:
        reference = node["reference"]
        key = _canonical(reference)
        original = (
            external_bytes[reference["instance_id"]]
            if reference["kind"] == "external"
            else payloads[key]
        )
        originals.append((key, original))
    return {
        "wire": value,
        "raw": _canonical(value),
        "expected": expected,
        "scope": value["scope_digest"],
        "originals": tuple(originals),
    }


def _inspect_content(case: dict[str, Any], **changes: Any) -> Any:
    arguments = dict(
        expected_bundle_reference=case["expected"],
        expected_scope_digest=case["scope"],
        node_originals=case["originals"],
    )
    arguments.update(changes)
    return inspect_matching_original_content(case["raw"], **arguments)


@pytest.mark.parametrize(
    "factory",
    (
        _bundle_projection,
        _middle_bundle_projection,
        _middle_fallback_bundle_projection,
    ),
)
def test_matching_raw_originals_measure_full_supported_slice_without_resolver_authority(
    factory: Any,
) -> None:
    case = _raw_original_fixture(factory)
    before = copy.deepcopy(case)
    result = _inspect_content(case)
    assert result.canonical_subject_reference_bytes == _canonical(case["expected"])
    assert result.subject_original_bytes == len(case["raw"])
    assert result.subject_original_sha256 == "sha256:" + hashlib.sha256(case["raw"]).hexdigest()
    assert result.payload_occurrences == len(
        AuthorizationProofBundle.model_validate(
            case["wire"]
        ).extract_matching_payload_dependencies()
    )
    assert [
        (row.canonical_reference_bytes, row.original_bytes, row.original_sha256)
        for row in result.node_originals
    ] == [
        (key, len(raw), "sha256:" + hashlib.sha256(raw).hexdigest())
        for key, raw in sorted(case["originals"])
    ]
    assert case == before
    assert not hasattr(result, "verify_subject") and not hasattr(result, "verify_historical")
    assert not hasattr(result, "accepted") and not hasattr(result, "verified")


@pytest.mark.parametrize("change", ("omitted", "extra", "duplicate", "alias", "swapped_source"))
def test_matching_raw_original_roster_cannot_be_repaired_or_coalesced(change: str) -> None:
    case = _raw_original_fixture()
    rows = list(case["originals"])
    if change == "omitted":
        rows.pop()
    elif change == "extra":
        rows.append((b'{"kind":"unsupported"}', b"unrelated original"))
    elif change == "duplicate":
        rows.append(rows[0])
    elif change == "alias":
        key, raw = rows[0]
        rows[0] = (b" " + key, raw)
    else:
        identities = [
            index
            for index, (key, _) in enumerate(rows)
            if json.loads(key).get("contract_id") == "source-event-identity/v1"
        ]
        assert len(identities) == 2
        left, right = identities
        rows[left], rows[right] = (rows[left][0], rows[right][1]), (rows[right][0], rows[left][1])
    with pytest.raises(ValueError):
        _inspect_content(case, node_originals=tuple(rows))


@pytest.mark.parametrize("change", ("raw_duplicate", "original_duplicate", "source_field_alias"))
def test_matching_raw_original_JSON_is_duplicate_safe_and_closed(change: str) -> None:
    case = _raw_original_fixture()
    if change == "raw_duplicate":
        case["raw"] = b'{"bundle_id":"subject-fixture",' + case["raw"][1:]
    else:
        rows = list(case["originals"])
        index = next(
            index
            for index, (key, _) in enumerate(rows)
            if json.loads(key).get("contract_id") == "source-event-identity/v1"
        )
        key, raw = rows[index]
        if change == "original_duplicate":
            identity = json.loads(raw)
            raw = b'{"event_id":' + _canonical(identity["event_id"]) + b"," + raw[1:]
        else:
            raw = raw.replace(b'"producer_id"', b'"producerId"')
        rows[index] = (key, raw)
        case["originals"] = tuple(rows)
    with pytest.raises(ValueError):
        _inspect_content(case)


@pytest.mark.parametrize("change", ("subject", "scope", "digest", "other_contract"))
def test_matching_raw_original_expected_context_is_independent(change: str) -> None:
    case = _raw_original_fixture()
    expected = copy.deepcopy(case["expected"])
    scope = case["scope"]
    if change == "subject":
        expected["instance_id"] = "another-subject"
    elif change == "scope":
        scope = "sha256:" + "f" * 64
    elif change == "digest":
        expected["digest"] = "sha256:" + "f" * 64
    else:
        expected["contract_id"] = "authorization-artifact/v1"
    with pytest.raises(ValueError):
        _inspect_content(case, expected_bundle_reference=expected, expected_scope_digest=scope)


def test_matching_raw_original_external_projection_domain_and_lineage_stay_unsupported() -> None:
    for case in (_raw_original_fixture(external_domain=True), _raw_original_fixture(lineage=True)):
        with pytest.raises(ValueError):
            _inspect_content(case)


def test_matching_raw_original_budget_and_opaque_flags_never_replace_actual_bytes() -> None:
    case = _raw_original_fixture()
    key, _ = case["originals"][0]
    with pytest.raises(ValueError):
        _inspect_content(case, node_originals=((key, True),))
    with pytest.raises(ValueError):
        _inspect_content(case, node_originals=((key, b"x" * (8 * 1024 * 1024)),))
    with pytest.raises(ValueError):
        inspect_matching_original_content(
            b"[" * 33 + b"]" * 33,
            expected_bundle_reference=case["expected"],
            expected_scope_digest=case["scope"],
            node_originals=case["originals"],
        )
