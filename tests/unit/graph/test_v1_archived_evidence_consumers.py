"""Development-wheel consumer validation of archived synthetic 0.6.6 evidence.

All positive examples are existing immutable archive objects. Negative examples
are in-memory local copies, never signed, persisted as release evidence, or
used to execute any assurance method. No current producer is invoked.
"""

from __future__ import annotations

import json
import shutil
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.ci import (
    GateOutcome,
    gate_artifact,
    load_control_efficacy_verifier_policy,
    load_gate_artifact,
)
from agent_assure.reporting.efficacy import (
    load_control_efficacy_report,
    render_control_efficacy_markdown,
)
from agent_assure.reporting.graph import evidence_graph_json_text, load_evidence_graph
from agent_assure.schema.efficacy import (
    ControlEfficacyReport,
    EfficacyStratum,
    OperatorEfficacyOutcome,
    ThreatCoverageItem,
)
from agent_assure.schema.evaluation import EvaluationSummary
from agent_assure.schema.graph import (
    AssuranceEvidenceGraph,
    EvidenceGraphControlEfficacyProjection,
    EvidenceGraphEvidencePayload,
    EvidenceGraphFindingPayload,
)
from agent_assure.schema.packet import EvidencePacket
from agent_assure.schema.run import RunSet

_ROOT = Path(__file__).resolve().parents[3]
_ARCHIVE = _ROOT / "evidence" / "synthetic" / "release-control-efficacy"
_GRAPH = _ARCHIVE / "assurance-evidence-graph.json"
_REPORT = _ARCHIVE / "control-efficacy" / "control-efficacy-report.json"
_PACKET = _ARCHIVE / "evidence-packet.json"
_EVALUATION = _ARCHIVE / "evaluation" / "evaluation-summary.json"


@pytest.fixture(scope="module")
def archived_reader_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Preserve the exact archived hierarchy under the test-owned filesystem root.

    This also permits the actual rooted readers to traverse every ancestor on
    managed Windows hosts where a protected user-profile ancestor is denied.
    The readers, confinement checks, and byte identities remain unchanged.
    """
    root = tmp_path_factory.mktemp("archived-readers")
    destination = root / _ARCHIVE.relative_to(_ROOT)
    shutil.copytree(_ARCHIVE, destination)
    return root


def _reader_path(root: Path, original: Path) -> Path:
    return root / original.relative_to(_ROOT)


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes())
    assert isinstance(value, dict)
    return value


def _evidence_payload(evidence_type: str) -> dict[str, Any]:
    return next(
        node["payload"]
        for node in _load(_GRAPH)["nodes"]
        if node["payload"].get("evidence_type") == evidence_type
    )


def _finding_payload(finding_type: str) -> dict[str, Any]:
    return next(
        node["payload"]
        for node in _load(_GRAPH)["nodes"]
        if node["payload"].get("finding_type") == finding_type
    )


def _checksum_only_test_copy(payload: dict[str, Any], field: str) -> None:
    # This is an intentionally invalid local input fixture. Recalculate only
    # its public checksum so that the semantic validator is exercised instead
    # of failing solely on the first stale checksum. No signature or receipt.
    payload[field] = sha256_hexdigest({key: item for key, item in payload.items() if key != field})


def test_archived_graph_packet_and_efficacy_views_keep_exact_wire_identities(
    archived_reader_root: Path,
) -> None:
    graph = load_evidence_graph(_reader_path(archived_reader_root, _GRAPH))
    report = load_control_efficacy_report(_reader_path(archived_reader_root, _REPORT))
    packet = load_gate_artifact(_reader_path(archived_reader_root, _PACKET))
    evaluation = load_gate_artifact(_reader_path(archived_reader_root, _EVALUATION))
    assert isinstance(packet, EvidencePacket)
    assert isinstance(evaluation, EvaluationSummary)
    assert packet.control_efficacy == report
    assert packet.evaluation == evaluation
    assert graph.graph_digest == packet.evidence_graph_digest
    assert len(graph.nodes) == 57
    assert len(graph.edges) == 129
    assert sha256_hexdigest(graph.model_dump(mode="json", exclude={"graph_digest"})) == (
        graph.graph_digest
    )
    assert json.loads(evidence_graph_json_text(graph)) == _load(_GRAPH)
    assert report.catalog_kill_rate.numerator == report.catalog_kill_rate.denominator == 7
    assert report.threat_challenge_rate.numerator == report.threat_challenge_rate.denominator == 15
    assert report.independent_threat_challenge_rate.numerator == 0
    assert report.independent_threat_challenge_rate.denominator == 15
    assert report.semantic_state.value == "all_evaluated_applicable_caught"
    assert packet.control_efficacy_gate is not None
    assert packet.control_efficacy_gate_profile is not None
    rendered = render_control_efficacy_markdown(
        report,
        gate_decision=packet.control_efficacy_gate,
        gate_profile=packet.control_efficacy_gate_profile,
    )
    assert rendered == _REPORT.with_suffix(".md").read_text(encoding="utf-8")
    assert "not safety, compliance, or certification scores" in rendered
    assert "## Gate-Profile Decision" not in render_control_efficacy_markdown(report)


def test_archived_verifier_consumes_observations_without_inventing_current_authority(
    archived_reader_root: Path,
) -> None:
    summary = load_gate_artifact(_reader_path(archived_reader_root, _EVALUATION))
    report = load_gate_artifact(_reader_path(archived_reader_root, _REPORT))
    packet = load_gate_artifact(_reader_path(archived_reader_root, _PACKET))
    assert isinstance(summary, EvaluationSummary)
    assert isinstance(report, ControlEfficacyReport)
    assert isinstance(packet, EvidencePacket)
    assert gate_artifact(summary).outcome is GateOutcome.pass_
    advisory = gate_artifact(report, strict_efficacy=False)
    assert advisory.outcome is GateOutcome.pass_
    assert advisory.efficacy_verification.value == "advisory"
    strict = gate_artifact(report)
    assert strict.outcome is GateOutcome.invalid and strict.exit_code == 2
    assert "separate verifier-owned efficacy policy" in strict.message
    # Historical policy bytes must not be relabeled with the dev version.
    with pytest.raises(ValueError, match="package version does not match the installed package"):
        load_control_efficacy_verifier_policy(
            _reader_path(archived_reader_root, _ARCHIVE / "controls-mutation.yaml")
        )
    without_root = gate_artifact(packet, strict_efficacy=False)
    assert without_root.outcome is GateOutcome.invalid
    assert "artifact_root or exact snapshots" in without_root.message
    with_root = gate_artifact(packet, artifact_root=archived_reader_root, strict_efficacy=False)
    assert with_root.outcome is GateOutcome.pass_
    assert with_root.efficacy_verification.value == "advisory"


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"require_efficacy": True}, "efficacy"),
        ({"allow_missing_efficacy_for_migration": True}, "migration"),
        ({"require_evidence_sensitivity": True}, "sensitivity"),
        ({"require_stochastic_evidence_sensitivity": True}, "sensitivity"),
        ({"allow_sensitivity_non_verdict": True}, "sensitivity"),
        ({"allow_legacy_unbound_comparison": True}, "comparison"),
    ],
)
def test_evaluation_readback_cannot_expand_its_artifact_scope(
    options: dict[str, object], message: str, archived_reader_root: Path
) -> None:
    result = gate_artifact(
        load_gate_artifact(_reader_path(archived_reader_root, _EVALUATION)), **options
    )
    assert result.outcome is GateOutcome.invalid
    assert result.exit_code == 2
    assert message in result.message


def test_archived_packet_has_no_stochastic_evidence_or_migration_need(
    archived_reader_root: Path,
) -> None:
    packet = load_gate_artifact(_reader_path(archived_reader_root, _PACKET))
    runset = RunSet.model_validate(_load(_ARCHIVE / "runset.json"))
    for options, message in (
        ({"allow_missing_efficacy_for_migration": True}, "migration override is unused"),
        (
            {"allow_missing_efficacy_for_migration": True, "require_efficacy": True},
            "migration override cannot be combined",
        ),
        ({"allow_legacy_unbound_comparison": True}, "legacy"),
        ({"stochastic_source_runsets": (runset, runset)}, "without stochastic evidence"),
    ):
        decision = gate_artifact(packet, artifact_root=archived_reader_root, **options)
        assert decision.outcome is GateOutcome.invalid
        assert decision.exit_code == 2
        assert message in decision.message
    for options in (
        {"require_evidence_sensitivity": True},
        {"require_stochastic_evidence_sensitivity": True},
    ):
        decision = gate_artifact(packet, artifact_root=archived_reader_root, **options)
        assert decision.exit_code != 0
        assert "sensitivity" in decision.message


@pytest.mark.parametrize(
    ("mode", "error"),
    [
        ("node-order", "nodes must use canonical"),
        ("node-duplicate", "node IDs must be unique"),
        ("primary", "primary_subject_node_id must reference"),
        ("edge-order", "edges must use canonical"),
        ("edge-duplicate", "edges must be unique"),
        ("edge-missing-target", "edges cannot reference missing nodes"),
        ("edge-endpoint-kind", "invalid endpoint kinds"),
        ("edge-role", "contradicts its source state or verdict role"),
        ("scope", "exactly one subject scope"),
    ],
)
def test_graph_reader_rejects_invalid_structure_despite_checksum(mode: str, error: str) -> None:
    graph = _load(_GRAPH)
    nodes = graph["nodes"]
    edges = graph["edges"]
    if mode == "node-order":
        nodes.reverse()
    elif mode == "node-duplicate":
        nodes.insert(0, deepcopy(nodes[0]))
    elif mode == "primary":
        graph["primary_subject_node_id"] = next(
            node["node_id"] for node in nodes if node["kind"] == "requirement"
        )
    elif mode == "edge-order":
        edges.reverse()
    elif mode == "edge-duplicate":
        edges.insert(0, deepcopy(edges[0]))
    elif mode == "scope":
        edges.pop(next(index for index, edge in enumerate(edges) if edge["kind"] == "scoped_to"))
    else:
        edge = next(edge for edge in edges if edge["kind"] == "supports")
        if mode == "edge-missing-target":
            edge["target_node_id"] = "requirement:" + "f" * 64
        elif mode == "edge-endpoint-kind":
            edge["target_node_id"] = graph["primary_subject_node_id"]
        else:
            assert mode == "edge-role"
            edge["kind"] = "contradicts"
        edges.sort(key=lambda row: (row["kind"], row["source_node_id"], row["target_node_id"]))
    _checksum_only_test_copy(graph, "graph_digest")
    with pytest.raises(ValidationError, match=error):
        AssuranceEvidenceGraph.model_validate(graph)


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("caught_operator_count", 6, "counts must match state counts"),
        (
            "catalog_kill_rate",
            {"numerator": 6, "denominator": 7, "state": "defined"},
            "catalog rate must match state counts",
        ),
        ("required_survivor_count", 1, "counts must match their identifier sets"),
        (
            "threat_challenge_rate",
            {"numerator": 14, "denominator": 15, "state": "defined"},
            "threat challenge rate must match threat counts",
        ),
        (
            "independent_threat_challenge_rate",
            {"numerator": 1, "denominator": 15, "state": "defined"},
            "independent threat rate must match threat counts",
        ),
        ("semantic_state", "not_evaluated", "semantic state must match counts"),
        ("threat_scope_state", "gap_observed", "threat scope state must match counts"),
        ("required_operator_ids", ["unknown-local-id"], "scopes must be canonical subsets"),
        ("pending_operator_ids", ["unknown-local-id"], "scopes must be canonical subsets"),
        (
            "required_not_evaluated_operator_ids",
            ["unknown-local-id"],
            "diagnostic IDs must remain in their source scopes",
        ),
        (
            "invalid_or_error_operator_ids",
            ["unknown-local-id"],
            "diagnostic IDs must remain in their source scopes",
        ),
    ],
)
def test_efficacy_graph_projection_rejects_inconsistent_count_or_scope(
    field: str, value: object, error: str
) -> None:
    projection = _evidence_payload("control_efficacy")["control_efficacy_projection"]
    projection[field] = value
    if field == "pending_operator_ids":
        # Pending work is semantically indeterminate. Keep that invariant
        # coherent so this test reaches the distinct unknown-scope check.
        projection["semantic_state"] = "indeterminate"
    with pytest.raises(ValidationError, match=error):
        EvidenceGraphControlEfficacyProjection.model_validate(projection)


@pytest.mark.parametrize(
    ("mode", "error"),
    [
        ("operator-order", "identifier sets must be canonical"),
        ("family-order", "invariant-family strata must be canonical"),
        ("independence-order", "independence strata must be complete"),
        ("family-missing", "family strata must be complete"),
        ("selection", "outcomes and pending operators must partition selection"),
        ("invalid-count", "invalid-or-error IDs must match"),
        ("survivor-count", "survivor diagnostic counts cannot exceed"),
        ("stratum-total", "strata must total to state counts"),
        ("eligibility", "independence eligibility must match"),
    ],
)
def test_efficacy_graph_projection_rejects_inconsistent_strata(mode: str, error: str) -> None:
    projection = _evidence_payload("control_efficacy")["control_efficacy_projection"]
    first_id = projection["canonical_operator_ids"][0]
    if mode == "operator-order":
        projection["canonical_operator_ids"].reverse()
    elif mode == "family-order":
        projection["kill_rate_by_invariant_family"].reverse()
    elif mode == "independence-order":
        projection["kill_rate_by_independence_class"].reverse()
    elif mode == "family-missing":
        projection["kill_rate_by_invariant_family"].pop()
    elif mode == "selection":
        projection["selected_operator_ids"] = [first_id]
    elif mode == "invalid-count":
        projection["invalid_or_error_operator_ids"] = [first_id]
    elif mode == "survivor-count":
        projection["required_survivor_count"] = 1
        projection["required_survivor_operator_ids"] = [first_id]
    elif mode == "stratum-total":
        stratum = projection["kill_rate_by_invariant_family"][0]
        stratum["state_counts"]["caught"] = 0
        stratum["kill_rate"] = {
            "numerator": 0,
            "denominator": 0,
            "state": "undefined_zero_denominator",
        }
    else:
        assert mode == "eligibility"
        stratum = projection["kill_rate_by_independence_class"][0]
        stratum["independent_challenge_eligible"] = not stratum["independent_challenge_eligible"]
    with pytest.raises(ValidationError, match=error):
        EvidenceGraphControlEfficacyProjection.model_validate(projection)


@pytest.mark.parametrize(
    ("kind", "field", "value", "error"),
    [
        ("evaluation", "privacy_profile_digest", None, "must be present together"),
        ("evaluation", "evaluation_basis", "stochastic", "belongs exactly to mutation-result"),
        ("evaluation", "verdict_bearing", False, "evaluation evidence state and verdict role"),
        ("evaluation", "state", "contradicted", "evaluation evidence state and verdict role"),
        ("control_efficacy", "control_efficacy_projection", None, "requires exactly one efficacy"),
        ("control_efficacy", "state", "violated", "efficacy evidence state contradicts"),
        ("control_efficacy", "verdict_bearing", False, "efficacy verdict-bearing state"),
        ("gate_profile", "verdict_bearing", True, "state contradicts its declared evidence type"),
        (
            "packet_limitations",
            "state",
            "supported",
            "state contradicts its declared evidence type",
        ),
        (
            "gate_decision",
            "verdict_bearing",
            False,
            "gate-decision evidence state and verdict role",
        ),
    ],
)
def test_archived_evidence_projection_cannot_create_inconsistent_verdict_role(
    kind: str, field: str, value: object, error: str
) -> None:
    payload = _evidence_payload(kind)
    payload[field] = value
    with pytest.raises(ValidationError, match=error):
        EvidenceGraphEvidencePayload.model_validate(payload)


@pytest.mark.parametrize(
    ("kind", "field", "value", "error"),
    [
        ("control_efficacy_outcome", "required", None, "required belongs exactly"),
        ("control_efficacy_outcome", "critical", True, "critical and independently_challenged"),
        ("control_efficacy_outcome", "state", "inconclusive", "mutation outcome state must match"),
        ("control_efficacy_threat", "critical", None, "critical and independently_challenged"),
        ("control_efficacy_threat", "verdict_bearing", False, "efficacy threat state must match"),
        (
            "control_efficacy_threat",
            "independently_challenged",
            True,
            "independent threat flag must match",
        ),
    ],
)
def test_archived_finding_cannot_change_exact_evidence_role(
    kind: str, field: str, value: object, error: str
) -> None:
    payload = _finding_payload(kind)
    payload[field] = value
    with pytest.raises(ValidationError, match=error):
        EvidenceGraphFindingPayload.model_validate(payload)


def test_archived_operator_outcome_nested_validator_rejects_inconsistent_membership() -> None:
    outcome = _load(_REPORT)["operator_outcomes"][0]
    first_threat = outcome["catalog_threat_ids"][0]
    cases = (
        ({"catalog_threat_ids": [first_threat, first_threat]}, "must be unique and canonically"),
        ({"unscoped_catalog_threat_ids": [first_threat]}, "must be disjoint"),
        ({"threat_ids": [], "unscoped_catalog_threat_ids": []}, "must partition catalog"),
        ({"critical_threat_ids": ["unknown-local-id"]}, "must be a subset"),
        ({"present_target_control_ids": ["unknown-local-id"]}, "must be a subset"),
        ({"applicability": "not_evaluated"}, "caught and survived outcomes must be applicable"),
        ({"state": "inapplicable"}, "inapplicable outcomes must have inapplicable"),
        ({"state": "invalid_subject"}, "invalid_subject outcomes must not claim"),
    )
    for updates, error in cases:
        with pytest.raises(ValidationError, match=error):
            OperatorEfficacyOutcome.model_validate({**outcome, **updates})


def test_archived_threat_and_stratum_validate_exact_counts_not_rounded_rates() -> None:
    report = _load(_REPORT)
    threat = next(item for item in report["threat_coverage"] if item["challenging_operator_ids"])
    first = threat["challenging_operator_ids"][0]
    for updates, error in (
        ({"challenging_operator_ids": [first, first]}, "must be unique and canonically"),
        (
            {"independent_challenging_operator_ids": ["unknown-local-id"]},
            "must be challenging operators",
        ),
        ({"applicability": "unknown"}, "non-applicable threats cannot claim"),
    ):
        with pytest.raises(ValidationError, match=error):
            ThreatCoverageItem.model_validate({**threat, **updates})
    stratum = report["kill_rate_by_invariant_family"][0]
    with pytest.raises(ValidationError, match="stratum kill rate does not match"):
        EfficacyStratum.model_validate(
            {
                **stratum,
                "kill_rate": {
                    "numerator": 0,
                    "denominator": 1,
                    "state": "defined",
                },
            }
        )


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("required_operator_ids", [], "operator required flags do not match"),
        ("caught_operator_count", 6, "top-level operator counts do not match"),
        (
            "catalog_kill_rate",
            {"numerator": 6, "denominator": 7, "state": "defined"},
            "catalog kill rate does not match",
        ),
        (
            "required_not_evaluated_operator_ids",
            ["unknown-local-id"],
            "operator diagnostic ID sets do not match",
        ),
        ("required_survivor_count", 1, "required survivor count does not match"),
        ("critical_survivor_count", 1, "critical survivor count does not match"),
        ("semantic_state", "not_evaluated", "semantic state does not match"),
        ("critical_uncovered_threat_count", 1, "threat counts do not match"),
        ("critical_uncovered_threat_ids", ["unknown-local-id"], "IDs do not match coverage"),
        ("unknown_applicability_threat_ids", ["unknown-local-id"], "IDs do not match coverage"),
        ("unscoped_catalog_threat_ids", ["unknown-local-id"], "IDs do not match operator outcomes"),
        ("unscoped_catalog_threat_count", 1, "count does not match its IDs"),
        ("threat_scope_state", "gap_observed", "threat scope state does not match"),
    ],
)
def test_efficacy_report_readback_rejects_semantic_disagreement_despite_checksum(
    field: str, value: object, error: str
) -> None:
    report = _load(_REPORT)
    report[field] = value
    _checksum_only_test_copy(report, "report_digest")
    with pytest.raises(ValidationError, match=error):
        ControlEfficacyReport.model_validate(report)
