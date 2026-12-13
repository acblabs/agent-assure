"""Accepted D wire production bytes plus independent mathematical readback."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_authorization import AuthorizationProofBundle
from agent_assure.streaming.v1_evidence_serialization import (
    PROOF_CONTRACT,
    ProofContext,
    SerializedMatchingProof,
    _materialize,
    _typed_problem,
    evaluate_ascii_subprobe,
    serialize_matching_proof,
    verify_matching_proof,
)
from agent_assure.streaming.v1_temporal_oracle import (
    MatchingProblem,
    OracleLimits,
    OracleResourceLimit,
    evaluate_box,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures/v1"
CASES = json.loads((FIXTURES / "evid-03a-cases.json").read_bytes())
FACTS = (FIXTURES / "evid-03a-synthetic-facts.json").read_bytes()
FACTS_DIGEST = CASES["typed_facts_sha256"]
ROOT = Path(__file__).resolve().parents[3]
SCHEMA_BYTES = (
    ROOT / "schemas/v1.0.0rc1/approval-allocation-proof-bundle.schema.json"
).read_bytes()
SCHEMA = json.loads(SCHEMA_BYTES)
ANCHORS = CASES["opaque_synthetic_reference_anchors"]
CONTEXT = ProofContext(
    "synthetic-evid03a-crossed-pair-bundle",
    "synthetic-evid03a-crossed-pair-subject",
    ANCHORS["scope"]["digest"],
    "synthetic-evid03a-source-ledger",
    "synthetic-evid03a-method",
    "synthetic-evid03a-schema",
    ANCHORS["method"]["utf8"].encode(),
    ANCHORS["schema"]["utf8"].encode(),
)


def _digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


@pytest.fixture(scope="module")
def positive() -> SerializedMatchingProof:
    return serialize_matching_proof(
        FACTS,
        expected_facts_digest=FACTS_DIGEST,
        complete_pair_universe=True,
        context=CONTEXT,
    )


def test_reproduce_exact_typed_reference_proof_and_originals(
    positive: SerializedMatchingProof,
) -> None:
    manifest = CASES["typed_vectors"][0]
    original = (FIXTURES / manifest["file"]).read_bytes()
    assert len(original) == manifest["bytes"] == 61_101
    assert positive.bundle_bytes == original
    assert positive.bundle_sha256 == _digest(original) == ("sha256:" + manifest["sha256"])
    assert positive.proof_bundle_digest == manifest["proof_bundle_digest"]
    assert positive.authorization_effect == "none"
    assert _digest(FACTS) == FACTS_DIGEST
    bundle = json.loads(original)
    Draft202012Validator.check_schema(SCHEMA)
    Draft202012Validator(SCHEMA).validate(bundle)
    assert (
        canonical_bytes(AuthorizationProofBundle.model_validate(bundle).model_dump(mode="json"))
        == original
    )
    controls = CASES["typed_projection_controls"]
    assert bundle["fixed_pair_universe_digest"] == controls["universe"]
    assert bundle["must_graph_digest"] == controls["must"]
    assert bundle["may_graph_digest"] == controls["may"]
    cert = bundle["canonical_certificate"]
    assert cert["fallback_candidate_set_digest"] == controls["fallback_candidates"]
    assert cert["passing_witness"]["history_digest"] == controls["pass_history"]
    assert len(bundle["dependency_graph"]["nodes"]) == controls["declared_graph_nodes"] == 14
    assert len(bundle["dependency_graph"]["edges"]) == controls["declared_graph_edges"] == 63
    assert "completion_oracle_conclusion" not in bundle
    readback = verify_matching_proof(
        original,
        expected_bundle_sha256=positive.bundle_sha256,
        expected_proof_bundle_digest=positive.proof_bundle_digest,
        raw_facts=FACTS,
        expected_facts_digest=FACTS_DIGEST,
        complete_pair_universe=True,
        context=CONTEXT,
        node_originals=positive.node_originals,
    )
    assert readback.subject_original_sha256 == positive.bundle_sha256
    assert readback.subject_original_bytes == 61_101
    assert len(readback.node_originals) == 14
    assert readback.payload_occurrences == 116
    # Repeated raw event IDs intentionally remain distinct via the full tuple.
    source_ids = json.loads(FACTS)["vertex_keys"]
    assert len({row[1]["event_id"] for row in source_ids}) == 1
    assert len({canonical_bytes(row[1]) for row in source_ids}) == 4


@pytest.mark.parametrize(
    "case",
    CASES["typed_vectors"][1:],
    ids=[v["expected"] + "-" + v["file"] for v in CASES["typed_vectors"][1:]],
)
def test_exact_negative_fixture_vectors(
    case: dict[str, Any], positive: SerializedMatchingProof
) -> None:
    raw = (FIXTURES / case["file"]).read_bytes()
    assert len(raw) == case["bytes"]
    assert _digest(raw) == "sha256:" + case["sha256"]
    data = json.loads(raw)
    if case["expected"] == "dto_shape_negative":
        with pytest.raises(ValidationError, match="least canonical-key rotation"):
            AuthorizationProofBundle.model_validate(data)
        expected = "least canonical-key rotation"
    else:
        # Both hostile mathematical certificates deliberately pass D shape/hash
        # checks: independent recomputation is a separate obligation.
        AuthorizationProofBundle.model_validate(data)
        expected = "independent canonical certificate/graph recomputation"
    with pytest.raises(ValueError, match=expected):
        verify_matching_proof(
            raw,
            expected_bundle_sha256="sha256:" + case["sha256"],
            expected_proof_bundle_digest=case["proof_bundle_digest"],
            raw_facts=FACTS,
            expected_facts_digest=FACTS_DIGEST,
            complete_pair_universe=True,
            context=CONTEXT,
            node_originals=positive.node_originals,
        )


def _typed_seed(case: dict[str, Any]) -> bytes:
    def vertex(kind: str, label: str) -> list[object]:
        return [
            kind,
            {
                "identity_contract_id": "source-event-identity/v1",
                "run_id": "µ-run",
                "producer_id": label,
                "producer_epoch": "epoch",
                "event_id": "same",
            },
        ]

    keys = {v: vertex("approval", v) for v in case["approval_ids"]}
    keys.update({v: vertex("action", v) for v in case["action_ids"]})
    return canonical_bytes(
        {
            "vertex_keys": list(keys.values()),
            "fixed_non_order_eligible_pairs": [
                [keys[a], keys[e]] for a, e in case["fixed_non_order_eligible_pairs"]
            ],
            "accepted_precedence": [[keys[a], keys[e]] for a, e in case["happens_before"]],
        }
    )


@pytest.mark.parametrize(
    "case",
    CASES["six_reference_cases"],
    ids=[v["input"]["id"] for v in CASES["six_reference_cases"]],
)
def test_six_typed_certificate_branches_and_actual_schema_anchor(case: dict[str, Any]) -> None:
    raw = _typed_seed(case["input"])
    context = replace(
        CONTEXT,
        bundle_id=case["input"]["id"],
        subject_id=case["input"]["id"] + ".subject",
        schema_bytes=SCHEMA_BYTES,
    )
    result = serialize_matching_proof(
        raw, expected_facts_digest=_digest(raw), complete_pair_universe=True, context=context
    )
    bundle = json.loads(result.bundle_bytes)
    assert bundle["schema_reference"]["digest"] == _digest(SCHEMA_BYTES)
    Draft202012Validator(SCHEMA).validate(bundle)
    expected = case["independent_recomputation"]["result"]
    cert = bundle["canonical_certificate"]
    basis = expected["classification_basis"]
    if basis == "must_saturates":
        assert cert["kind"] == "must-saturation"
    elif basis == "may_hall_deficiency":
        assert cert["kind"] == "may-deficiency"
    else:
        assert cert["kind"] == "unresolved-middle"
        assert cert["method_completeness"] == (
            "complete" if expected["method_completeness"] == "mixed_exact" else "incomplete"
        )
        assert cert["reason_code"] == expected.get("reason")
    # Accepted facts must be independently pinned; for equal pins, permuting
    # source rows yields exactly equal typed projected bytes and witness order.
    problem = _typed_problem(raw, _digest(raw), complete_pair_universe=True)
    permuted = MatchingProblem(
        tuple(reversed(problem.approval_keys)),
        tuple(reversed(problem.action_keys)),
        tuple(reversed(problem.fixed_pairs)),
        tuple(reversed(problem.precedence)),
        True,
    )
    materialized = _materialize(
        problem,
        evaluate_box(problem),
        _digest(raw),
        identity_contract="source-event-identity/v1",
        completion_domain="strict-precedence-only/v1",
    )
    reordered = _materialize(
        permuted,
        evaluate_box(permuted),
        _digest(raw),
        identity_contract="source-event-identity/v1",
        completion_domain="strict-precedence-only/v1",
    )
    assert materialized == reordered


def test_permuting_actual_original_facts_requires_new_raw_commitment(
    positive: SerializedMatchingProof,
) -> None:
    facts = json.loads(FACTS)
    for field in ("vertex_keys", "fixed_non_order_eligible_pairs", "accepted_precedence"):
        facts[field].reverse()
    changed = canonical_bytes(facts)
    assert changed != FACTS
    with pytest.raises(ValueError, match="actual source bytes differ"):
        serialize_matching_proof(
            changed,
            expected_facts_digest=FACTS_DIGEST,
            complete_pair_universe=True,
            context=CONTEXT,
        )
    modified = serialize_matching_proof(
        changed,
        expected_facts_digest=_digest(changed),
        complete_pair_universe=True,
        context=CONTEXT,
    )
    assert modified.bundle_sha256 != positive.bundle_sha256
    assert (
        json.loads(modified.bundle_bytes)["fixed_pair_universe_digest"]
        == (json.loads(positive.bundle_bytes)["fixed_pair_universe_digest"])
    )


def test_readback_rejects_wrong_pins_missing_or_mutated_node_originals(
    positive: SerializedMatchingProof,
) -> None:
    common = dict(
        raw_facts=FACTS,
        expected_facts_digest=FACTS_DIGEST,
        complete_pair_universe=True,
        context=CONTEXT,
    )
    with pytest.raises(ValueError, match="raw bytes differ"):
        verify_matching_proof(
            positive.bundle_bytes,
            expected_bundle_sha256="sha256:" + "0" * 64,
            expected_proof_bundle_digest=positive.proof_bundle_digest,
            node_originals=positive.node_originals,
            **common,
        )
    with pytest.raises(ValueError, match="projection digest"):
        verify_matching_proof(
            positive.bundle_bytes,
            expected_bundle_sha256=positive.bundle_sha256,
            expected_proof_bundle_digest="sha256:" + "0" * 64,
            node_originals=positive.node_originals,
            **common,
        )
    for bad in (
        positive.node_originals[:-1],
        (*positive.node_originals, positive.node_originals[0]),
        ((positive.node_originals[0][0], b"{}"), *positive.node_originals[1:]),
    ):
        with pytest.raises(ValueError):
            verify_matching_proof(
                positive.bundle_bytes,
                expected_bundle_sha256=positive.bundle_sha256,
                expected_proof_bundle_digest=positive.proof_bundle_digest,
                node_originals=bad,
                **common,
            )


@pytest.mark.parametrize(
    "change",
    [
        b"",
        b"{}\n",
        b'{"a":"x","a":"y"}',
        b'{"a":7}',
        b'{"a":NaN}',
        b'{"a":',
        b"\xff",
        b"[]",
        b" " * 65_537,
    ],
    ids=[
        "empty",
        "newline",
        "duplicate",
        "number",
        "nan",
        "truncated",
        "utf8",
        "array",
        "resource-cap",
    ],
)
def test_reject_invalid_or_unbounded_original_facts(change: bytes) -> None:
    with pytest.raises(ValueError):
        serialize_matching_proof(
            change,
            expected_facts_digest=_digest(change),
            complete_pair_universe=True,
            context=CONTEXT,
        )


@pytest.mark.parametrize(
    "change",
    [
        "unknown",
        "missing",
        "nonarray",
        "badvertex",
        "badidentity",
        "badschema",
        "badedge",
        "dupe",
        "badlabel",
    ],
)
def test_reject_nonclosed_or_incomplete_typed_fact_profile(change: str) -> None:
    facts = json.loads(FACTS)
    if change == "unknown":
        facts["unknown"] = "x"
    elif change == "missing":
        del facts["accepted_precedence"]
    elif change == "nonarray":
        facts["vertex_keys"] = "x"
    elif change == "badvertex":
        facts["vertex_keys"][0] = ["unknown", "x"]
    elif change == "badidentity":
        facts["vertex_keys"][0][1]["fake"] = "x"
    elif change == "badschema":
        facts["vertex_keys"][0][1]["identity_contract_id"] = "unknown"
    elif change == "badedge":
        facts["accepted_precedence"][0] = ["x"]
    elif change == "dupe":
        facts["vertex_keys"].append(facts["vertex_keys"][0])
    else:
        facts["synthetic_fixture"] = True
    raw = canonical_bytes(facts)
    with pytest.raises(ValueError):
        serialize_matching_proof(
            raw, expected_facts_digest=_digest(raw), complete_pair_universe=True, context=CONTEXT
        )


@pytest.mark.parametrize(
    "context",
    [
        replace(CONTEXT, scope_digest="sha256:invalid"),
        replace(CONTEXT, bundle_id=""),
        replace(CONTEXT, method_bytes=b""),
    ],
)
def test_invalid_context(context: ProofContext) -> None:
    with pytest.raises(ValueError):
        serialize_matching_proof(
            FACTS, expected_facts_digest=FACTS_DIGEST, complete_pair_universe=True, context=context
        )


def test_completeness_and_caps_fail_closed() -> None:
    with pytest.raises(ValueError, match="complete, fixed pair universe"):
        serialize_matching_proof(
            FACTS, expected_facts_digest=FACTS_DIGEST, complete_pair_universe=False, context=CONTEXT
        )
    with pytest.raises(OracleResourceLimit):
        serialize_matching_proof(
            FACTS,
            expected_facts_digest=FACTS_DIGEST,
            complete_pair_universe=True,
            context=CONTEXT,
            limits=OracleLimits(histories=1),
        )


def test_full_event_identity_cannot_be_reused_as_multiple_order_vertices() -> None:
    facts = json.loads(FACTS)
    first, second = facts["vertex_keys"][0], facts["vertex_keys"][-1]
    assert first[0] != second[0]
    second[1] = first[1].copy()
    raw = canonical_bytes(facts)
    with pytest.raises(ValueError, match="one source identity"):
        serialize_matching_proof(
            raw, expected_facts_digest=_digest(raw), complete_pair_universe=True, context=CONTEXT
        )


def test_multiple_runs_and_oversized_row_rosters_unavailable() -> None:
    facts = json.loads(FACTS)
    facts["vertex_keys"][0][1]["run_id"] = "other-run"
    raw = canonical_bytes(facts)
    with pytest.raises(ValueError, match="single run"):
        serialize_matching_proof(
            raw, expected_facts_digest=_digest(raw), complete_pair_universe=True, context=CONTEXT
        )
    facts = json.loads(FACTS)
    facts["vertex_keys"] *= 3
    raw = canonical_bytes(facts)
    with pytest.raises(OracleResourceLimit, match="row cap"):
        serialize_matching_proof(
            raw, expected_facts_digest=_digest(raw), complete_pair_universe=True, context=CONTEXT
        )


def test_ascii_roster_cap_before_converting_vertices() -> None:
    data = dict(CASES["six_reference_cases"][0]["input"])
    data["approval_ids"] = ["a"] * 9
    with pytest.raises(OracleResourceLimit, match="row cap"):
        evaluate_ascii_subprobe(data)


def test_canonical_original_byte_replay_rejects_whitespace_but_not_roster_order(
    positive: SerializedMatchingProof,
) -> None:
    def verify(roster: tuple[tuple[bytes, bytes], ...]) -> object:
        return verify_matching_proof(
            positive.bundle_bytes,
            expected_bundle_sha256=positive.bundle_sha256,
            expected_proof_bundle_digest=positive.proof_bundle_digest,
            raw_facts=FACTS,
            expected_facts_digest=FACTS_DIGEST,
            complete_pair_universe=True,
            context=CONTEXT,
            node_originals=roster,
        )

    assert verify(tuple(reversed(positive.node_originals)))
    altered = list(positive.node_originals)
    idx = next(i for i, (key, _) in enumerate(altered) if json.loads(key)["kind"] == "contract")
    key, original = altered[idx]
    altered[idx] = (key, original + b" ")
    with pytest.raises(ValueError, match="exact canonical local producer bytes"):
        verify(tuple(altered))


def test_aggregate_external_original_work_cap_precedes_graph_construction() -> None:
    context = replace(CONTEXT, schema_bytes=b"x" * (8 * 1024 * 1024))
    with pytest.raises(OracleResourceLimit, match="external original aggregate"):
        serialize_matching_proof(
            FACTS,
            expected_facts_digest=FACTS_DIGEST,
            complete_pair_universe=True,
            context=context,
        )


@pytest.mark.parametrize(
    "change",
    [
        ("matching_method_id", "unknown"),
        ("edge_uncertainty_contract_id", "unknown"),
        ("accepted_facts_digest", "unknown"),
        ("approval_ids", ["a1", "a1"]),
        ("action_ids", ["€"]),
        ("action_ids", "not-array"),
        ("happens_before", [["missing", "e1"]]),
        ("happens_before", "not-array"),
        ("fixed_pair_universe_digest", "sha256:" + "0" * 64),
        ("extra", True),
    ],
)
def test_ascii_reference_adapter_fail_closed(change: tuple[str, Any]) -> None:
    data = dict(CASES["six_reference_cases"][0]["input"])
    data[change[0]] = change[1]
    with pytest.raises(ValueError):
        evaluate_ascii_subprobe(data)


def test_fresh_process_persists_precisely_same_canonical_proof(
    tmp_path: Path,
    positive: SerializedMatchingProof,
) -> None:
    out = tmp_path / "reproduced.json"
    code = """
import json, pathlib, sys
from agent_assure.streaming.v1_evidence_serialization import ProofContext, serialize_matching_proof
fixtures = pathlib.Path(sys.argv[1])
cases = json.loads((fixtures/'evid-03a-cases.json').read_bytes())
a = cases['opaque_synthetic_reference_anchors']
context = ProofContext('synthetic-evid03a-crossed-pair-bundle',
    'synthetic-evid03a-crossed-pair-subject', a['scope']['digest'],
    'synthetic-evid03a-source-ledger', 'synthetic-evid03a-method', 'synthetic-evid03a-schema',
    a['method']['utf8'].encode(), a['schema']['utf8'].encode())
result = serialize_matching_proof((fixtures/'evid-03a-synthetic-facts.json').read_bytes(),
    expected_facts_digest=cases['typed_facts_sha256'], complete_pair_universe=True, context=context)
pathlib.Path(sys.argv[2]).write_bytes(result.bundle_bytes)
"""
    subprocess.run(
        [sys.executable, "-c", code, str(FIXTURES), str(out)],
        check=True,
        timeout=30,
        capture_output=True,
    )
    assert out.read_bytes() == positive.bundle_bytes
    assert json.loads(out.read_bytes())["contract_id"] == PROOF_CONTRACT
