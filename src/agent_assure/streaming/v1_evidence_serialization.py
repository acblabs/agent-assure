"""Serialize the bounded EVID reference result against the accepted D wire root.

All source/method/schema references here bind exact caller-supplied bytes only.
They do not authenticate their source, admit the edge uncertainty method, or
make an authorization-bearing record. ASCII seed projections are diagnostic and
separate from the typed source-event-identity production schema.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Final, Literal, cast

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import (
    authorization_proof_bundle_digest,
    complete_pair_universe_digest,
    inspect_v1_original_content,
    matching_graph_digest,
    matching_history_digest,
    matching_witness_candidate_set_digest,
)
from agent_assure.schema.v1_authorization import (
    MATCHING_MAX_CANDIDATES,
    MATCHING_MAX_TEXT_BYTES,
    AuthorizationProofBundle,
    MatchingOriginalContentReadback,
    inspect_matching_original_content,
)
from agent_assure.schema.v1_base import V1_WRITER_SCHEMA_VERSION, require_bounded_wire_value
from agent_assure.schema.v1_identity import SourceEventIdentity
from agent_assure.streaming.v1_temporal_oracle import (
    DEFAULT_LIMITS,
    MAX_VERTICES,
    BoxResult,
    Edge,
    HallCertificate,
    MatchingProblem,
    MaximumMatching,
    OracleLimits,
    OracleResourceLimit,
    Order,
    Vertex,
    WitnessClass,
    canonical_pair_order,
    evaluate_box,
)

PROOF_CONTRACT: Final = "approval-allocation-proof-bundle/v1"
TYPED_DOMAIN: Final = "strict-precedence-only/v1"
REFERENCE_DOMAIN: Final = "all-linear-extensions-of-accepted-order/v1"
MAX_FACT_BYTES: Final = 65_536
ASCII_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
SHA256: Final = re.compile(r"sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class ProofContext:
    """Opaque external exact-byte anchors; no admitted verifier context is implied."""

    bundle_id: str
    subject_id: str
    scope_digest: str
    facts_instance_id: str
    method_instance_id: str
    schema_instance_id: str
    method_bytes: bytes
    schema_bytes: bytes


@dataclass(frozen=True)
class SerializedMatchingProof:
    bundle_bytes: bytes
    bundle_sha256: str
    proof_bundle_digest: str
    expected_reference_bytes: bytes
    node_originals: tuple[tuple[bytes, bytes], ...]
    authorization_effect: Literal["none"] = "none"


def _raw_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _digest(domain: str, value: object) -> str:
    return _raw_digest(b"agent-assure:" + domain.encode("ascii") + b"\x00" + canonical_bytes(value))


def _pin(raw: bytes, expected: str, maximum: int) -> None:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise ValueError("bounded exact nonempty original bytes required")
    if (
        type(expected) is not str
        or SHA256.fullmatch(expected) is None
        or _raw_digest(raw) != expected
    ):
        raise ValueError("actual source bytes differ from independent digest")


def _strict_facts_json(raw: bytes) -> dict[str, Any]:
    """Reject duplicates and noncanonical/repaired facts bytes at the local adapter."""

    def pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in rows:
            if key in result:
                raise ValueError("duplicate field in supplied matching facts")
            result[key] = value
        return result

    def reject_number(_: str) -> object:
        raise ValueError("the local matching-facts profile has no numeric fields")

    try:
        value = json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=pairs,
            parse_int=reject_number,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid bounded matching facts JSON") from exc
    require_bounded_wire_value(value, plain_json_only=True)
    if type(value) is not dict or canonical_bytes(value) != raw:
        raise ValueError("matching facts need exact canonical JSON object bytes")
    return cast(dict[str, Any], value)


def _vertex_key(value: object) -> Vertex:
    if type(value) is not list or len(value) != 2 or value[0] not in ("action", "approval"):
        raise ValueError("expected a typed action/approval vertex key")
    identity = value[1]
    if type(identity) is not dict or set(identity) != {
        "identity_contract_id",
        "run_id",
        "producer_id",
        "producer_epoch",
        "event_id",
    }:
        raise ValueError("expected exact five-field identity")
    validated = SourceEventIdentity.model_validate(identity)
    if canonical_bytes(identity) != canonical_bytes(validated.model_dump(mode="json")):
        raise ValueError("source identity was repaired")
    return canonical_bytes([value[0], identity])


def _typed_problem(
    raw_facts: bytes, expected_facts_digest: str, *, complete_pair_universe: bool
) -> MatchingProblem:
    _pin(raw_facts, expected_facts_digest, MAX_FACT_BYTES)
    value = _strict_facts_json(raw_facts)
    required = {"vertex_keys", "fixed_non_order_eligible_pairs", "accepted_precedence"}
    if not required <= set(value) or set(value) - required - {"synthetic_fixture"}:
        raise ValueError("unknown local matching-facts profile")
    if "synthetic_fixture" in value and (
        type(value["synthetic_fixture"]) is not str or not value["synthetic_fixture"]
    ):
        raise ValueError("invalid synthetic fixture label")
    if any(type(value[name]) is not list for name in required):
        raise ValueError("matching facts rows must be explicit arrays")
    if len(value["vertex_keys"]) > MAX_VERTICES or any(
        len(value[name]) > MAX_VERTICES**2
        for name in ("fixed_non_order_eligible_pairs", "accepted_precedence")
    ):
        raise OracleResourceLimit("typed matching facts row cap exhausted; no conclusion")
    approvals: list[Vertex] = []
    actions: list[Vertex] = []
    identities: set[bytes] = set()
    runs: set[str] = set()
    for vertex in value["vertex_keys"]:
        key = _vertex_key(vertex)
        identity = canonical_bytes(vertex[1])
        if identity in identities:
            raise ValueError("one source identity cannot create multiple local order vertices")
        identities.add(identity)
        runs.add(vertex[1]["run_id"])
        (approvals if vertex[0] == "approval" else actions).append(key)
    if len(runs) > 1:
        raise ValueError("bounded local matching facts require a single run")

    def edges(name: str) -> tuple[Edge, ...]:
        result: list[Edge] = []
        for row in value[name]:
            if type(row) is not list or len(row) != 2:
                raise ValueError("invalid local matching facts edge")
            result.append((_vertex_key(row[0]), _vertex_key(row[1])))
        return tuple(result)

    return MatchingProblem(
        tuple(approvals),
        tuple(actions),
        edges("fixed_non_order_eligible_pairs"),
        edges("accepted_precedence"),
        complete_pair_universe,
    )


def _values(keys: Order) -> list[Any]:
    return [json.loads(key) for key in keys]


def _pairs(edges: tuple[Edge, ...] | frozenset[Edge]) -> list[Any]:
    return [_values(pair) for pair in canonical_pair_order(edges)]


@dataclass(frozen=True)
class _ProjectionData:
    universe: dict[str, Any]
    universe_digest: str
    must: dict[str, Any]
    must_digest: str
    may: dict[str, Any]
    may_digest: str
    certificate: dict[str, Any]


def _materialize(
    problem: MatchingProblem,
    result: BoxResult,
    accepted_facts_digest: str,
    *,
    identity_contract: str,
    completion_domain: str,
) -> _ProjectionData:
    approvals = _values(tuple(sorted(problem.approval_keys)))
    actions = _values(tuple(sorted(problem.action_keys)))
    universe = {
        "contract_id": "complete-pair-universe/v1",
        "approval_use_semantics": "allocation_feasibility",
        "edge_uncertainty_contract_id": TYPED_DOMAIN,
        "vertex_identity_contract_id": identity_contract,
        "approval_vertex_keys": approvals,
        "action_vertex_keys": actions,
        "fixed_non_order_eligible_pairs": _pairs(problem.fixed_pairs),
        "omitted_pairs_semantics": "fixed_ineligible",
        "fixed_pair_universe_complete": True,
    }
    universe_digest = _digest("complete-pair-universe/v1", universe)

    def graph(role: str, edges: frozenset[Edge]) -> dict[str, Any]:
        return {
            "contract_id": "matching-graph/v1",
            "graph_role": role,
            "accepted_facts_digest": accepted_facts_digest,
            "fixed_pair_universe_digest": universe_digest,
            "approval_vertex_keys": approvals,
            "action_vertex_keys": actions,
            "edges": _pairs(edges),
        }

    must, may = graph("must", result.must), graph("may", result.may)
    must_digest = _digest("matching-graph/v1", must)
    may_digest = _digest("matching-graph/v1", may)

    def matching(role: str, digest: str, data: MaximumMatching) -> dict[str, Any]:
        return {"graph_role": role, "graph_digest": digest, "matching": _pairs(data.edges)}

    def hall(role: str, digest: str, data: HallCertificate | None) -> dict[str, Any]:
        if data is None:
            raise AssertionError("required Hall obstruction absent")
        return {
            "graph_role": role,
            "graph_digest": digest,
            "actions": _values(data.actions),
            "neighbors": _values(data.neighbors),
            "deficiency": data.deficiency,
        }

    checked_history_classes = {history.order: history.passes for history in result.histories}

    def witness(order: Order, witness_class: WitnessClass) -> dict[str, Any]:
        history = {
            "contract_id": "matching-history-projection/v1",
            "completion_domain_id": completion_domain,
            "accepted_facts_digest": accepted_facts_digest,
            "fixed_pair_universe_digest": universe_digest,
            "ordered_vertex_keys": _values(order),
        }
        if (witness_class == "passing") != checked_history_classes[order]:
            raise AssertionError("witness class differs from independent assignment enumeration")
        return {
            "witness_class": witness_class,
            "history_projection": history,
            "history_digest": _digest("matching-history-witness/v1", history),
        }

    certificate: dict[str, Any]
    if result.basis == "must-saturation":
        certificate = {
            "kind": result.basis,
            "must_matching": matching("must", must_digest, result.must_matching),
        }
    elif result.basis == "may-deficiency":
        certificate = {
            "kind": result.basis,
            "may_deficiency": hall("may", may_digest, result.may_deficiency),
        }
    else:
        cycles = []
        candidates: list[dict[str, Any]] = []
        direct: dict[str, dict[str, Any] | None] = {}
        extrema: tuple[tuple[str, WitnessClass, Order | None, Order | None], ...] = (
            ("must", "failing", result.must_order, result.must_cycle),
            ("may", "passing", result.may_order, result.may_cycle),
        )
        for role, witness_class, order, cycle in extrema:
            if order is not None:
                direct[witness_class] = witness(order, witness_class)
            else:
                assert cycle is not None
                cycles.append({"graph_role": role, "vertices": _values(cycle)})
                # The local bounded producer's candidate set is exhaustive for
                # precisely the unrealizable class(es), not a claimed admission.
                eligible_orders = [
                    h.order for h in result.histories if h.passes == (witness_class == "passing")
                ]
                if len(candidates) + len(eligible_orders) > MATCHING_MAX_CANDIDATES:
                    raise OracleResourceLimit("wire witness-candidate cap exhausted")
                if sum(sum(map(len, history)) for history in eligible_orders) > (
                    MATCHING_MAX_TEXT_BYTES
                ):
                    raise OracleResourceLimit("wire witness-candidate byte work cap exhausted")
                eligible = [witness(order, witness_class) for order in eligible_orders]
                candidates.extend(eligible)
                direct[witness_class] = min(eligible, key=_candidate_key) if eligible else None
        if len(candidates) > MATCHING_MAX_CANDIDATES:
            raise OracleResourceLimit("wire witness-candidate cap exhausted; no serialized result")
        candidates.sort(key=_candidate_key)
        candidate_set = (
            {
                "contract_id": "matching-witness-candidate-set/v1",
                "completion_domain_id": completion_domain,
                "accepted_facts_digest": accepted_facts_digest,
                "fixed_pair_universe_digest": universe_digest,
                "candidates": candidates,
            }
            if candidates
            else None
        )
        complete = direct["failing"] is not None and direct["passing"] is not None
        if complete != (result.completeness == "mixed_exact"):
            raise AssertionError("witness completeness differs from independent oracle")
        certificate = {
            "kind": result.basis,
            "must_deficiency": hall("must", must_digest, result.must_deficiency),
            "may_matching": matching("may", may_digest, result.may_matching),
            "unresolved_pairs": _pairs(result.may - result.must),
            "failing_witness": direct["failing"],
            "passing_witness": direct["passing"],
            "cycles": cycles,
            "fallback_candidates": candidate_set,
            "fallback_candidate_set_digest": (
                _digest("matching-witness-candidate-set/v1", candidate_set)
                if candidate_set is not None
                else None
            ),
            "method_completeness": "complete" if complete else "incomplete",
            "reason_code": None if complete else "PARTIAL_MATCHING_DOMAIN_UNSUPPORTED",
        }
    return _ProjectionData(
        universe, universe_digest, must, must_digest, may, may_digest, certificate
    )


def _candidate_key(value: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
    return (
        value["witness_class"].encode("ascii"),
        bytes.fromhex(value["history_digest"].removeprefix("sha256:")),
        canonical_bytes(value["history_projection"]),
    )


def evaluate_ascii_subprobe(value: dict[str, Any]) -> dict[str, Any]:
    """Return diagnostic fields exactly matching the retained ASCII seed vectors."""
    if type(value) is not dict or set(value) != {
        "id",
        "accepted_facts_digest",
        "matching_method_id",
        "edge_uncertainty_contract_id",
        "approval_ids",
        "action_ids",
        "fixed_non_order_eligible_pairs",
        "fixed_pair_universe_digest",
        "happens_before",
    }:
        raise ValueError("unknown ASCII reference subprobe fields")
    if value["matching_method_id"] != "edge-monotone-box/v1" or (
        value["edge_uncertainty_contract_id"] != TYPED_DOMAIN
    ):
        raise ValueError("unsupported matching subprobe method or domain")
    facts_digest = value["accepted_facts_digest"]
    if type(facts_digest) is not str or SHA256.fullmatch(facts_digest) is None:
        raise ValueError("expected ASCII subprobe fact commitment")
    if any(
        type(value[field]) is not list
        for field in (
            "approval_ids",
            "action_ids",
            "fixed_non_order_eligible_pairs",
            "happens_before",
        )
    ):
        raise ValueError("expected ASCII vertex and edge arrays")
    if len(value["approval_ids"]) + len(value["action_ids"]) > MAX_VERTICES or any(
        len(value[field]) > MAX_VERTICES**2
        for field in ("fixed_non_order_eligible_pairs", "happens_before")
    ):
        raise OracleResourceLimit("ASCII matching row cap exhausted; no conclusion")
    keys: dict[str, Vertex] = {}
    approvals: list[Vertex] = []
    actions: list[Vertex] = []
    for kind, field, output in (
        ("approval", "approval_ids", approvals),
        ("action", "action_ids", actions),
    ):
        for label in value[field]:
            if type(label) is not str or ASCII_ID.fullmatch(label) is None or label in keys:
                raise ValueError("malformed or duplicate ASCII vertex identity")
            keys[label] = canonical_bytes([kind, label])
            output.append(keys[label])

    def rows(name: str) -> tuple[Edge, ...]:
        result: list[Edge] = []
        for row in value[name]:
            if (
                type(row) is not list
                or len(row) != 2
                or any(type(label) is not str or label not in keys for label in row)
            ):
                raise ValueError("invalid ASCII edge identity")
            result.append((keys[row[0]], keys[row[1]]))
        return tuple(result)

    problem = MatchingProblem(
        tuple(approvals),
        tuple(actions),
        rows("fixed_non_order_eligible_pairs"),
        rows("happens_before"),
        True,
    )
    result = evaluate_box(problem)
    data = _materialize(
        problem,
        result,
        facts_digest,
        identity_contract="ascii-unique-identifiers/v1",
        completion_domain=REFERENCE_DOMAIN,
    )
    if data.universe_digest != value["fixed_pair_universe_digest"]:
        raise ValueError("reference pair universe digest differs")
    cert = data.certificate
    view: dict[str, Any] = {
        "completion_oracle_conclusion": result.completion_oracle_conclusion,
        "conclusion": result.conclusion,
        "method_completeness": result.completeness,
    }

    def matching(rows: list[Any]) -> list[list[str]]:
        return [[row[1][1], row[0][1]] for row in rows]

    def deficiency(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "actions": [v[1] for v in row["actions"]],
            "neighbors": [v[1] for v in row["neighbors"]],
            "deficiency": row["deficiency"],
        }

    if result.basis == "must-saturation":
        view.update(
            classification_basis="must_saturates",
            must_extremum_realizable=result.must_order is not None,
            saturating_matching=matching(cert["must_matching"]["matching"]),
        )
    elif result.basis == "may-deficiency":
        view.update(
            classification_basis="may_hall_deficiency",
            may_extremum_realizable=result.may_order is not None,
            hall_deficiency=deficiency(cert["may_deficiency"]),
        )
    else:
        view.update(
            must_extremum_realizable=result.must_order is not None,
            may_extremum_realizable=result.may_order is not None,
        )
        if result.completeness == "incomplete":
            view.update(
                classification_basis="box_method_incomplete",
                reason="PARTIAL_MATCHING_DOMAIN_UNSUPPORTED",
            )
        else:
            selection = {}
            view.update(
                classification_basis="admissible_mixed_witnesses",
                must_hall_deficiency=deficiency(cert["must_deficiency"]),
                may_saturating_matching=matching(cert["may_matching"]["matching"]),
            )
            for witness_class, extremum, direct in (
                ("failing", "must", result.must_order),
                ("passing", "may", result.may_order),
            ):
                witness = cert[witness_class + "_witness"]
                view[witness_class + "_history_digest"] = witness["history_digest"]
                view[witness_class + "_history_order"] = [
                    v[1] for v in witness["history_projection"]["ordered_vertex_keys"]
                ]
                selection[witness_class] = (
                    f"canonical_{extremum}_extremum"
                    if direct is not None
                    else "minimum_digest_then_bytes"
                )
            view["witness_selection"] = selection
            if cert["fallback_candidate_set_digest"] is not None:
                view["matching_witness_candidate_set_digest"] = cert[
                    "fallback_candidate_set_digest"
                ]

    return view


def _reference(role: str, instance: str, original: bytes) -> dict[str, Any]:
    return {
        "kind": "external",
        "dependency_kind": role,
        "instance_id": instance,
        "digest": _raw_digest(original),
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }


def _projection_ref(projection_id: str, digest: str) -> dict[str, Any]:
    return {"kind": "projection", "projection_id": projection_id, "digest": digest}


def _contract_ref(contract_id: str, instance_id: str, digest: str) -> dict[str, Any]:
    return {
        "kind": "contract",
        "contract_id": contract_id,
        "instance_id": instance_id,
        "digest": digest,
    }


def _dep(target: dict[str, Any], *, current: bool = False) -> dict[str, Any]:
    if target["kind"] == "external":
        return {"kind": "external", "target": target, "binding_role": target["dependency_kind"]}
    return {"kind": "current" if current else "projection", "target": target}


def _ordered(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique = {canonical_bytes(row): row for row in rows}
    return [unique[key] for key in sorted(unique)]


def _build_graph(
    problem: MatchingProblem,
    data: _ProjectionData,
    context: ProofContext,
    facts: bytes,
    external: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
) -> tuple[dict[str, Any], tuple[tuple[bytes, bytes], ...]]:
    facts_ref, method_ref, schema_ref = external
    nodes: dict[bytes, dict[str, Any]] = {}
    originals: dict[bytes, bytes] = {}
    actual_original_bytes = 0

    def node(
        reference: dict[str, Any],
        original: bytes,
        dependencies: list[dict[str, Any]],
        scope: str | None,
    ) -> None:
        nonlocal actual_original_bytes
        key = canonical_bytes(reference)
        value = {
            "reference": reference,
            "scope_digest": scope,
            "lineage_positions": [],
            "dependencies": _ordered(dependencies),
        }
        if key in nodes and (nodes[key] != value or originals[key] != original):
            raise ValueError("conflicting projection reference bytes")
        if key not in nodes:
            actual_original_bytes += len(key) + len(original)
            if actual_original_bytes > MATCHING_MAX_TEXT_BYTES:
                raise OracleResourceLimit("proof node original byte work cap exhausted")
        nodes[key], originals[key] = value, original

    for reference, original in zip(
        external, (facts, context.method_bytes, context.schema_bytes), strict=True
    ):
        node(reference, original, [], None)

    identities: list[dict[str, Any]] = []
    for key in problem.vertices:
        identity = json.loads(key)[1]
        digest = _digest("source-event-identity/v1", identity)
        reference = _contract_ref("source-event-identity/v1", digest, digest)
        identities.append(reference)
        node(reference, canonical_bytes(identity), [_dep(schema_ref)], context.scope_digest)
    identities = _ordered(identities)
    identity_bindings = [_dep(identity) for identity in identities]
    universe = _projection_ref("complete-pair-universe/v1", data.universe_digest)
    node(
        universe,
        canonical_bytes(data.universe),
        [_dep(schema_ref), *identity_bindings],
        context.scope_digest,
    )
    projections = [universe]
    graph_deps = [_dep(schema_ref), _dep(facts_ref), _dep(universe), *identity_bindings]
    for graph_value, digest in ((data.must, data.must_digest), (data.may, data.may_digest)):
        reference = _projection_ref("matching-graph/v1", digest)
        node(reference, canonical_bytes(graph_value), graph_deps, context.scope_digest)
        projections.append(reference)

    def history(row: dict[str, Any]) -> dict[str, Any]:
        reference = _projection_ref("matching-history-projection/v1", row["history_digest"])
        node(
            reference, canonical_bytes(row["history_projection"]), graph_deps, context.scope_digest
        )
        projections.append(reference)
        return reference

    cert = data.certificate
    if cert["kind"] == "unresolved-middle":
        for field in ("failing_witness", "passing_witness"):
            if cert[field] is not None:
                history(cert[field])
        candidate_set = cert["fallback_candidates"]
        if candidate_set is not None:
            refs = [history(row) for row in candidate_set["candidates"]]
            reference = _projection_ref(
                "matching-witness-candidate-set/v1", cert["fallback_candidate_set_digest"]
            )
            node(
                reference,
                canonical_bytes(candidate_set),
                [_dep(schema_ref), _dep(facts_ref), _dep(universe), *[_dep(r) for r in refs]],
                context.scope_digest,
            )
            projections.append(reference)

    subject_deps = _ordered(
        [
            *[_dep(ref) for ref in external],
            *[_dep(identity, current=True) for identity in identities],
            *[_dep(projection) for projection in projections],
        ]
    )
    subject = {
        "contract_id": PROOF_CONTRACT,
        "instance_id": context.bundle_id,
        "scope_digest": context.scope_digest,
        "lineage_positions": [],
        "dependencies": subject_deps,
    }
    edges = [{"source": {"kind": "subject"}, "dependency": dep} for dep in subject_deps]
    edges.extend(
        {"source": node["reference"], "dependency": dep}
        for node in nodes.values()
        for dep in node["dependencies"]
    )
    graph = {
        "subject": subject,
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": _ordered(edges),
    }
    return graph, tuple((key, originals[key]) for key in sorted(originals))


def serialize_matching_proof(
    raw_facts: bytes,
    *,
    expected_facts_digest: str,
    complete_pair_universe: bool,
    context: ProofContext,
    limits: OracleLimits = DEFAULT_LIMITS,
) -> SerializedMatchingProof:
    """Write one canonical D proof under a bounded, nonauthorizing producer profile."""
    if type(context) is not ProofContext:
        raise ValueError("explicit exact-byte reference context required")
    if (
        any(
            type(v) is not str or not 0 < len(v) <= 512
            for v in (
                context.bundle_id,
                context.subject_id,
                context.facts_instance_id,
                context.method_instance_id,
                context.schema_instance_id,
            )
        )
        or type(context.scope_digest) is not str
        or SHA256.fullmatch(context.scope_digest) is None
    ):
        raise ValueError("invalid proof context")
    for original in (context.method_bytes, context.schema_bytes):
        if type(original) is not bytes or not 0 < len(original) <= MATCHING_MAX_TEXT_BYTES:
            raise ValueError("bounded external original bytes required")
    _pin(raw_facts, expected_facts_digest, MAX_FACT_BYTES)
    if len(raw_facts) + len(context.method_bytes) + len(context.schema_bytes) > (
        MATCHING_MAX_TEXT_BYTES
    ):
        raise OracleResourceLimit("external original aggregate byte work cap exhausted")
    problem = _typed_problem(
        raw_facts, expected_facts_digest, complete_pair_universe=complete_pair_universe
    )
    result = evaluate_box(problem, limits)
    data = _materialize(
        problem,
        result,
        expected_facts_digest,
        identity_contract="source-event-identity/v1",
        completion_domain=TYPED_DOMAIN,
    )
    # Recompute via D-owned typed projection APIs, independently of our hashes.
    if data.universe_digest != complete_pair_universe_digest(data.universe) or (
        data.must_digest != matching_graph_digest(data.must)
        or data.may_digest != matching_graph_digest(data.may)
    ):
        raise AssertionError("local projections differ from accepted D projections")
    cert = data.certificate
    if cert["kind"] == "unresolved-middle":
        for key in ("failing_witness", "passing_witness"):
            row = cert[key]
            if row is not None and row["history_digest"] != matching_history_digest(
                row["history_projection"], graph_context=data.must
            ):
                raise AssertionError("typed D history digest differs")
        candidate_set = cert["fallback_candidates"]
        if candidate_set is not None and cert["fallback_candidate_set_digest"] != (
            matching_witness_candidate_set_digest(candidate_set, graph_context=data.must)
        ):
            raise AssertionError("typed D candidate-set digest differs")
    external = (
        _reference("source-ledger", context.facts_instance_id, raw_facts),
        _reference("method", context.method_instance_id, context.method_bytes),
        _reference("schema", context.schema_instance_id, context.schema_bytes),
    )
    graph, node_originals = _build_graph(problem, data, context, raw_facts, external)
    payload = {
        "contract_id": PROOF_CONTRACT,
        "artifact_kind": "approval-allocation-proof-bundle",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "bundle_id": context.bundle_id,
        "subject_id": context.subject_id,
        "scope_digest": context.scope_digest,
        "method_id": "edge-monotone-box/v1",
        "completion_domain_id": TYPED_DOMAIN,
        "order_algorithm_id": "lexicographic-kahn/v1",
        "cycle_algorithm_id": "ordered-dfs-cycle/v1",
        "certificate_algorithm_id": PROOF_CONTRACT,
        "accepted_facts_digest": expected_facts_digest,
        "accepted_facts_reference": external[0],
        "method_profile_reference": external[1],
        "schema_reference": external[2],
        "pair_universe": data.universe,
        "fixed_pair_universe_digest": data.universe_digest,
        "must_graph": data.must,
        "must_graph_digest": data.must_digest,
        "may_graph": data.may,
        "may_graph_digest": data.may_digest,
        "classification_basis": result.basis,
        "canonical_certificate": cert,
        "dependency_graph": graph,
    }
    # The self-digest field adds exactly 96 ASCII bytes with its JSON delimiter.
    payload_bytes = canonical_bytes(payload)
    original_bytes = sum(len(key) + len(value) for key, value in node_originals)
    if len(payload_bytes) + original_bytes + 96 > MATCHING_MAX_TEXT_BYTES:
        raise OracleResourceLimit("proof aggregate byte work cap exhausted")
    proof_digest = authorization_proof_bundle_digest(payload)
    payload["proof_bundle_digest"] = proof_digest
    validated = AuthorizationProofBundle.model_validate(payload)
    raw = canonical_bytes(payload)
    if canonical_bytes(validated.model_dump(mode="json")) != raw:
        raise ValueError("D DTO did not preserve the exact bounded serialization")
    if len(raw) + sum(len(key) + len(value) for key, value in node_originals) > (
        MATCHING_MAX_TEXT_BYTES
    ):
        raise OracleResourceLimit("original-content aggregate byte cap exhausted")
    return SerializedMatchingProof(
        raw,
        _raw_digest(raw),
        proof_digest,
        canonical_bytes(_contract_ref(PROOF_CONTRACT, context.bundle_id, proof_digest)),
        node_originals,
    )


def verify_matching_proof(
    raw_bundle: bytes,
    *,
    expected_bundle_sha256: str,
    expected_proof_bundle_digest: str,
    raw_facts: bytes,
    expected_facts_digest: str,
    complete_pair_universe: bool,
    context: ProofContext,
    node_originals: tuple[tuple[bytes, bytes], ...],
    limits: OracleLimits = DEFAULT_LIMITS,
) -> MatchingOriginalContentReadback:
    """Check exact original bytes and independently recomputed certificate/graph.

    The local bounded producer emits every fallback candidate in an unrealizable
    class. A different authenticated subset would require another verifier profile;
    this readback does not purport to verify every legal production proof.
    """
    inspect_v1_original_content(
        raw_bundle,
        expected_contract_id=PROOF_CONTRACT,
        expected_original_sha256=expected_bundle_sha256,
        expected_projection_digest=expected_proof_bundle_digest,
    )
    expected = serialize_matching_proof(
        raw_facts,
        expected_facts_digest=expected_facts_digest,
        complete_pair_universe=complete_pair_universe,
        context=context,
        limits=limits,
    )
    if (
        expected.proof_bundle_digest != expected_proof_bundle_digest
        or expected.bundle_bytes != raw_bundle
    ):
        raise ValueError("proof differs from independent canonical certificate/graph recomputation")
    result = inspect_matching_original_content(
        raw_bundle,
        expected_bundle_reference=json.loads(expected.expected_reference_bytes),
        expected_scope_digest=context.scope_digest,
        node_originals=node_originals,
    )
    # The generic D validator measures original ledger/typed payloads even where
    # whitespace differs. This stricter canonical local producer promises exact
    # regeneration of every original; only roster transport order is ignored.
    if dict(node_originals) != dict(expected.node_originals):
        raise ValueError("node originals differ from exact canonical local producer bytes")
    return result
