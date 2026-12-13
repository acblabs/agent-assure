"""Closed matching projection data; no classifier, writer or authority."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from typing import Annotated, Final, Literal, Self, TypeAlias, cast

from pydantic import (
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    model_validator,
)

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1PositiveCount,
    V1Reason,
    V1Tuple,
    V1UtcTime,
    parse_v1_original_integer,
    raw_v1_root_digest,
    require_bounded_wire_value,
)
from agent_assure.schema.v1_digest_graph import (
    ProjectionId,
    V1ContractReference,
    V1CurrentDependency,
    V1CurrentSubjectReference,
    V1DependencyBinding,
    V1DigestGraph,
    V1DigestReference,
    V1ExternalDependency,
    V1ExternalReference,
    V1HistoricalDependency,
    V1ProjectionDependency,
    V1ProjectionReference,
    _PayloadDependencyOccurrence,
)
from agent_assure.schema.v1_identity import ModelIdentity, SourceEventIdentity

MATCHING_MAX_APPROVALS: Final = 128
MATCHING_MAX_ACTIONS: Final = 128
MATCHING_MAX_PAIRS: Final = 16_384
MATCHING_MAX_CANDIDATES: Final = 256
MATCHING_MAX_DEPTH: Final = 16
MATCHING_MAX_NODES: Final = 262_144
MATCHING_MAX_TEXT_BYTES: Final = 8 * 1024 * 1024

MatchingIdentifier = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=512),
]
MatchingDigest = Annotated[
    str,
    StringConstraints(strict=True, min_length=71, max_length=71, pattern=r"^sha256:[0-9a-f]{64}$"),
]


def _plain_wire(value: object) -> object:
    """Bound the complete plain wire tree, including keys, before any JCS call."""
    pending: list[tuple[object, int, bool]] = [(value, 0, False)]
    active: set[int] = set()
    nodes = text_bytes = 0
    while pending:
        item, depth, leaving = pending.pop()
        if leaving:
            active.remove(id(item))
            continue
        nodes += 1
        if depth > MATCHING_MAX_DEPTH or nodes > MATCHING_MAX_NODES:
            raise ValueError("matching wire depth or node budget exceeded")
        if type(item) is str:
            if len(item) > MATCHING_MAX_TEXT_BYTES - text_bytes:
                raise ValueError("matching wire text budget exceeded")
            for character in item:
                codepoint = ord(character)
                if 0xD800 <= codepoint <= 0xDFFF:
                    raise ValueError("matching wire contains invalid Unicode scalar values")
                if codepoint < 0x80:
                    text_bytes += 1
                elif codepoint < 0x800:
                    text_bytes += 2
                elif codepoint < 0x10000:
                    text_bytes += 3
                else:
                    text_bytes += 4
                if text_bytes > MATCHING_MAX_TEXT_BYTES:
                    raise ValueError("matching wire text budget exceeded")
        elif type(item) is dict or type(item) is list:
            identity = id(item)
            if identity in active:
                raise ValueError("matching wire contains a cyclic container")
            if type(item) is dict:
                mapping = cast(dict[object, object], item)
                if any(type(key) is not str for key in mapping):
                    raise ValueError("matching wire requires plain string field names")
                children = 2 * len(mapping)
            else:
                children = len(cast(list[object], item))
            if nodes + len(pending) + children > MATCHING_MAX_NODES:
                raise ValueError("matching wire node budget exceeded")
            active.add(identity)
            pending.append((item, depth, True))
            if type(item) is dict:
                for key, nested in cast(dict[object, object], item).items():
                    pending.append((key, depth + 1, False))
                    pending.append((nested, depth + 1, False))
            else:
                pending.extend((nested, depth + 1, False) for nested in cast(list[object], item))
        elif type(item) is not bool:
            raise ValueError("matching projections require plain JSON objects, arrays and strings")
    return value


def _wire_array(value: object) -> tuple[object, ...]:
    if type(value) is not list:
        raise ValueError("matching wire arrays must be plain JSON lists")
    return tuple(cast(list[object], value))


def _true_only(value: object) -> object:
    if type(value) is not bool or value is not True:
        raise ValueError("complete pair universe requires the literal boolean true")
    return value


ApprovalVertex: TypeAlias = Annotated[
    tuple[Literal["approval"], SourceEventIdentity],
    BeforeValidator(_wire_array),
]
ActionVertex: TypeAlias = Annotated[
    tuple[Literal["action"], SourceEventIdentity],
    BeforeValidator(_wire_array),
]
MatchingVertex: TypeAlias = ApprovalVertex | ActionVertex
MatchingPair: TypeAlias = Annotated[
    tuple[ApprovalVertex, ActionVertex],
    BeforeValidator(_wire_array),
]
ApprovalVertices: TypeAlias = Annotated[
    tuple[ApprovalVertex, ...],
    BeforeValidator(_wire_array),
    Field(max_length=MATCHING_MAX_APPROVALS, json_schema_extra={"uniqueItems": True}),
]
ActionVertices: TypeAlias = Annotated[
    tuple[ActionVertex, ...],
    BeforeValidator(_wire_array),
    Field(max_length=MATCHING_MAX_ACTIONS, json_schema_extra={"uniqueItems": True}),
]
MatchingPairs: TypeAlias = Annotated[
    tuple[MatchingPair, ...],
    BeforeValidator(_wire_array),
    Field(max_length=MATCHING_MAX_PAIRS, json_schema_extra={"uniqueItems": True}),
]
HistoryVertices: TypeAlias = Annotated[
    tuple[MatchingVertex, ...],
    BeforeValidator(_wire_array),
    Field(
        max_length=MATCHING_MAX_APPROVALS + MATCHING_MAX_ACTIONS,
        json_schema_extra={"uniqueItems": True},
    ),
]


def matching_vertex_key_bytes(vertex: MatchingVertex) -> bytes:
    """One unsigned-byte comparator for already validated immutable vertex data."""
    return canonical_bytes([vertex[0], vertex[1].model_dump(mode="json")])


def _vertex_set(vertices: tuple[MatchingVertex, ...]) -> set[bytes]:
    keys = [matching_vertex_key_bytes(vertex) for vertex in vertices]
    if keys != sorted(set(keys)):
        raise ValueError("matching vertex set must be unique and in canonical byte order")
    return set(keys)


def _check_graph_data(
    approvals: tuple[ApprovalVertex, ...],
    actions: tuple[ActionVertex, ...],
    pairs: tuple[MatchingPair, ...],
) -> None:
    approval_keys, action_keys = _vertex_set(approvals), _vertex_set(actions)
    keys: list[tuple[bytes, bytes]] = []
    for approval, action in pairs:
        approval_key = matching_vertex_key_bytes(approval)
        action_key = matching_vertex_key_bytes(action)
        if approval_key not in approval_keys or action_key not in action_keys:
            raise ValueError("matching pair references a vertex outside the fixed sets")
        keys.append((action_key, approval_key))
    if keys != sorted(set(keys)):
        raise ValueError("matching pairs must be unique and in action-then-approval byte order")


class _MatchingProjection(V1ClosedValue):
    model_config = ConfigDict(revalidate_instances="always")

    @model_validator(mode="before")
    @classmethod
    def require_bounded_plain_wire(cls, value: object) -> object:
        if type(value) is not dict:
            raise ValueError("matching projection requires a plain JSON object")
        return _plain_wire(value)


class CompletePairUniverseProjection(_MatchingProjection):
    """ADR0017's exact projection, not proof that a caller's facts are eligible."""

    contract_id: Literal["complete-pair-universe/v1"]
    approval_use_semantics: Literal["allocation_feasibility"]
    edge_uncertainty_contract_id: MatchingIdentifier
    vertex_identity_contract_id: Literal["source-event-identity/v1"]
    approval_vertex_keys: ApprovalVertices
    action_vertex_keys: ActionVertices
    fixed_non_order_eligible_pairs: MatchingPairs
    omitted_pairs_semantics: Literal["fixed_ineligible"]
    fixed_pair_universe_complete: Annotated[Literal[True], BeforeValidator(_true_only)]

    @model_validator(mode="after")
    def require_canonical_membership(self) -> Self:
        _check_graph_data(
            self.approval_vertex_keys,
            self.action_vertex_keys,
            self.fixed_non_order_eligible_pairs,
        )
        return self


class MatchingGraphProjection(_MatchingProjection):
    contract_id: Literal["matching-graph/v1"]
    graph_role: Literal["must", "may"]
    accepted_facts_digest: MatchingDigest
    fixed_pair_universe_digest: MatchingDigest
    approval_vertex_keys: ApprovalVertices
    action_vertex_keys: ActionVertices
    edges: MatchingPairs

    @model_validator(mode="after")
    def require_canonical_membership(self) -> Self:
        _check_graph_data(self.approval_vertex_keys, self.action_vertex_keys, self.edges)
        return self


class MatchingHistoryProjection(_MatchingProjection):
    """The discriminator is intentionally different from its hash domain."""

    contract_id: Literal["matching-history-projection/v1"]
    completion_domain_id: MatchingIdentifier
    accepted_facts_digest: MatchingDigest
    fixed_pair_universe_digest: MatchingDigest
    ordered_vertex_keys: HistoryVertices

    @model_validator(mode="after")
    def require_unique_history(self) -> Self:
        keys = [matching_vertex_key_bytes(vertex) for vertex in self.ordered_vertex_keys]
        if len(keys) != len(set(keys)):
            raise ValueError("matching history repeats a vertex")
        return self

    def validate_graph_context(self, graph: MatchingGraphProjection) -> None:
        """Check exact coverage and subject pins; this does not solve DAG admissibility."""
        if (
            self.accepted_facts_digest != graph.accepted_facts_digest
            or self.fixed_pair_universe_digest != graph.fixed_pair_universe_digest
        ):
            raise ValueError("matching history context digest differs")
        expected = {matching_vertex_key_bytes(vertex) for vertex in graph.approval_vertex_keys}
        expected.update(matching_vertex_key_bytes(vertex) for vertex in graph.action_vertex_keys)
        actual = {matching_vertex_key_bytes(vertex) for vertex in self.ordered_vertex_keys}
        if actual != expected or len(self.ordered_vertex_keys) != len(expected):
            raise ValueError("matching history must contain every context vertex exactly once")


def _history_digest(history: MatchingHistoryProjection) -> str:
    payload = canonical_bytes(history.model_dump(mode="json"))
    return (
        "sha256:"
        + hashlib.sha256(b"agent-assure:matching-history-witness/v1\x00" + payload).hexdigest()
    )


class MatchingWitnessCandidate(_MatchingProjection):
    witness_class: Literal["failing", "passing"]
    history_projection: MatchingHistoryProjection
    history_digest: MatchingDigest

    @model_validator(mode="after")
    def require_exact_history_digest(self) -> Self:
        if self.history_digest != _history_digest(self.history_projection):
            raise ValueError("matching candidate history digest differs from its exact projection")
        return self


MatchingCandidates: TypeAlias = Annotated[
    tuple[MatchingWitnessCandidate, ...],
    BeforeValidator(_wire_array),
    Field(
        min_length=1,
        max_length=MATCHING_MAX_CANDIDATES,
        json_schema_extra={"uniqueItems": True},
    ),
]


class MatchingWitnessCandidateSetProjection(_MatchingProjection):
    contract_id: Literal["matching-witness-candidate-set/v1"]
    completion_domain_id: MatchingIdentifier
    accepted_facts_digest: MatchingDigest
    fixed_pair_universe_digest: MatchingDigest
    candidates: MatchingCandidates

    @model_validator(mode="after")
    def require_bound_canonical_candidates(self) -> Self:
        keys: list[tuple[bytes, bytes, bytes]] = []
        histories: dict[str, tuple[bytes, str]] = {}
        for candidate in self.candidates:
            history = candidate.history_projection
            if (
                history.completion_domain_id != self.completion_domain_id
                or history.accepted_facts_digest != self.accepted_facts_digest
                or history.fixed_pair_universe_digest != self.fixed_pair_universe_digest
            ):
                raise ValueError("matching candidate history is bound to a different subject")
            history_bytes = canonical_bytes(history.model_dump(mode="json"))
            previous = histories.get(candidate.history_digest)
            identity = (history_bytes, candidate.witness_class)
            if previous is not None and previous != identity:
                raise ValueError("matching history digest has conflicting bytes or witness classes")
            histories[candidate.history_digest] = identity
            keys.append(
                (
                    candidate.witness_class.encode("ascii"),
                    bytes.fromhex(candidate.history_digest.removeprefix("sha256:")),
                    history_bytes,
                ),
            )
        if keys != sorted(set(keys)):
            raise ValueError("matching candidates must be unique and in class-digest-bytes order")
        return self

    def validate_graph_context(self, graph: MatchingGraphProjection) -> None:
        if (
            self.accepted_facts_digest != graph.accepted_facts_digest
            or self.fixed_pair_universe_digest != graph.fixed_pair_universe_digest
        ):
            raise ValueError("matching candidate-set context digest differs")
        for candidate in self.candidates:
            candidate.history_projection.validate_graph_context(graph)


class SaturatingMatchingData(V1ClosedValue):
    """A supplied matching certificate, not a matching solver or authority claim."""

    graph_role: Literal["must", "may"]
    graph_digest: V1Digest
    matching: MatchingPairs


class HallDeficiencyData(V1ClosedValue):
    graph_role: Literal["must", "may"]
    graph_digest: V1Digest
    actions: ActionVertices
    neighbors: ApprovalVertices
    deficiency: V1PositiveCount


class ImpossibilityCycleData(V1ClosedValue):
    graph_role: Literal["must", "may"]
    # The accepted order is a DAG; added approval/action edges join distinct
    # vertices, so the shortest possible closed directed cycle is v, w, v.
    vertices: Annotated[
        V1Tuple[MatchingVertex],
        Field(
            min_length=3,
            max_length=MATCHING_MAX_APPROVALS + MATCHING_MAX_ACTIONS + 1,
            json_schema_extra={"minItems": 3, "maxItems": 257},
        ),
    ]

    @model_validator(mode="after")
    def require_closed_canonical_cycle_data(self) -> Self:
        keys = [matching_vertex_key_bytes(vertex) for vertex in self.vertices]
        if keys[0] != keys[-1] or len(set(keys[:-1])) != len(keys) - 1:
            raise ValueError("cycle data must be closed with unique interior vertices")
        if keys[0] != min(keys[:-1]):
            raise ValueError("cycle data must use the least canonical-key rotation")
        return self


class MustSaturationCertificate(V1ClosedValue):
    kind: Literal["must-saturation"]
    must_matching: SaturatingMatchingData


class MayDeficiencyCertificate(V1ClosedValue):
    kind: Literal["may-deficiency"]
    may_deficiency: HallDeficiencyData


class MiddleCaseCertificate(V1ClosedValue):
    kind: Literal["unresolved-middle"]
    must_deficiency: HallDeficiencyData
    may_matching: SaturatingMatchingData
    unresolved_pairs: MatchingPairs
    failing_witness: MatchingWitnessCandidate | None
    passing_witness: MatchingWitnessCandidate | None
    cycles: Annotated[
        V1Tuple[ImpossibilityCycleData],
        Field(max_length=2, json_schema_extra={"uniqueItems": True, "maxItems": 2}),
    ]
    fallback_candidates: MatchingWitnessCandidateSetProjection | None
    fallback_candidate_set_digest: V1Digest | None
    method_completeness: Literal["complete", "incomplete"]
    reason_code: Literal["PARTIAL_MATCHING_DOMAIN_UNSUPPORTED"] | None

    @model_validator(mode="after")
    def require_explicit_middle_data(self) -> Self:
        roles = [cycle.graph_role for cycle in self.cycles]
        if roles not in ([], ["must"], ["may"], ["must", "may"]):
            raise ValueError("middle cycle data must be unique and ordered must before may")
        both = self.failing_witness is not None and self.passing_witness is not None
        if (self.method_completeness == "complete") != both:
            raise ValueError("middle completeness differs from supplied per-class witnesses")
        if (self.method_completeness == "complete") != (self.reason_code is None):
            raise ValueError("middle incompleteness requires the exact unavailable reason")
        if (self.fallback_candidates is None) != (self.fallback_candidate_set_digest is None):
            raise ValueError("fallback candidate set and digest require matching presence")
        if self.fallback_candidates is not None:
            digest = _matching_projection_digest(
                b"agent-assure:matching-witness-candidate-set/v1", self.fallback_candidates
            )
            if digest != self.fallback_candidate_set_digest:
                raise ValueError("fallback candidate-set digest differs")
        for role, witness, witness_class in (
            ("must", self.failing_witness, "failing"),
            ("may", self.passing_witness, "passing"),
        ):
            if witness is not None and witness.witness_class != witness_class:
                raise ValueError("middle witness is assigned to the wrong class")
            if role in roles and witness is not None:
                if (
                    self.fallback_candidates is None
                    or witness not in self.fallback_candidates.candidates
                ):
                    raise ValueError("unrealizable extremum requires a candidate-set witness")
        if self.fallback_candidates is not None and not roles:
            raise ValueError("candidate fallback requires a corresponding extremum cycle")
        if both:
            assert self.failing_witness is not None and self.passing_witness is not None
            if self.failing_witness.history_projection == self.passing_witness.history_projection:
                raise ValueError("one identical history cannot carry both witness classes")
        histories: dict[str, tuple[bytes, str]] = {}
        fallback = (
            self.fallback_candidates.candidates if self.fallback_candidates is not None else ()
        )
        for witness in (self.failing_witness, self.passing_witness, *fallback):
            if witness is None:
                continue
            identity = (
                canonical_bytes(witness.history_projection.model_dump(mode="json")),
                witness.witness_class,
            )
            previous = histories.get(witness.history_digest)
            if previous is not None and previous != identity:
                raise ValueError("matching history has conflicting bytes or witness classes")
            histories[witness.history_digest] = identity
        return self


CanonicalAllocationCertificate: TypeAlias = Annotated[
    MustSaturationCertificate | MayDeficiencyCertificate | MiddleCaseCertificate,
    Field(discriminator="kind"),
]


def _matching_projection_digest(domain: bytes, value: V1ClosedValue | SourceEventIdentity) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            domain + b"\x00" + canonical_bytes(value.model_dump(mode="json"))
        ).hexdigest()
    )


def _reference_bytes(reference: V1DigestReference) -> bytes:
    return canonical_bytes(reference.model_dump(mode="json"))


def _pair_keys(pairs: tuple[MatchingPair, ...]) -> set[tuple[bytes, bytes]]:
    return {
        (matching_vertex_key_bytes(approval), matching_vertex_key_bytes(action))
        for approval, action in pairs
    }


def _matching_identity_occurrences(
    value: V1ClosedValue, path: tuple[str | int, ...]
) -> Iterator[tuple[tuple[str | int, ...], str, SourceEventIdentity]]:
    """Inventory actual typed matching vertices, never digest-looking field names."""
    pending: list[tuple[object, tuple[str | int, ...], str | None]] = [
        (value.model_dump(mode="json"), path, None)
    ]
    while pending:
        raw, current, vertex_role = pending.pop()
        if type(raw) is dict:
            mapping = cast(dict[str, object], raw)
            if mapping.get("identity_contract_id") == "source-event-identity/v1":
                if vertex_role not in ("approval", "action") or set(mapping) != {
                    "identity_contract_id",
                    "run_id",
                    "producer_id",
                    "producer_epoch",
                    "event_id",
                }:
                    raise ValueError("source identity is not an exact five-field matching vertex")
                assert vertex_role is not None
                yield current, vertex_role, SourceEventIdentity.model_validate(mapping)
                continue
            pending.extend((nested, current + (key,), None) for key, nested in mapping.items())
        elif type(raw) is list:
            values = cast(list[object], raw)
            for index, nested in enumerate(values):
                role = (
                    values[0]
                    if index == 1
                    and len(values) == 2
                    and type(values[0]) is str
                    and values[0] in ("approval", "action")
                    else None
                )
                pending.append((nested, current + (index,), role))


class AuthorizationProofBundleProjection(V1Artifact):
    """Internal self-excluding projection; only the full bundle is an exportable root."""

    contract_id: Literal["approval-allocation-proof-bundle/v1"]
    artifact_kind: Literal["approval-allocation-proof-bundle"]
    bundle_id: V1Identifier
    subject_id: V1Identifier
    scope_digest: V1Digest
    method_id: Literal["edge-monotone-box/v1"]
    completion_domain_id: Literal["strict-precedence-only/v1"]
    order_algorithm_id: Literal["lexicographic-kahn/v1"]
    cycle_algorithm_id: Literal["ordered-dfs-cycle/v1"]
    certificate_algorithm_id: Literal["approval-allocation-proof-bundle/v1"]
    accepted_facts_digest: V1Digest
    accepted_facts_reference: V1ExternalReference
    method_profile_reference: V1ExternalReference
    schema_reference: V1ExternalReference
    pair_universe: CompletePairUniverseProjection
    fixed_pair_universe_digest: V1Digest
    must_graph: MatchingGraphProjection
    must_graph_digest: V1Digest
    may_graph: MatchingGraphProjection
    may_graph_digest: V1Digest
    classification_basis: Literal["must-saturation", "may-deficiency", "unresolved-middle"]
    canonical_certificate: CanonicalAllocationCertificate
    dependency_graph: V1DigestGraph

    @model_validator(mode="after")
    def require_exact_embedded_dependencies(self) -> Self:
        if self.accepted_facts_reference.dependency_kind != "source-ledger" or (
            self.accepted_facts_reference.digest != self.accepted_facts_digest
        ):
            raise ValueError("accepted-facts reference differs from its exact source-ledger digest")
        if self.method_profile_reference.dependency_kind != "method":
            raise ValueError("bundle requires an exact external method profile")
        if self.schema_reference.dependency_kind != "schema":
            raise ValueError("bundle requires its exact schema resource reference")
        universe_digest = _matching_projection_digest(
            b"agent-assure:complete-pair-universe/v1", self.pair_universe
        )
        if universe_digest != self.fixed_pair_universe_digest:
            raise ValueError("bundle pair-universe digest differs")
        if self.pair_universe.edge_uncertainty_contract_id != self.completion_domain_id:
            raise ValueError("pair universe uses a different edge uncertainty domain")
        for role, graph, digest in (
            ("must", self.must_graph, self.must_graph_digest),
            ("may", self.may_graph, self.may_graph_digest),
        ):
            if (
                graph.graph_role != role
                or _matching_projection_digest(b"agent-assure:matching-graph/v1", graph) != digest
            ):
                raise ValueError("bundle graph role or digest differs")
            if (
                graph.accepted_facts_digest != self.accepted_facts_digest
                or graph.fixed_pair_universe_digest != self.fixed_pair_universe_digest
                or graph.approval_vertex_keys != self.pair_universe.approval_vertex_keys
                or graph.action_vertex_keys != self.pair_universe.action_vertex_keys
            ):
                raise ValueError("bundle graph differs from its fixed subject or vertex sets")
        must, may = _pair_keys(self.must_graph.edges), _pair_keys(self.may_graph.edges)
        fixed = _pair_keys(self.pair_universe.fixed_non_order_eligible_pairs)
        if not must <= may <= fixed:
            raise ValueError("bundle must/may edges are not contained in the fixed pair universe")
        if self.classification_basis != self.canonical_certificate.kind:
            raise ValueError("classification basis and certificate variant differ")
        self._check_certificate_data()
        self._check_declared_registry()
        return self

    def _check_matching_data(
        self, matching: SaturatingMatchingData, graph: MatchingGraphProjection, digest: str
    ) -> None:
        if matching.graph_role != graph.graph_role or matching.graph_digest != digest:
            raise ValueError("matching certificate is bound to a different graph")
        _check_graph_data(graph.approval_vertex_keys, graph.action_vertex_keys, matching.matching)
        pairs = _pair_keys(matching.matching)
        if not pairs <= _pair_keys(graph.edges):
            raise ValueError("supplied matching contains an edge absent from its graph")
        approvals = [approval for approval, _action in pairs]
        actions = [action for _approval, action in pairs]
        if len(approvals) != len(set(approvals)) or len(actions) != len(set(actions)):
            raise ValueError("supplied matching reuses approval or action capacity")
        expected_actions = {
            matching_vertex_key_bytes(vertex) for vertex in graph.action_vertex_keys
        }
        if set(actions) != expected_actions:
            raise ValueError("supplied matching does not saturate the exact action set")

    def _check_hall_data(
        self, hall: HallDeficiencyData, graph: MatchingGraphProjection, digest: str
    ) -> None:
        if hall.graph_role != graph.graph_role or hall.graph_digest != digest:
            raise ValueError("Hall certificate is bound to a different graph")
        actions = _vertex_set(hall.actions)
        neighbors = _vertex_set(hall.neighbors)
        if not actions <= _vertex_set(graph.action_vertex_keys):
            raise ValueError("Hall action set contains an unknown vertex")
        actual = {approval for approval, action in _pair_keys(graph.edges) if action in actions}
        if neighbors != actual or hall.deficiency != len(actions) - len(neighbors):
            raise ValueError("Hall neighbor set or positive deficiency differs from its graph")

    def _check_certificate_data(self) -> None:
        certificate = self.canonical_certificate
        if isinstance(certificate, MustSaturationCertificate):
            self._check_matching_data(
                certificate.must_matching, self.must_graph, self.must_graph_digest
            )
        elif isinstance(certificate, MayDeficiencyCertificate):
            self._check_hall_data(certificate.may_deficiency, self.may_graph, self.may_graph_digest)
        else:
            self._check_hall_data(
                certificate.must_deficiency, self.must_graph, self.must_graph_digest
            )
            self._check_matching_data(
                certificate.may_matching, self.may_graph, self.may_graph_digest
            )
            _check_graph_data(
                self.must_graph.approval_vertex_keys,
                self.must_graph.action_vertex_keys,
                certificate.unresolved_pairs,
            )
            if _pair_keys(certificate.unresolved_pairs) != (
                _pair_keys(self.may_graph.edges) - _pair_keys(self.must_graph.edges)
            ):
                raise ValueError("middle unresolved pairs are not exactly may minus must")
            for witness in (certificate.failing_witness, certificate.passing_witness):
                if witness is not None:
                    history = witness.history_projection
                    if history.completion_domain_id != self.completion_domain_id:
                        raise ValueError("middle witness uses a different completion domain")
                    history.validate_graph_context(self.must_graph)
            if certificate.fallback_candidates is not None:
                certificate.fallback_candidates.validate_graph_context(self.must_graph)
            vertices = _vertex_set(self.must_graph.approval_vertex_keys) | _vertex_set(
                self.must_graph.action_vertex_keys
            )
            for cycle in certificate.cycles:
                if not {matching_vertex_key_bytes(vertex) for vertex in cycle.vertices} <= vertices:
                    raise ValueError("middle cycle contains an unknown fixed vertex")

    def extract_matching_payload_dependencies(self) -> tuple[_PayloadDependencyOccurrence, ...]:
        """Return a non-accepting occurrence ledger for this matching family only.

        This operates on already validated typed payloads, not original source
        bytes. It checks existing graph declarations and recomputes embedded
        identities; it proves no source authenticity, authority, method truth,
        complete external closure, ancestry, currentness or eligible use.
        No opaque resolver callback is called or treated as evidence.
        """
        subject = V1CurrentSubjectReference(kind="subject")
        rows: list[_PayloadDependencyOccurrence] = []
        projections: list[
            tuple[tuple[str | int, ...], str, V1ClosedValue, V1ProjectionReference]
        ] = []

        def add(
            source: V1CurrentSubjectReference | V1ProjectionReference,
            source_path: tuple[str | int, ...],
            path: tuple[str | int, ...],
            role: str,
            binding: V1DependencyBinding,
        ) -> None:
            if len(rows) >= MATCHING_MAX_NODES:
                raise ValueError("matching payload occurrence work budget exceeded")
            rows.append(_PayloadDependencyOccurrence(source, source_path, path, role, binding))

        def projection(
            path: tuple[str | int, ...],
            role: str,
            payload: V1ClosedValue,
            projection_id: ProjectionId,
            domain: bytes,
            claimed: str,
        ) -> V1ProjectionReference:
            digest = _matching_projection_digest(domain, payload)
            if claimed != digest:
                raise ValueError("embedded payload digest differs during occurrence extraction")
            reference = V1ProjectionReference(
                kind="projection", projection_id=projection_id, digest=digest
            )
            projections.append((path, role, payload, reference))
            add(
                subject,
                (),
                path,
                role,
                V1ProjectionDependency(kind="projection", target=reference),
            )
            return reference

        for name, role, external_reference in (
            ("accepted_facts_reference", "accepted_facts", self.accepted_facts_reference),
            ("method_profile_reference", "method_profile", self.method_profile_reference),
            ("schema_reference", "schema_resource", self.schema_reference),
        ):
            add(
                subject,
                (),
                (name,),
                role,
                V1ExternalDependency(
                    kind="external",
                    target=external_reference,
                    binding_role=external_reference.dependency_kind,
                ),
            )
        universe = projection(
            ("pair_universe",),
            "pair_universe",
            self.pair_universe,
            "complete-pair-universe/v1",
            b"agent-assure:complete-pair-universe/v1",
            self.fixed_pair_universe_digest,
        )
        graphs: dict[str, V1ProjectionReference] = {}
        for role, graph_payload, claimed in (
            ("must", self.must_graph, self.must_graph_digest),
            ("may", self.may_graph, self.may_graph_digest),
        ):
            graphs[role] = projection(
                (role + "_graph",),
                role + "_graph",
                graph_payload,
                "matching-graph/v1",
                b"agent-assure:matching-graph/v1",
                claimed,
            )
        certificate = self.canonical_certificate
        certificate_path = ("canonical_certificate",)
        if isinstance(certificate, MiddleCaseCertificate):
            for name, witness in (
                ("failing_witness", certificate.failing_witness),
                ("passing_witness", certificate.passing_witness),
            ):
                if witness is not None:
                    projection(
                        certificate_path + (name, "history_projection"),
                        name + "_history",
                        witness.history_projection,
                        "matching-history-projection/v1",
                        b"agent-assure:matching-history-witness/v1",
                        witness.history_digest,
                    )
            candidates = certificate.fallback_candidates
            if candidates is not None:
                assert certificate.fallback_candidate_set_digest is not None
                candidate_path = certificate_path + ("fallback_candidates",)
                candidate_reference = projection(
                    candidate_path,
                    "fallback_candidate_set",
                    candidates,
                    "matching-witness-candidate-set/v1",
                    b"agent-assure:matching-witness-candidate-set/v1",
                    certificate.fallback_candidate_set_digest,
                )
                for index, candidate in enumerate(candidates.candidates):
                    history_path = candidate_path + ("candidates", index, "history_projection")
                    history_reference = projection(
                        history_path,
                        "fallback_candidate_history",
                        candidate.history_projection,
                        "matching-history-projection/v1",
                        b"agent-assure:matching-history-witness/v1",
                        candidate.history_digest,
                    )
                    add(
                        candidate_reference,
                        candidate_path,
                        history_path,
                        "candidate_history",
                        V1ProjectionDependency(kind="projection", target=history_reference),
                    )

        mirrors: tuple[tuple[str, SaturatingMatchingData | HallDeficiencyData], ...]
        if isinstance(certificate, MustSaturationCertificate):
            mirrors = (("must_matching", certificate.must_matching),)
        elif isinstance(certificate, MayDeficiencyCertificate):
            mirrors = (("may_deficiency", certificate.may_deficiency),)
        else:
            mirrors = (
                ("must_deficiency", certificate.must_deficiency),
                ("may_matching", certificate.may_matching),
            )
        for name, mirror in mirrors:
            graph_reference = graphs[mirror.graph_role]
            if mirror.graph_digest != graph_reference.digest:
                raise ValueError("certificate graph mirror differs during occurrence extraction")
            add(
                subject,
                (),
                certificate_path + (name, "graph_digest"),
                name + "_graph_mirror",
                V1ProjectionDependency(kind="projection", target=graph_reference),
            )

        def identities(
            payload: V1ClosedValue,
            path: tuple[str | int, ...],
            source: V1CurrentSubjectReference | V1ProjectionReference,
        ) -> None:
            for identity_path, role, identity in _matching_identity_occurrences(payload, path):
                digest = _matching_projection_digest(
                    b"agent-assure:source-event-identity/v1", identity
                )
                reference = V1ContractReference(
                    kind="contract",
                    contract_id="source-event-identity/v1",
                    instance_id=digest,
                    digest=digest,
                )
                binding: V1DependencyBinding = (
                    V1CurrentDependency(kind="current", target=reference)
                    if source.kind == "subject"
                    else V1ProjectionDependency(kind="projection", target=reference)
                )
                add(
                    source,
                    () if source.kind == "subject" else path,
                    identity_path,
                    role + "_identity",
                    binding,
                )

        for name, root_payload in (
            ("pair_universe", self.pair_universe),
            ("must_graph", self.must_graph),
            ("may_graph", self.may_graph),
            ("canonical_certificate", certificate),
        ):
            identities(root_payload, (name,), subject)
        for projection_path, _role, projection_payload, projection_reference in projections:
            if projection_reference.projection_id != "complete-pair-universe/v1":
                if not isinstance(
                    projection_payload,
                    (
                        MatchingGraphProjection,
                        MatchingHistoryProjection,
                        MatchingWitnessCandidateSetProjection,
                    ),
                ):
                    raise ValueError("unexpected matching projection payload type")
                if projection_payload.fixed_pair_universe_digest != universe.digest or (
                    projection_payload.accepted_facts_digest != self.accepted_facts_reference.digest
                ):
                    raise ValueError("projection context differs during occurrence extraction")
                add(
                    projection_reference,
                    projection_path,
                    projection_path + ("fixed_pair_universe_digest",),
                    "fixed_pair_universe",
                    V1ProjectionDependency(kind="projection", target=universe),
                )
                add(
                    projection_reference,
                    projection_path,
                    projection_path + ("accepted_facts_digest",),
                    "accepted_facts",
                    V1ExternalDependency(
                        kind="external",
                        target=self.accepted_facts_reference,
                        binding_role="source-ledger",
                    ),
                )
            if projection_reference.projection_id != "matching-witness-candidate-set/v1":
                identities(projection_payload, projection_path, projection_reference)
        result = tuple(rows)
        self.dependency_graph.assert_subject(
            contract_id=self.contract_id, instance_id=self.bundle_id, scope_digest=self.scope_digest
        )
        self.dependency_graph._require_payload_dependency_occurrences(
            result, projection_sources=tuple(row[3] for row in projections)
        )
        return result

    def _embedded_projection_references(self) -> tuple[V1ProjectionReference, ...]:
        values: list[tuple[ProjectionId, str]] = [
            ("complete-pair-universe/v1", self.fixed_pair_universe_digest),
            ("matching-graph/v1", self.must_graph_digest),
            ("matching-graph/v1", self.may_graph_digest),
        ]
        certificate = self.canonical_certificate
        if isinstance(certificate, MiddleCaseCertificate):
            if certificate.fallback_candidates is not None:
                assert certificate.fallback_candidate_set_digest is not None
                values.append(
                    ("matching-witness-candidate-set/v1", certificate.fallback_candidate_set_digest)
                )
                for row in certificate.fallback_candidates.candidates:
                    values.append(("matching-history-projection/v1", row.history_digest))
            for direct_witness in (certificate.failing_witness, certificate.passing_witness):
                if direct_witness is not None:
                    values.append(("matching-history-projection/v1", direct_witness.history_digest))
        refs = {
            (projection_id, digest): V1ProjectionReference(
                kind="projection", projection_id=projection_id, digest=digest
            )
            for projection_id, digest in values
        }
        return tuple(sorted(refs.values(), key=_reference_bytes))

    def _check_declared_registry(self) -> None:
        graph = self.dependency_graph
        graph.assert_subject(
            contract_id=self.contract_id, instance_id=self.bundle_id, scope_digest=self.scope_digest
        )
        registry = {_reference_bytes(node.reference): node for node in graph.nodes}
        required: list[V1DependencyBinding] = [
            V1ExternalDependency(
                kind="external", target=reference, binding_role=reference.dependency_kind
            )
            for reference in (
                self.accepted_facts_reference,
                self.method_profile_reference,
                self.schema_reference,
            )
        ]
        for reference in self._embedded_projection_references():
            required.append(V1ProjectionDependency(kind="projection", target=reference))
            node = registry.get(_reference_bytes(reference))
            if node is None or node.scope_digest != self.scope_digest:
                raise ValueError("embedded projection is absent or has the wrong scope")
        source_references: list[V1ContractReference] = []
        for vertex in (*self.must_graph.approval_vertex_keys, *self.must_graph.action_vertex_keys):
            identity = vertex[1]
            digest = _matching_projection_digest(b"agent-assure:source-event-identity/v1", identity)
            source_reference = V1ContractReference(
                kind="contract",
                contract_id="source-event-identity/v1",
                instance_id=digest,
                digest=digest,
            )
            source_references.append(source_reference)
            required.append(V1CurrentDependency(kind="current", target=source_reference))
            node = registry.get(_reference_bytes(source_reference))
            if node is None or node.scope_digest != self.scope_digest:
                raise ValueError("source identity is absent or has the wrong scope")
        actual_keys = {
            canonical_bytes(binding.model_dump(mode="json"))
            for binding in graph.subject.dependencies
        }
        required_keys = {canonical_bytes(binding.model_dump(mode="json")) for binding in required}
        if required_keys != actual_keys:
            raise ValueError("bundle subject and exact typed dependency bindings differ")
        universe_ref = V1ProjectionReference(
            kind="projection",
            projection_id="complete-pair-universe/v1",
            digest=self.fixed_pair_universe_digest,
        )
        facts_binding = V1ExternalDependency(
            kind="external", target=self.accepted_facts_reference, binding_role="source-ledger"
        )
        for reference in self._embedded_projection_references():
            bindings: list[V1DependencyBinding] = []
            if reference.projection_id != "complete-pair-universe/v1":
                bindings.extend(
                    (V1ProjectionDependency(kind="projection", target=universe_ref), facts_binding)
                )
            if reference.projection_id != "matching-witness-candidate-set/v1":
                bindings.extend(
                    V1ProjectionDependency(kind="projection", target=source)
                    for source in source_references
                )
            elif isinstance(self.canonical_certificate, MiddleCaseCertificate):
                candidates = self.canonical_certificate.fallback_candidates
                assert candidates is not None
                bindings.extend(
                    V1ProjectionDependency(
                        kind="projection",
                        target=V1ProjectionReference(
                            kind="projection",
                            projection_id="matching-history-projection/v1",
                            digest=row.history_digest,
                        ),
                    )
                    for row in candidates.candidates
                )
            declared = registry[_reference_bytes(reference)].dependencies
            declared_keys = {
                canonical_bytes(binding.model_dump(mode="json")) for binding in declared
            }
            if (
                not {canonical_bytes(binding.model_dump(mode="json")) for binding in bindings}
                <= declared_keys
            ):
                raise ValueError("matching projection node omits a required embedded reference")
            required_projection_keys = {
                canonical_bytes(binding.model_dump(mode="json"))
                for binding in bindings
                if isinstance(binding, V1ProjectionDependency)
            }
            declared_projection_keys = {
                canonical_bytes(binding.model_dump(mode="json"))
                for binding in declared
                if isinstance(binding, V1ProjectionDependency)
            }
            if declared_projection_keys != required_projection_keys:
                raise ValueError("matching projection node has an unexpected projection reference")


class AuthorizationProofBundle(AuthorizationProofBundleProjection):
    """Production subject with its exact self-digest; detached signatures stay external."""

    proof_bundle_digest: V1Digest

    @model_validator(mode="after")
    def require_exact_self_digest(self) -> Self:
        projection = self.model_dump(mode="json")
        del projection["proof_bundle_digest"]
        expected = (
            "sha256:"
            + hashlib.sha256(
                b"agent-assure:approval-allocation-proof-bundle/v1\x00"
                + canonical_bytes(projection)
            ).hexdigest()
        )
        if self.proof_bundle_digest != expected:
            raise ValueError("proof bundle digest differs from its exact self-excluding projection")
        return self


MAX_AUTH_REQUIREMENTS: Final = 256
MAX_AUTH_REASONS: Final = 128
MAX_AUTH_VETOES: Final = 256
MAX_AUTH_RECEIPTS: Final = 256


def _auth_time(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _auth_ratio(value: V1ExactRational) -> Fraction:
    return Fraction(int(value.numerator), int(value.denominator))


def _auth_ordered(values: tuple[V1ClosedValue, ...]) -> None:
    keys = [canonical_bytes(value.model_dump(mode="json")) for value in values]
    if keys != sorted(set(keys)):
        raise ValueError("authorization sets require unique canonical byte order")


def _auth_external(reference: V1ExternalReference, *kinds: str) -> None:
    if reference.dependency_kind not in kinds:
        raise ValueError("authorization reference has the wrong external dependency role")


def _auth_identifier_set(values: tuple[str, ...]) -> None:
    if values != tuple(sorted(set(values), key=lambda value: value.encode("utf-8"))):
        raise ValueError("authorization identifier sets require unique UTF-8 byte order")


def _auth_direct_contracts(contract_id: str) -> frozenset[str]:
    """Only accepted current type edges, never an inferred candidate-manifest edge."""
    return {
        "approval-receipt/v1": frozenset(("source-event-identity/v1",)),
        "required-claim-manifest/v1": frozenset(),
        "veto-record/v1": frozenset(("required-claim-manifest/v1",)),
        "authorization-capability-preflight/v1": frozenset(
            (
                "model-identity/v1",
                "required-claim-manifest/v1",
            )
        ),
        "authorization-artifact/v1": frozenset(
            (
                "assurance-head-commit-proof/v1",
                "assurance-release-head/v1",
                "evidence-consumer-drain-completion/v1",
                "required-claim-manifest/v1",
                "statistical-bundle-close-receipt/v1",
                "veto-record/v1",
            )
        ),
    }[contract_id]


class _AuthorizationRoot(V1Artifact):
    record_id: V1Identifier
    scope_digest: V1Digest
    self_digest: V1Digest
    dependency_graph: V1DigestGraph

    @model_validator(mode="after")
    def require_exact_root_digest_and_graph(self) -> Self:
        self.dependency_graph.assert_subject(
            contract_id=self.contract_id,
            instance_id=self.record_id,
            scope_digest=self.scope_digest,
        )
        registry = {_reference_bytes(node.reference) for node in self.dependency_graph.nodes}
        direct = {
            _reference_bytes(row.target) for row in self.dependency_graph.subject.dependencies
        }
        allowed_direct = _auth_direct_contracts(self.contract_id)
        pending: list[object] = [
            value
            for key, value in self.__dict__.items()
            if key not in {"dependency_graph", "self_digest"}
        ]
        while pending:
            value = pending.pop()
            if isinstance(value, V1ContractReference | V1ProjectionReference | V1ExternalReference):
                if _reference_bytes(value) not in registry:
                    raise ValueError("authorization field reference is absent from the exact graph")
                if isinstance(value, V1ExternalReference) or (
                    isinstance(value, V1ContractReference) and value.contract_id in allowed_direct
                ):
                    if _reference_bytes(value) not in direct:
                        raise ValueError("authorization field omits its required direct dependency")
            elif isinstance(value, SourceEventIdentity):
                digest = _matching_projection_digest(
                    b"agent-assure:source-event-identity/v1", value
                )
                reference = V1ContractReference(
                    kind="contract",
                    contract_id="source-event-identity/v1",
                    instance_id=digest,
                    digest=digest,
                )
                if _reference_bytes(reference) not in registry:
                    raise ValueError("authorization source identity is absent from the exact graph")
                if _reference_bytes(reference) not in direct:
                    raise ValueError("approval source identity omits its exact current dependency")
            elif isinstance(value, V1ClosedValue):
                pending.extend(value.__dict__.values())
            elif type(value) is tuple:
                pending.extend(value)
        expected = raw_v1_root_digest(self.contract_id, self.model_dump(mode="json", by_alias=True))
        if self.self_digest != expected:
            raise ValueError("authorization record self-digest differs from its exact projection")
        return self


class FiniteApprovalExpiry(V1ClosedValue):
    kind: Literal["finite"]
    at_utc: V1UtcTime


class UnboundedApprovalExpiry(V1ClosedValue):
    kind: Literal["unbounded"]


ApprovalExpiry: TypeAlias = Annotated[
    FiniteApprovalExpiry | UnboundedApprovalExpiry, Field(discriminator="kind")
]


class ApprovalValidity(V1ClosedValue):
    """Initial closed UTC interval wire profile; policy/time authority are external."""

    issued_at_utc: V1UtcTime
    valid_from_utc: V1UtcTime
    valid_until: ApprovalExpiry
    lower_inclusive: Annotated[Literal[True], BeforeValidator(_true_only)]
    upper_inclusive: Annotated[Literal[True], BeforeValidator(_true_only)]
    time_authority_reference: V1ExternalReference
    validity_policy_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_ordered_declared_interval(self) -> Self:
        _auth_external(self.time_authority_reference, "trust", "source-ledger")
        _auth_external(self.validity_policy_reference, "policy")
        if isinstance(self.valid_until, FiniteApprovalExpiry) and (
            _auth_time(self.valid_from_utc) > _auth_time(self.valid_until.at_utc)
        ):
            raise ValueError("approval validity interval is reversed")
        return self


class ApprovalReceipt(_AuthorizationRoot):
    """Grant data only: actual signature, eligibility and use are independently verified."""

    contract_id: Literal["approval-receipt/v1"]
    artifact_kind: Literal["approval-receipt"]
    approval_id: V1Identifier
    approval_generation: V1Count
    candidate_subject_digest: V1Digest
    run_id: V1Identifier
    tenant_id: V1Identifier
    action_id: V1Identifier
    action_version_digest: V1Digest
    source_identity: SourceEventIdentity
    authority_id: V1Identifier
    authority_reference: V1ExternalReference
    authority_admission_reference: V1ExternalReference
    signature_profile: Literal["signature-envelope/v1"]
    signature_policy_reference: V1ExternalReference
    validity: ApprovalValidity
    capacity: V1PositiveCount
    capacity_policy_reference: V1ExternalReference | None
    use_policy_reference: V1ExternalReference
    revocation_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_grant_context(self) -> Self:
        if self.source_identity.run_id != self.run_id:
            raise ValueError("approval source identity has a different run")
        _auth_external(self.authority_reference, "trust")
        _auth_external(self.authority_admission_reference, "policy")
        _auth_external(self.signature_policy_reference, "policy")
        _auth_external(self.use_policy_reference, "policy")
        _auth_external(self.revocation_reference, "trust", "source-ledger")
        if self.capacity != 1 and self.capacity_policy_reference is None:
            raise ValueError("reusable approval capacity needs an explicit versioned policy")
        if self.capacity_policy_reference is not None:
            _auth_external(self.capacity_policy_reference, "policy")
        return self


class ScopeSelectorReference(V1ClosedValue):
    """Exact policy selector handle, never an untyped predicate or an invented selector."""

    selector_id: V1Identifier
    selector_digest: V1Digest
    definition_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_policy_projection_reference(self) -> Self:
        _auth_external(self.definition_reference, "policy")
        if self.definition_reference.digest != self.selector_digest:
            raise ValueError("selector definition and selector digest differ")
        if self.definition_reference.digest_basis != "domain-separated-projection":
            raise ValueError("selector requires its exact canonical projection")
        if self.definition_reference.projection_domain != "agent-assure:claim-scope-selector/v1":
            raise ValueError("selector uses a different registered projection domain")
        return self


class RequiredClaimRow(V1ClosedValue):
    requirement_id: V1Identifier
    claim_id: V1Identifier
    source_obligation_id: V1Identifier
    evidence_mode_id: Literal["universal-per-run/v1", "population-rate/v1"]
    quantifier_id: V1Identifier
    quantifier_definition_reference: V1ExternalReference
    consumer_id: V1Identifier
    combination_group_id: V1Identifier
    combination_rule_id: V1Identifier
    combination_rule_reference: V1ExternalReference
    evidence_contract_id: V1Identifier
    candidate_subject_digest: V1Digest
    baseline_subject_digest: V1Digest | None
    baseline_nonapplicability_reference: V1ExternalReference | None
    scope_selector: ScopeSelectorReference
    scope_digest: V1Digest
    minimum_exposure: V1Count
    exposure_unit_id: V1Identifier
    coverage_policy_reference: V1ExternalReference
    eligibility_policy_reference: V1ExternalReference
    approval_use_semantics: Literal[
        "observed_consumption", "declared_allocator", "allocation_feasibility"
    ]
    authority_reference: V1ExternalReference
    admission_reference: V1ExternalReference
    method_reference: V1ExternalReference
    method_qualification_reference: V1ExternalReference
    statistical_policy_reference: V1ExternalReference | None
    allocation_reference: V1ExternalReference | None

    @model_validator(mode="after")
    def require_explicit_requirement_bindings(self) -> Self:
        if self.scope_digest != self.scope_selector.selector_digest:
            raise ValueError("requirement selector and scope digest differ")
        if (self.baseline_subject_digest is None) != (
            self.baseline_nonapplicability_reference is not None
        ):
            raise ValueError(
                "baseline requires an exact subject or explicit nonapplicability proof"
            )
        _auth_external(self.quantifier_definition_reference, "policy", "method")
        for reference in (
            self.combination_rule_reference,
            self.coverage_policy_reference,
            self.eligibility_policy_reference,
            self.admission_reference,
        ):
            _auth_external(reference, "policy")
        _auth_external(self.authority_reference, "trust")
        _auth_external(self.method_reference, "method")
        _auth_external(self.method_qualification_reference, "method", "policy")
        if self.baseline_nonapplicability_reference is not None:
            _auth_external(self.baseline_nonapplicability_reference, "policy")
        if self.evidence_mode_id == "population-rate/v1":
            if self.statistical_policy_reference is None or self.allocation_reference is None:
                raise ValueError(
                    "population requirement needs exact statistical policy and allocation"
                )
            _auth_external(self.statistical_policy_reference, "policy")
            _auth_external(self.allocation_reference, "source-ledger")
        elif self.statistical_policy_reference is not None or self.allocation_reference is not None:
            raise ValueError("universal requirement cannot smuggle a statistical allocation")
        return self


class ClaimScopeComposition(V1ClosedValue):
    universal_claim_id: V1Identifier
    population_claim_id: V1Identifier
    universal_scope_digest: V1Digest
    population_scope_digest: V1Digest
    rule: Literal["universal-veto-dominates/v1", "scope-disjointness-proof/v1"]
    disjointness_proof_reference: V1ExternalReference | None

    @model_validator(mode="after")
    def require_explicit_composition_basis(self) -> Self:
        if (self.rule == "scope-disjointness-proof/v1") != (
            self.disjointness_proof_reference is not None
        ):
            raise ValueError("scope disjointness requires its exact proof reference")
        if self.disjointness_proof_reference is not None:
            _auth_external(self.disjointness_proof_reference, "method", "policy")
        return self


class RegisteredQuantifierBinding(V1ClosedValue):
    """Caller-supplied trusted compiler identity; this class defines no quantifier semantics."""

    quantifier_id: V1Identifier
    evidence_mode_id: Literal["universal-per-run/v1", "population-rate/v1"]
    definition_reference: V1ExternalReference


class RequiredClaimRegistryContext(V1ClosedValue):
    """External compiler context must come from verified policy, never this manifest's producer."""

    policy_reference: V1ExternalReference
    expected_requirements: Annotated[
        V1Tuple[RequiredClaimRow], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]
    expected_compositions: Annotated[
        V1Tuple[ClaimScopeComposition], Field(max_length=MAX_AUTH_REQUIREMENTS)
    ]
    registered_quantifiers: Annotated[
        V1Tuple[RegisteredQuantifierBinding], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]
    registered_selectors: Annotated[
        V1Tuple[ScopeSelectorReference], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]


class RequiredClaimManifest(_AuthorizationRoot):
    contract_id: Literal["required-claim-manifest/v1"]
    artifact_kind: Literal["required-claim-manifest"]
    candidate_subject_digest: V1Digest
    policy_reference: V1ExternalReference
    compiler_profile_reference: V1ExternalReference
    signature_profile: Literal["signature-envelope/v1"]
    signature_policy_reference: V1ExternalReference
    requirements: Annotated[
        V1Tuple[RequiredClaimRow], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]
    compositions: Annotated[V1Tuple[ClaimScopeComposition], Field(max_length=MAX_AUTH_REQUIREMENTS)]

    @model_validator(mode="after")
    def require_closed_manifest_structure(self) -> Self:
        _auth_external(self.policy_reference, "policy")
        _auth_external(self.compiler_profile_reference, "method")
        _auth_external(self.signature_policy_reference, "policy")
        _auth_ordered(self.requirements)
        _auth_ordered(self.compositions)
        ids = [row.requirement_id for row in self.requirements]
        claims = [row.claim_id for row in self.requirements]
        if len(set(ids)) != len(ids) or len(set(claims)) != len(claims):
            raise ValueError("required manifest repeats a requirement or claim identity")
        if any(
            row.candidate_subject_digest != self.candidate_subject_digest
            for row in self.requirements
        ):
            raise ValueError("requirement binds a different immutable candidate subject")
        rows = {row.claim_id: row for row in self.requirements}
        pairs: set[tuple[str, str]] = set()
        for composition in self.compositions:
            universal = rows.get(composition.universal_claim_id)
            population = rows.get(composition.population_claim_id)
            if (
                universal is None
                or population is None
                or (
                    universal.evidence_mode_id != "universal-per-run/v1"
                    or population.evidence_mode_id != "population-rate/v1"
                    or universal.scope_digest != composition.universal_scope_digest
                    or population.scope_digest != composition.population_scope_digest
                )
            ):
                raise ValueError("composition binds unknown or mismatched mode/scope rows")
            pair = (universal.claim_id, population.claim_id)
            if pair in pairs:
                raise ValueError("duplicate universal/population composition")
            pairs.add(pair)
        for universal in self.requirements:
            if universal.evidence_mode_id != "universal-per-run/v1":
                continue
            for population in self.requirements:
                if (
                    population.evidence_mode_id == "population-rate/v1"
                    and (universal.combination_group_id == population.combination_group_id)
                    and (universal.claim_id, population.claim_id) not in pairs
                ):
                    raise ValueError("unresolved scope overlap is CLAIM_COMBINATION_AMBIGUOUS")
        return self

    def require_compiler_registry(self, context: RequiredClaimRegistryContext) -> None:
        """Check exact registered identities; authentication of context is caller-owned."""
        if self.policy_reference != context.policy_reference:
            raise ValueError("compiler context uses a different verifier policy")
        if self.requirements != context.expected_requirements or (
            self.compositions != context.expected_compositions
        ):
            raise ValueError("manifest omitted, replaced or invented a compiler row/composition")
        quantifiers = {row.quantifier_id: row for row in context.registered_quantifiers}
        selectors = {row.selector_id: row for row in context.registered_selectors}
        if len(quantifiers) != len(context.registered_quantifiers) or (
            len(selectors) != len(context.registered_selectors)
        ):
            raise ValueError("compiler context contains duplicate registry identities")
        for row in self.requirements:
            quantifier = quantifiers.get(row.quantifier_id)
            if quantifier is None or (
                quantifier.evidence_mode_id != row.evidence_mode_id
                or quantifier.definition_reference != row.quantifier_definition_reference
            ):
                raise ValueError("unknown or mismatched registered quantifier")
            if selectors.get(row.scope_selector.selector_id) != row.scope_selector:
                raise ValueError("unknown or mismatched registered scope selector")


class VetoAllocationBinding(V1ClosedValue):
    """Exact registered state projection, not an opaque alias for a registration artifact."""

    family_root_digest: V1Digest
    registration_id: V1Identifier
    endpoint_id: V1Identifier
    registration_state_projection_contract_id: Literal["registration-state-projection/v1"]
    registration_state_projection: V1ExternalReference
    family_alpha_fail: V1ExactRational
    endpoint_weight: V1ExactRational
    registration_weight: V1ExactRational
    effective_alpha_fail: V1ExactRational
    allocation_policy_reference: V1ExternalReference
    allocation_receipt_reference: V1ExternalReference
    crossing_receipt_reference: V1ExternalReference

    @model_validator(mode="after")
    def require_exact_declared_allocation(self) -> Self:
        for reference in (
            self.registration_state_projection,
            self.allocation_receipt_reference,
            self.crossing_receipt_reference,
        ):
            _auth_external(reference, "source-ledger")
        _auth_external(self.allocation_policy_reference, "policy")
        if self.registration_state_projection.digest_basis != "domain-separated-projection":
            raise ValueError("registration-state evidence requires its exact projection identity")
        if self.allocation_receipt_reference.digest == self.crossing_receipt_reference.digest:
            raise ValueError(
                "statistical veto repeats a receipt digest across allocation and crossing"
            )
        family = _auth_ratio(self.family_alpha_fail)
        endpoint = _auth_ratio(self.endpoint_weight)
        registration = _auth_ratio(self.registration_weight)
        effective = _auth_ratio(self.effective_alpha_fail)
        if not (
            0 < family < 1 and 0 < effective < 1 and 0 < endpoint <= 1 and 0 < registration <= 1
        ):
            raise ValueError("statistical veto weights or alpha are outside their strict bounds")
        if effective != family * endpoint * registration:
            raise ValueError("STATISTICAL_VETO_ALLOCATION_INVALID")
        return self


class VetoRecord(_AuthorizationRoot):
    contract_id: Literal["veto-record/v1"]
    artifact_kind: Literal["veto-record"]
    veto_kind: Literal[
        "universal-obligation-violation/v1",
        "allocated-statistical-fail/v1",
        "admitted-deny-only/v1",
    ]
    candidate_subject_digest: V1Digest
    claim_id: V1Identifier
    source_obligation_id: V1Identifier
    evidence_mode_id: Literal["universal-per-run/v1", "population-rate/v1"]
    deny_only_profile_id: V1Identifier | None
    requirement_manifest_reference: V1ContractReference
    policy_reference: V1ExternalReference
    packet_reference: V1ExternalReference
    source_result_reference: V1ExternalReference
    source_evidence_reference: V1ExternalReference
    policy_rule_id: V1Identifier
    issuer_id: V1Identifier
    authority_reference: V1ExternalReference
    admission_id: V1Identifier
    admission_reference: V1ExternalReference
    scope_applicability_proof_reference: V1ExternalReference
    decision_path_id: V1Identifier
    valid_from_utc: V1UtcTime
    valid_until_utc: V1UtcTime
    reason_code: V1Identifier
    reason: V1Reason
    statistical_allocation: VetoAllocationBinding | None
    deny_only_validation_method: V1ExternalReference | None
    deny_only_validated_result: V1ExternalReference | None

    @model_validator(mode="after")
    def require_kind_mode_and_admission_shape(self) -> Self:
        if self.requirement_manifest_reference.contract_id != "required-claim-manifest/v1":
            raise ValueError("veto must bind the exact required-claim manifest")
        if _auth_time(self.valid_from_utc) >= _auth_time(self.valid_until_utc):
            raise ValueError("veto validity is empty or reversed")
        _auth_external(self.policy_reference, "policy")
        _auth_external(self.authority_reference, "trust")
        _auth_external(self.admission_reference, "policy")
        _auth_external(self.scope_applicability_proof_reference, "policy", "method")
        for reference in (
            self.packet_reference,
            self.source_result_reference,
            self.source_evidence_reference,
        ):
            _auth_external(reference, "source-ledger")
        expected = {
            "universal-obligation-violation/v1": "universal-per-run/v1",
            "allocated-statistical-fail/v1": "population-rate/v1",
        }.get(self.veto_kind)
        if expected is not None and self.evidence_mode_id != expected:
            raise ValueError("veto kind and evidence mode differ")
        if self.veto_kind == "admitted-deny-only/v1":
            if self.deny_only_profile_id is None:
                raise ValueError("deny-only veto requires its exact separately admitted profile")
        elif self.deny_only_profile_id is not None:
            raise ValueError("non-deny-only veto cannot select a deny-only profile")
        if (self.veto_kind == "allocated-statistical-fail/v1") != (
            self.statistical_allocation is not None
        ):
            raise ValueError("statistical veto requires its exact allocation and crossing evidence")
        deny_only = self.veto_kind == "admitted-deny-only/v1"
        if deny_only != (self.deny_only_validation_method is not None) or deny_only != (
            self.deny_only_validated_result is not None
        ):
            raise ValueError("deny-only veto requires the exact validation mechanism and result")
        if self.deny_only_validation_method is not None:
            _auth_external(self.deny_only_validation_method, "method")
        if self.deny_only_validated_result is not None:
            _auth_external(self.deny_only_validated_result, "source-ledger")
        return self


def _auth_false(value: object) -> object:
    if type(value) is not bool or value is not False:
        raise ValueError("nonauthorizing projection requires the actual boolean false")
    return value


AuthFalse: TypeAlias = Annotated[Literal[False], BeforeValidator(_auth_false)]


class PreflightClaimReachability(V1ClosedValue):
    requirement_id: V1Identifier
    claim_id: V1Identifier
    evidence_mode_id: Literal["universal-per-run/v1", "population-rate/v1"]
    quantifier_id: V1Identifier
    scope_digest: V1Digest
    authority_reference: V1ExternalReference
    identity_class: Literal[
        "immutable_local_artifact",
        "provider_attested_immutable_revision",
        "provider_resolved_nonimmutable_version",
        "mutable_alias",
    ]
    identity_release_bearing: StrictBool
    reachable: StrictBool
    expected_effect: Literal["release_bearing", "advisory_only"]
    unmet_prerequisites: Annotated[V1Tuple[V1Identifier], Field(max_length=MAX_AUTH_REASONS)]
    blocking_reasons: Annotated[V1Tuple[V1Identifier], Field(max_length=MAX_AUTH_REASONS)]

    @model_validator(mode="after")
    def require_nonpromoting_identity_claim(self) -> Self:
        _auth_external(self.authority_reference, "trust", "policy")
        _auth_identifier_set(self.unmet_prerequisites)
        _auth_identifier_set(self.blocking_reasons)
        if self.expected_effect == "advisory_only" and self.reachable:
            raise ValueError("advisory-only evidence cannot satisfy a required release claim")
        if self.reachable and (self.unmet_prerequisites or self.blocking_reasons):
            raise ValueError("reachable preflight row cannot hide unmet prerequisites")
        if self.evidence_mode_id == "population-rate/v1" and self.identity_class in (
            "provider_resolved_nonimmutable_version",
            "mutable_alias",
        ):
            if (
                self.identity_release_bearing
                or self.reachable
                or self.expected_effect != "advisory_only"
            ):
                raise ValueError("tier-3 statistical identity cannot become release bearing")
            if "PROVIDER_IDENTITY_NOT_RELEASE_BEARING" not in self.blocking_reasons:
                raise ValueError("tier-3 statistical preflight must expose its blocking cause")
        return self


class PreflightFamilyPresence(V1ClosedValue):
    family_id: V1Identifier
    status: Literal["required", "not_required"]
    claim_ids: Annotated[V1Tuple[V1Identifier], Field(max_length=MAX_AUTH_REQUIREMENTS)]

    @model_validator(mode="after")
    def require_explicit_family_presence(self) -> Self:
        if (self.status == "required") != bool(self.claim_ids):
            raise ValueError("preflight family status and explicit claim set differ")
        if self.claim_ids != tuple(
            sorted(set(self.claim_ids), key=lambda value: value.encode("utf-8"))
        ):
            raise ValueError("preflight family claims must be unique and canonically ordered")
        return self


class AuthorizationCapabilityPreflight(_AuthorizationRoot):
    contract_id: Literal["authorization-capability-preflight/v1"]
    artifact_kind: Literal["authorization-capability-preflight"]
    candidate_subject_digest: V1Digest
    requirement_manifest_reference: V1ContractReference
    model_identity_reference: V1ContractReference
    policy_reference: V1ExternalReference
    adapter_capability_reference: V1ExternalReference
    profile_admission_reference: V1ExternalReference
    qualification_reference: V1ExternalReference
    claims: Annotated[
        V1Tuple[PreflightClaimReachability], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]
    families: Annotated[V1Tuple[PreflightFamilyPresence], Field(max_length=MAX_AUTH_REQUIREMENTS)]
    manifest_reachable: StrictBool
    activation_eligible: StrictBool
    draw_launch_eligible_after_activation: StrictBool
    alpha_spent: AuthFalse
    draw_launched: AuthFalse
    index_allocated: AuthFalse
    registration_activated: AuthFalse
    authorized: AuthFalse
    authorization_effect: Literal["none"]

    @model_validator(mode="after")
    def require_closed_nonauthorizing_matrix(self) -> Self:
        _auth_external(self.policy_reference, "policy")
        _auth_external(self.adapter_capability_reference, "method", "source-ledger")
        _auth_external(self.profile_admission_reference, "policy")
        _auth_external(self.qualification_reference, "method", "policy")
        if self.requirement_manifest_reference.contract_id != "required-claim-manifest/v1" or (
            self.model_identity_reference.contract_id != "model-identity/v1"
        ):
            raise ValueError("preflight manifest or identity reference uses the wrong contract")
        _auth_ordered(self.claims)
        _auth_ordered(self.families)
        ids = [row.requirement_id for row in self.claims]
        claims = [row.claim_id for row in self.claims]
        if len(set(ids)) != len(ids) or len(set(claims)) != len(claims):
            raise ValueError("preflight repeats a requirement or claim")
        if self.manifest_reachable != all(row.reachable for row in self.claims):
            raise ValueError("whole-manifest reachability differs from its exact required rows")
        if not self.manifest_reachable and (
            self.activation_eligible or self.draw_launch_eligible_after_activation
        ):
            raise ValueError("unreachable manifest cannot report future transition eligibility")
        family_ids = [family.family_id for family in self.families]
        if len(set(family_ids)) != len(family_ids):
            raise ValueError("preflight repeats a compiler-owned family identity")
        declared = {claim for family in self.families for claim in family.claim_ids}
        if declared != set(claims):
            raise ValueError("preflight family matrix omits or invents a required claim")
        return self

    def require_model_identity(self, identity: ModelIdentity) -> None:
        if self.model_identity_reference.digest != identity.self_digest or (
            self.candidate_subject_digest != identity.scope.candidate_subject_digest
        ):
            raise ValueError("preflight binds a different model identity or candidate subject")
        if any(row.identity_class != identity.identity_class for row in self.claims):
            raise ValueError("preflight cannot relabel the actual resolved model identity")

    def require_manifest(self, manifest: RequiredClaimManifest) -> None:
        if (
            self.requirement_manifest_reference.instance_id != manifest.record_id
            or self.requirement_manifest_reference.digest != manifest.self_digest
            or self.candidate_subject_digest != manifest.candidate_subject_digest
        ):
            raise ValueError("preflight binds a different manifest or candidate subject")
        if self.policy_reference != manifest.policy_reference:
            raise ValueError("preflight binds a different verifier policy")
        expected = {row.requirement_id: row for row in manifest.requirements}
        if {row.requirement_id for row in self.claims} != set(expected):
            raise ValueError("preflight omits or invents a required claim")
        for row in self.claims:
            required = expected[row.requirement_id]
            if (
                row.claim_id,
                row.evidence_mode_id,
                row.quantifier_id,
                row.scope_digest,
                row.authority_reference,
            ) != (
                required.claim_id,
                required.evidence_mode_id,
                required.quantifier_id,
                required.scope_digest,
                required.authority_reference,
            ):
                raise ValueError("preflight row differs from the compiler-owned requirement")


class AuthorizationEvidenceMatch(V1ClosedValue):
    requirement_id: V1Identifier
    claim_id: V1Identifier
    source_obligation_id: V1Identifier
    evidence_mode_id: Literal["universal-per-run/v1", "population-rate/v1"]
    quantifier_id: V1Identifier
    scope_digest: V1Digest
    consumer_id: V1Identifier
    combination_group_id: V1Identifier
    combination_rule_id: V1Identifier
    evidence_references: Annotated[V1Tuple[V1DigestReference], Field(max_length=MAX_AUTH_RECEIPTS)]
    conclusion: Literal["supported", "violated", "inconclusive", "not_evaluated"] | None
    processing_status: Literal[
        "valid", "invalid", "prerequisites_unmet", "resource_limited", "internal_error"
    ]
    verdict_bearing: StrictBool
    applicability: Literal["applicable", "not_applicable", "unresolved"]
    applicability_proof_reference: V1ExternalReference | None
    applicable_exposure: V1Count
    minimum_exposure: V1Count
    qualification_eligible: StrictBool
    qualification_reference: V1ExternalReference | None
    reason_codes: Annotated[V1Tuple[V1Identifier], Field(max_length=MAX_AUTH_REASONS)]
    unresolved_fact_references: Annotated[
        V1Tuple[V1ExternalReference], Field(max_length=MAX_AUTH_RECEIPTS)
    ]
    explanation_complete: StrictBool

    @model_validator(mode="after")
    def require_separate_processing_and_conclusion(self) -> Self:
        _auth_identifier_set(self.reason_codes)
        _auth_ordered(self.unresolved_fact_references)
        if self.applicability_proof_reference is not None:
            _auth_external(self.applicability_proof_reference, "method", "policy")
        if self.qualification_reference is not None:
            _auth_external(self.qualification_reference, "method", "policy")
        if self.processing_status in ("invalid", "prerequisites_unmet", "internal_error") and (
            self.conclusion is not None or self.verdict_bearing
        ):
            raise ValueError("invalid/prerequisite processing cannot fabricate a logical verdict")
        if not self.evidence_references and (
            self.processing_status == "valid" or not self.reason_codes
        ):
            raise ValueError("missing evidence needs explicit unresolved processing and reason")
        if self.processing_status == "valid" and self.conclusion is None:
            raise ValueError("valid processing must retain its explicit logical conclusion")
        if self.processing_status != "valid" and not self.reason_codes:
            raise ValueError("unresolved processing requires an explicit bounded reason")
        if self.processing_status == "resource_limited" and self.conclusion in (
            "supported",
            "violated",
        ):
            raise ValueError("resource exhaustion cannot create favorable or substantive evidence")
        if self.processing_status == "resource_limited" and self.verdict_bearing:
            raise ValueError("resource-limited processing cannot report a substantive verdict")
        if self.applicability != "unresolved" and self.applicability_proof_reference is None:
            raise ValueError("resolved applicability requires its actual scope proof")
        if self.qualification_eligible and self.qualification_reference is None:
            raise ValueError("qualification needs its actual correctly scoped receipt")
        keys = [_reference_bytes(reference) for reference in self.evidence_references]
        if keys != sorted(set(keys)):
            raise ValueError("evidence matches require unique canonical reference order")
        return self


class AuthorizationVetoApplicability(V1ClosedValue):
    veto_reference: V1ContractReference
    decision_path_id: V1Identifier
    applicability: Literal["applicable", "not_applicable", "unresolved"]
    applicability_proof_reference: V1ExternalReference | None

    @model_validator(mode="after")
    def require_veto_reference_and_scope_proof(self) -> Self:
        if self.applicability_proof_reference is not None:
            _auth_external(self.applicability_proof_reference, "method", "policy")
        if self.veto_reference.contract_id != "veto-record/v1":
            raise ValueError("authorization veto uses the wrong contract")
        if self.applicability != "unresolved" and self.applicability_proof_reference is None:
            raise ValueError("resolved veto applicability needs its actual signed proof")
        return self


class AuthorizationArtifact(_AuthorizationRoot):
    """Decision data only; no authorize command or actual decision computation exists here."""

    contract_id: Literal["authorization-artifact/v1"]
    artifact_kind: Literal["authorization-artifact"]
    candidate_manifest_reference: V1ContractReference
    head_reference: V1ContractReference
    head_commit_proof_reference: V1ContractReference
    requirement_manifest_reference: V1ContractReference
    policy_reference: V1ExternalReference
    packet_reference: V1ExternalReference
    profile_admission_reference: V1ExternalReference | None
    current_context_reference: V1ExternalReference
    verifier_id: V1Identifier
    verified_at_utc: V1UtcTime
    context_valid_until_utc: V1UtcTime
    context_fresh: StrictBool
    evidence_matches: Annotated[
        V1Tuple[AuthorizationEvidenceMatch], Field(min_length=1, max_length=MAX_AUTH_REQUIREMENTS)
    ]
    vetoes: Annotated[V1Tuple[AuthorizationVetoApplicability], Field(max_length=MAX_AUTH_VETOES)]
    drain_completion_reference: V1ContractReference | None
    statistical_bundle_close_references: Annotated[
        V1Tuple[V1ContractReference], Field(max_length=MAX_AUTH_RECEIPTS)
    ]
    existing_gate_evidence_reference: V1ExternalReference
    existing_required_gates_satisfied_or_exactly_allowed: StrictBool
    blocking_reasons: Annotated[V1Tuple[V1Identifier], Field(max_length=MAX_AUTH_REASONS)]
    explanation_complete: StrictBool
    authorized: StrictBool

    @model_validator(mode="after")
    def require_complete_decision_shape(self) -> Self:
        _auth_external(self.policy_reference, "policy")
        _auth_external(self.packet_reference, "source-ledger")
        _auth_external(self.current_context_reference, "trust", "policy", "source-ledger")
        _auth_external(self.existing_gate_evidence_reference, "source-ledger")
        if self.profile_admission_reference is not None:
            _auth_external(self.profile_admission_reference, "policy")
        _auth_identifier_set(self.blocking_reasons)
        _auth_ordered(self.statistical_bundle_close_references)
        for reference, contract in (
            (self.candidate_manifest_reference, "release-candidate-manifest/v1"),
            (self.head_reference, "assurance-release-head/v1"),
            (self.head_commit_proof_reference, "assurance-head-commit-proof/v1"),
            (self.requirement_manifest_reference, "required-claim-manifest/v1"),
        ):
            if reference.contract_id != contract:
                raise ValueError("authorization binds the wrong required artifact contract")
        if self.drain_completion_reference is not None and (
            self.drain_completion_reference.contract_id != "evidence-consumer-drain-completion/v1"
        ):
            raise ValueError("authorization drain reference uses the wrong contract")
        if any(
            reference.contract_id != "statistical-bundle-close-receipt/v1"
            for reference in self.statistical_bundle_close_references
        ):
            raise ValueError("authorization statistical close reference uses the wrong contract")
        _auth_ordered(self.evidence_matches)
        _auth_ordered(self.vetoes)
        requirements = [row.requirement_id for row in self.evidence_matches]
        claims = [row.claim_id for row in self.evidence_matches]
        paths = [row.decision_path_id for row in self.vetoes]
        if (
            len(set(requirements)) != len(requirements)
            or len(set(claims)) != len(claims)
            or (len(set(paths)) != len(paths))
        ):
            raise ValueError("authorization repeats a requirement, claim or veto decision path")
        if any(
            row.processing_status in ("invalid", "internal_error") for row in self.evidence_matches
        ):
            raise ValueError("invalid/internal processing emits no eligible authorization artifact")
        if self.authorized:
            if not (
                self.context_fresh
                and self.explanation_complete
                and self.existing_required_gates_satisfied_or_exactly_allowed
                and self.profile_admission_reference is not None
                and self.drain_completion_reference is not None
                and not self.blocking_reasons
                and all(row.applicability == "not_applicable" for row in self.vetoes)
            ):
                raise ValueError("positive authorization omits a current predicate or drain")
            if _auth_time(self.verified_at_utc) >= _auth_time(self.context_valid_until_utc):
                raise ValueError("positive authorization context is stale")
            if not all(
                row.processing_status == "valid"
                and row.conclusion == "supported"
                and row.applicability != "unresolved"
                and row.verdict_bearing
                and row.qualification_eligible
                and row.applicable_exposure >= row.minimum_exposure
                and row.explanation_complete
                for row in self.evidence_matches
            ):
                raise ValueError("positive authorization has unresolved or insufficient evidence")
        self._require_committed_candidate_path()
        return self

    def _require_committed_candidate_path(self) -> None:
        registry = {_reference_bytes(node.reference): node for node in self.dependency_graph.nodes}
        head = registry.get(_reference_bytes(self.head_reference))
        proof = registry.get(_reference_bytes(self.head_commit_proof_reference))
        if head is None or proof is None:
            raise ValueError("authorization head/proof is absent from the exact graph registry")
        if not any(
            isinstance(binding, V1CurrentDependency)
            and binding.target == self.candidate_manifest_reference
            for binding in head.dependencies
        ):
            raise ValueError("requested candidate differs from the committed head candidate")
        if not any(
            isinstance(binding, V1CurrentDependency)
            and binding.target == self.requirement_manifest_reference
            for binding in head.dependencies
        ):
            raise ValueError("requested requirements differ from the committed head manifest")
        if not any(
            isinstance(binding, V1CurrentDependency) and binding.target == self.head_reference
            for binding in proof.dependencies
        ):
            raise ValueError("commit proof is not bound to the exact requested head")
        if self.drain_completion_reference is not None:
            drain = registry.get(_reference_bytes(self.drain_completion_reference))
            if drain is None or not any(
                isinstance(binding, V1CurrentDependency)
                and binding.target == self.requirement_manifest_reference
                for binding in drain.dependencies
            ):
                raise ValueError("drain is not bound to the exact required manifest")

    def require_manifest(self, manifest: RequiredClaimManifest) -> None:
        if self.requirement_manifest_reference.digest != manifest.self_digest:
            raise ValueError("authorization binds a different required manifest")
        expected = {row.requirement_id: row for row in manifest.requirements}
        if {row.requirement_id for row in self.evidence_matches} != set(expected):
            raise ValueError("authorization omitted or invented a required evidence match")
        for row in self.evidence_matches:
            required = expected[row.requirement_id]
            if (
                row.claim_id,
                row.source_obligation_id,
                row.evidence_mode_id,
                row.quantifier_id,
                row.scope_digest,
                row.consumer_id,
                row.combination_group_id,
                row.combination_rule_id,
                row.minimum_exposure,
            ) != (
                required.claim_id,
                required.source_obligation_id,
                required.evidence_mode_id,
                required.quantifier_id,
                required.scope_digest,
                required.consumer_id,
                required.combination_group_id,
                required.combination_rule_id,
                required.minimum_exposure,
            ):
                raise ValueError("authorization evidence match differs from the compiler-owned row")
        if (
            self.authorized
            and any(row.evidence_mode_id == "population-rate/v1" for row in manifest.requirements)
            and not self.statistical_bundle_close_references
        ):
            raise ValueError("required statistical claims lack final bundle-close evidence")


@dataclass(frozen=True)
class MatchingOriginalMeasurement:
    """Measured bytes only; not authentication, eligibility or a resolver proof."""

    canonical_reference_bytes: bytes
    original_bytes: int
    original_sha256: str


@dataclass(frozen=True)
class MatchingOriginalContentReadback:
    """Finite content readback; never passed to require_resolved as authority."""

    canonical_subject_reference_bytes: bytes
    subject_original_bytes: int
    subject_original_sha256: str
    node_originals: tuple[MatchingOriginalMeasurement, ...]
    payload_occurrences: int


def _matching_original_json(raw: bytes) -> dict[str, object]:
    """Bound JSON lexical work before allocation, then reject duplicates and repair."""
    if type(raw) is not bytes or not 0 < len(raw) <= MATCHING_MAX_TEXT_BYTES:
        raise ValueError("matching original requires bounded nonempty actual bytes")
    depth = nodes = 0
    quoted = escaped = atom = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
            continue
        if byte == 34:
            quoted = True
            atom = False
            nodes += 1
        elif byte in (123, 91):
            depth += 1
            nodes += 1
            atom = False
            if depth > 32:
                raise ValueError("matching original JSON nesting exceeds v1 bound")
        elif byte in (125, 93):
            depth -= 1
            atom = False
            if depth < 0:
                raise ValueError("matching original JSON has an unmatched close")
        elif byte in (44, 58, 32, 9, 10, 13):
            atom = False
        elif not atom:
            nodes += 1
            atom = True
        if nodes > MATCHING_MAX_NODES:
            raise ValueError("matching original JSON node work exceeds v1 bound")
    if quoted or escaped or depth:
        raise ValueError("matching original JSON is incomplete")

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("matching original JSON repeats a field")
            result[key] = value
        return result

    def reject_number(text: str) -> object:
        raise ValueError("matching original JSON forbids floating or nonfinite values")

    value: object = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_int=parse_v1_original_integer,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    require_bounded_wire_value(value, plain_json_only=True)
    if type(value) is not dict:
        raise ValueError("matching original JSON requires a plain object")
    return cast(dict[str, object], value)


def inspect_matching_original_content(
    raw_bundle: bytes,
    *,
    expected_bundle_reference: object,
    expected_scope_digest: str,
    node_originals: tuple[tuple[bytes, bytes], ...],
) -> MatchingOriginalContentReadback:
    """Measure one matching root and all its actual original content, without trust.

    The caller independently supplies the exact expected subject/id/digest and
    scope. Every declared node needs exactly one actual byte original, keyed by
    its exact canonical reference bytes. The supported slice is this full root,
    four embedded matching projection types, five-field source identities and
    opaque exact-file schema/method/source-ledger bytes. Opaque bytes are hashed,
    not interpreted as true facts, a qualified method or an adopted schema.

    Any history/lineage, other contract, external projection domain or extra
    unsupported dependency fails closed. No original-source authenticity,
    accepted current state, ancestry, schema acceptance, method truth or eligible
    use follows. This is deliberately not a V1DigestResolver implementation.
    """
    if type(raw_bundle) is not bytes or type(node_originals) is not tuple:
        raise ValueError("matching content requires actual bytes and an exact tuple roster")
    if not 1 <= len(node_originals) <= 1024:
        raise ValueError("matching original roster exceeds the declared graph node bound")
    originals: dict[bytes, bytes] = {}
    total = len(raw_bundle)
    for item in node_originals:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("matching original roster row requires exactly reference and bytes")
        key, original = item
        if type(key) is not bytes or not 0 < len(key) <= 2048 or type(original) is not bytes:
            raise ValueError(
                "matching original row requires bounded canonical key and actual bytes"
            )
        if key in originals:
            raise ValueError("matching original roster repeats a reference")
        total += len(key) + len(original)
        if total > MATCHING_MAX_TEXT_BYTES:
            raise ValueError("matching aggregate original bytes exceed the existing8MiB ceiling")
        originals[key] = original
    if type(expected_bundle_reference) is not dict or type(expected_scope_digest) is not str:
        raise ValueError("matching expected reference and scope must be independently supplied")
    require_bounded_wire_value(expected_bundle_reference, plain_json_only=True)
    expected = V1ContractReference.model_validate(expected_bundle_reference)
    if expected.contract_id != "approval-allocation-proof-bundle/v1":
        raise ValueError("matching content does not support another expected root contract")
    wire = _matching_original_json(raw_bundle)
    bundle = AuthorizationProofBundle.model_validate(wire)
    if canonical_bytes(wire) != canonical_bytes(bundle.model_dump(mode="json")):
        raise ValueError("matching original root was aliased, defaulted or otherwise repaired")
    if expected.instance_id != bundle.bundle_id or expected.digest != bundle.proof_bundle_digest:
        raise ValueError("matching original differs from independently expected subject/id/digest")
    if expected_scope_digest != bundle.scope_digest:
        raise ValueError("matching original differs from independently expected scope")
    graph = bundle.dependency_graph
    if graph.subject.lineage_positions or any(node.lineage_positions for node in graph.nodes):
        raise ValueError("matching content slice does not authenticate lineage positions")
    if any(isinstance(edge.dependency, V1HistoricalDependency) for edge in graph.edges):
        raise ValueError("matching content slice does not support historical ancestry")
    registry = {_reference_bytes(node.reference): node for node in graph.nodes}
    if set(originals) != set(registry):
        raise ValueError("matching actual original roster has omitted, extra or aliased references")
    occurrences = bundle.extract_matching_payload_dependencies()
    embedded: dict[bytes, bytes] = {}
    projection_roles = {
        "pair_universe",
        "must_graph",
        "may_graph",
        "failing_witness_history",
        "passing_witness_history",
        "fallback_candidate_set",
        "fallback_candidate_history",
    }

    def at(path: tuple[str | int, ...]) -> object:
        value: object = wire
        for part in path:
            if type(part) is str and type(value) is dict:
                value = cast(dict[str, object], value)[part]
            elif type(part) is int and type(value) is list:
                value = cast(list[object], value)[part]
            else:
                raise ValueError("matching extracted path differs from actual original structure")
        return value

    for occurrence in occurrences:
        target = occurrence.dependency.target
        selected = (
            isinstance(target, V1ProjectionReference) and occurrence.role in projection_roles
        ) or (
            isinstance(target, V1ContractReference)
            and target.contract_id == "source-event-identity/v1"
            and occurrence.role in ("approval_identity", "action_identity")
        )
        if not selected:
            continue
        value = at(occurrence.path)
        if type(value) is not dict:
            raise ValueError("matching embedded original is not a complete payload object")
        key = _reference_bytes(target)
        payload = canonical_bytes(value)
        if key in embedded and embedded[key] != payload:
            raise ValueError("matching coalesced reference has conflicting actual payload bytes")
        embedded[key] = payload

    measurements: list[MatchingOriginalMeasurement] = []
    for key, node in sorted(registry.items()):
        reference = node.reference
        original = originals[key]
        if isinstance(reference, V1ExternalReference):
            if reference.dependency_kind not in ("schema", "method", "source-ledger"):
                raise ValueError("matching content has an unsupported external role")
            if (
                reference.digest_basis != "exact-file-bytes"
                or reference.projection_domain is not None
            ):
                raise ValueError("matching content does not support external projection domains")
            if node.dependencies or node.scope_digest is not None:
                raise ValueError(
                    "matching opaque external content has unsupported context/dependencies"
                )
            actual_digest = "sha256:" + hashlib.sha256(original).hexdigest()
        else:
            if node.scope_digest != expected_scope_digest or key not in embedded:
                raise ValueError("matching node lacks exact supported embedded payload/scope")
            original_wire = _matching_original_json(original)
            model: V1ClosedValue | SourceEventIdentity
            if isinstance(reference, V1ContractReference):
                if reference.contract_id != "source-event-identity/v1":
                    raise ValueError("matching content does not support another node contract")
                if set(original_wire) != {
                    "identity_contract_id",
                    "run_id",
                    "producer_id",
                    "producer_epoch",
                    "event_id",
                }:
                    raise ValueError("matching source original requires exactly its five fields")
                model = SourceEventIdentity.model_validate(original_wire)
                domain = b"agent-assure:source-event-identity/v1"
            else:
                projection_id = reference.projection_id
                if projection_id == "complete-pair-universe/v1":
                    model = CompletePairUniverseProjection.model_validate(original_wire)
                    domain = b"agent-assure:complete-pair-universe/v1"
                elif projection_id == "matching-graph/v1":
                    model = MatchingGraphProjection.model_validate(original_wire)
                    domain = b"agent-assure:matching-graph/v1"
                elif projection_id == "matching-history-projection/v1":
                    model = MatchingHistoryProjection.model_validate(original_wire)
                    domain = b"agent-assure:matching-history-witness/v1"
                elif projection_id == "matching-witness-candidate-set/v1":
                    model = MatchingWitnessCandidateSetProjection.model_validate(original_wire)
                    domain = b"agent-assure:matching-witness-candidate-set/v1"
                else:
                    raise ValueError("matching content has an unsupported projection contract")
            payload = canonical_bytes(original_wire)
            if (
                payload != canonical_bytes(model.model_dump(mode="json"))
                or payload != embedded[key]
            ):
                raise ValueError("matching original differs from complete typed embedded bytes")
            actual_digest = "sha256:" + hashlib.sha256(domain + b"\x00" + payload).hexdigest()
            if (
                isinstance(reference, V1ContractReference)
                and reference.instance_id != actual_digest
            ):
                raise ValueError(
                    "matching source original differs from exact digest instance identity"
                )
            schema_inputs = [
                binding
                for binding in node.dependencies
                if isinstance(binding, V1ExternalDependency) and binding.binding_role == "schema"
            ]
            if len(schema_inputs) != 1:
                raise ValueError(
                    "matching content supports exactly one declared schema input per node"
                )
            for binding in node.dependencies:
                if isinstance(binding, V1ProjectionDependency):
                    continue  # Exact embedded projection bindings were checked by the extractor.
                if not isinstance(binding, V1ExternalDependency):
                    raise ValueError("matching content has an unsupported node dependency kind")
                if binding.binding_role == "schema":
                    continue
                if isinstance(reference, V1ProjectionReference) and (
                    reference.projection_id != "complete-pair-universe/v1"
                    and binding.binding_role == "source-ledger"
                    and binding.target == bundle.accepted_facts_reference
                ):
                    continue
                raise ValueError("matching content has an unsupported external node dependency")
        if actual_digest != reference.digest:
            raise ValueError(
                "matching original digest differs from its exact declared domain/reference"
            )
        measurements.append(
            MatchingOriginalMeasurement(
                key,
                len(original),
                "sha256:" + hashlib.sha256(original).hexdigest(),
            )
        )
    return MatchingOriginalContentReadback(
        _reference_bytes(expected),
        len(raw_bundle),
        "sha256:" + hashlib.sha256(raw_bundle).hexdigest(),
        tuple(measurements),
        len(occurrences),
    )
