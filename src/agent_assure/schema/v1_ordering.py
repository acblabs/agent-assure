"""Method-local ordering and producer closure; no new wire root or trust policy.

Storage order is never causal. The caller must supply a verifier-owned admission
resolver; this module checks its exact bindings but does not authenticate keys,
resolve trust, discover producers or confer authorization. The results are
conditional on those admitted facts and remain nonauthorizing.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from collections.abc import Iterable
from typing import Literal, Protocol, Self

from pydantic import model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    MAX_V1_WIRE_TEXT_BYTES,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1Tuple,
)
from agent_assure.schema.v1_identity import SourceEventIdentity

MAX_ORDERING_RECORDS = 65_536
MAX_ORDERING_PROJECTION_BYTES = MAX_V1_WIRE_TEXT_BYTES
ORDERED_IDENTITY_DOMAIN = b"agent-assure:producer-terminal-count:ordered-identities/v1\x00"
ADMISSION_DOMAIN = b"agent-assure:ordering-admission-subject/v1\x00"
OrderingBasis = Literal[
    "authoritative_global", "authoritative_producer_local", "transport_only", "none"
]
ExplicitBasis = Literal["workflow_transition", "communication", "lifecycle"]
AdmissionKind = Literal["source_sequence", "terminal_marker", "happens_before", "gap_clearance"]
ClosureState = Literal["unestablished", "pending", "closed", "invalid", "profile_required"]


class SequenceDomain(V1ClosedValue):
    run_id: V1Identifier
    scope_digest: V1Digest
    producer_id: V1Identifier
    producer_epoch: V1Identifier
    channel: V1Identifier
    event_class: V1Identifier
    authority_contract_id: V1Identifier
    authority_contract_digest: V1Digest

    def binds(self, identity: SourceEventIdentity) -> bool:
        return (self.run_id, self.producer_id, self.producer_epoch) == (
            identity.run_id,
            identity.producer_id,
            identity.producer_epoch,
        )


class QualifiedSequence(V1ClosedValue):
    basis: Literal["authoritative_global", "authoritative_producer_local"]
    domain: SequenceDomain
    index: V1Count
    # The source producer epoch is not a global-clock epoch.
    global_sequence_epoch: V1Identifier | None
    provenance_digest: V1Digest

    @model_validator(mode="after")
    def _validate_epoch(self) -> Self:
        if (self.basis == "authoritative_global") != (self.global_sequence_epoch is not None):
            raise ValueError("global sequencing requires an explicit global sequence epoch")
        return self


class OrderingObservation(V1ClosedValue):
    identity: SourceEventIdentity
    content_digest: V1Digest
    transport_ordinal: V1Count
    basis: OrderingBasis
    source_sequence: QualifiedSequence | None

    @model_validator(mode="after")
    def _validate_basis(self) -> Self:
        if self.source_sequence is None:
            if self.basis not in {"transport_only", "none"}:
                raise ValueError("authoritative ordering requires a qualified source sequence")
        elif self.basis != self.source_sequence.basis or not self.source_sequence.domain.binds(
            self.identity
        ):
            raise ValueError("source sequence has the wrong ordering basis or source identity")
        return self

    def sequence_admission_request(self) -> AdmissionRequest:
        sequence = self.source_sequence
        if sequence is None:
            raise ValueError("transport-only or absent order has no sequence admission subject")
        # Redelivery at a different storage ordinal is idempotent.
        value = self.model_dump(mode="json", exclude={"transport_ordinal"})
        return _request("source_sequence", value, sequence.domain, sequence.provenance_digest)


class TerminalCountMarker(V1ClosedValue):
    profile: Literal["producer-terminal-count/v1"]
    domain: SequenceDomain
    first_index: V1Count
    final_exclusive: V1Count
    expected_count: V1Count
    ordered_identity_digest: V1Digest
    provenance_digest: V1Digest

    def admission_request(self) -> AdmissionRequest:
        return _request(
            "terminal_marker", self.model_dump(mode="json"), self.domain, self.provenance_digest
        )


class GapClearance(V1ClosedValue):
    """Explicit no-remaining-gap observation bound to one terminal marker."""

    marker_subject_digest: V1Digest
    domain: SequenceDomain
    provenance_digest: V1Digest

    def admission_request(self) -> AdmissionRequest:
        return _request(
            "gap_clearance", self.model_dump(mode="json"), self.domain, self.provenance_digest
        )


class HappensBeforeFact(V1ClosedValue):
    before: SourceEventIdentity
    after: SourceEventIdentity
    basis: ExplicitBasis
    scope_digest: V1Digest
    authority_contract_id: V1Identifier
    authority_contract_digest: V1Digest
    provenance_digest: V1Digest

    @model_validator(mode="after")
    def _validate_endpoints(self) -> Self:
        if self.before == self.after or self.before.run_id != self.after.run_id:
            raise ValueError("happens-before requires distinct endpoints in one run")
        return self

    def admission_request(self) -> AdmissionRequest:
        return AdmissionRequest(
            kind="happens_before",
            subject_digest=_subject_digest(self.model_dump(mode="json")),
            scope_digest=self.scope_digest,
            authority_contract_id=self.authority_contract_id,
            authority_contract_digest=self.authority_contract_digest,
            provenance_digest=self.provenance_digest,
        )


class AdmissionRequest(V1ClosedValue):
    kind: AdmissionKind
    subject_digest: V1Digest
    scope_digest: V1Digest
    authority_contract_id: V1Identifier
    authority_contract_digest: V1Digest
    provenance_digest: V1Digest


class AdmissionBinding(V1ClosedValue):
    """A verifier-owned lookup result; its structure alone proves no authenticity."""

    request: AdmissionRequest
    verification_evidence_digest: V1Digest


class AdmissionResolver(Protocol):
    """Resolve only independently authenticated, admitted evidence for this exact request."""

    def __call__(self, request: AdmissionRequest, /) -> AdmissionBinding | None: ...


def _subject_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(ADMISSION_DOMAIN + canonical_bytes(value)).hexdigest()


def _request(
    kind: AdmissionKind, value: object, domain: SequenceDomain, provenance: str
) -> AdmissionRequest:
    return AdmissionRequest(
        kind=kind,
        subject_digest=_subject_digest(value),
        scope_digest=domain.scope_digest,
        authority_contract_id=domain.authority_contract_id,
        authority_contract_digest=domain.authority_contract_digest,
        provenance_digest=provenance,
    )


class _ProjectionBudget:
    """One shared bound on encoded projections retained or hashed in a calculation."""

    def __init__(self) -> None:
        self.used = 0

    def consume(self, amount: int) -> None:
        self.used += amount
        if self.used > MAX_ORDERING_PROJECTION_BYTES:
            raise ValueError("ordering aggregate projection byte bound exceeded")

    def value_bytes(self, value: V1ClosedValue) -> bytes:
        raw = canonical_bytes(value.model_dump(mode="json"))
        self.consume(len(raw))
        return raw


def _admitted(
    request: AdmissionRequest, resolver: AdmissionResolver | None, budget: _ProjectionBudget
) -> AdmissionBinding | None:
    if resolver is None:
        return None
    binding = resolver(request)
    if binding is None:
        return None
    if not isinstance(binding, AdmissionBinding):
        raise TypeError("admission resolver must return an exact binding or None")
    checked = AdmissionBinding.model_validate(binding)
    if checked.request != request:
        raise ValueError("admission binding substituted a different exact subject or context")
    budget.value_bytes(checked)
    return checked


def ordered_identity_digest(identities: Iterable[SourceEventIdentity]) -> str:
    """Domain-separated SHA-256 of the RFC 8785 identity array in sequence order.

    Bound count and bytes incrementally; neither gaps nor declared spans allocate
    memory. The caller must provide qualified sequence order, not transport order.
    """
    return _ordered_identity_digest(identities, _ProjectionBudget())


def _ordered_identity_digest(
    identities: Iterable[SourceEventIdentity], budget: _ProjectionBudget
) -> str:
    hasher = hashlib.sha256(ORDERED_IDENTITY_DOMAIN)
    hasher.update(b"[")
    budget.consume(2)
    for index, item in enumerate(identities):
        if index >= MAX_ORDERING_RECORDS:
            raise ValueError("ordering record bound exceeded")
        identity = SourceEventIdentity.model_validate(item)
        raw = canonical_bytes(identity.model_dump(mode="json"))
        budget.consume(len(raw) + int(index > 0))
        if index:
            hasher.update(b",")
        hasher.update(raw)
    hasher.update(b"]")
    return "sha256:" + hasher.hexdigest()


def _deduplicate(
    observations: Iterable[OrderingObservation], budget: _ProjectionBudget
) -> dict[SourceEventIdentity, OrderingObservation]:
    result: dict[SourceEventIdentity, OrderingObservation] = {}
    for index, raw in enumerate(observations):
        if index >= MAX_ORDERING_RECORDS:
            raise ValueError("ordering record bound exceeded")
        item = OrderingObservation.model_validate(raw)
        budget.value_bytes(item)
        prior = result.setdefault(item.identity, item)
        if (prior.content_digest, prior.basis, prior.source_sequence) != (
            item.content_digest,
            item.basis,
            item.source_sequence,
        ):
            raise ValueError("source identity redelivered conflicting content or qualified facts")
    return result


class TerminalClosure(V1ClosedValue):
    status: ClosureState
    reason: V1Identifier
    accepted_count: V1Count
    domain: SequenceDomain | None
    marker_subject_digest: V1Digest | None
    marker_verification_evidence_digest: V1Digest | None
    gap_subject_digest: V1Digest | None
    gap_verification_evidence_digest: V1Digest | None
    authorization_effect: Literal["none"] = "none"

    @model_validator(mode="after")
    def _validate_subject_bindings(self) -> Self:
        has_marker = self.marker_subject_digest is not None
        has_gap = self.gap_subject_digest is not None
        if (
            has_marker != (self.marker_verification_evidence_digest is not None)
            or has_marker != (self.domain is not None)
            or has_gap != (self.gap_verification_evidence_digest is not None)
            or (has_gap and not has_marker)
        ):
            raise ValueError("terminal closure subject and admission evidence bindings must agree")
        if (self.status == "unestablished") != (not has_marker):
            raise ValueError("unestablished closure cannot claim an admitted marker")
        if self.status == "closed" and (not has_gap or not self.accepted_count):
            raise ValueError(
                "closed terminal requires an admitted gap subject and nonempty coverage"
            )
        if self.status == "unestablished" and self.accepted_count:
            raise ValueError("unestablished closure cannot claim accepted coverage")
        return self


def terminal_count_closure(
    observations: Iterable[OrderingObservation],
    marker: TerminalCountMarker | None,
    *,
    admission: AdmissionResolver | None = None,
    gap_clearance: GapClearance | None = None,
) -> TerminalClosure:
    """Check exactly one producer/epoch/channel/class, not global coverage.

    Gap evidence is separately admitted and defaults unresolved. Scan all admitted
    slots before classifying: contradictions outrank unselected profiles, which
    outrank pending/closed. A complete digest contradiction stays invalid even
    without gap clearance. The result retains exact admitted marker and gap
    subject/evidence digests. All encoded material shares one byte budget.
    """
    budget = _ProjectionBudget()
    items = _deduplicate(observations, budget)
    terminal = None if marker is None else TerminalCountMarker.model_validate(marker)
    marker_binding: AdmissionBinding | None = None
    gap_binding: AdmissionBinding | None = None

    def outcome(status: ClosureState, reason: str, count: int = 0) -> TerminalClosure:
        result = TerminalClosure(
            status=status,
            reason=reason,
            accepted_count=count,
            domain=terminal.domain if terminal is not None and marker_binding is not None else None,
            marker_subject_digest=None
            if marker_binding is None
            else marker_binding.request.subject_digest,
            marker_verification_evidence_digest=None
            if marker_binding is None
            else marker_binding.verification_evidence_digest,
            gap_subject_digest=None if gap_binding is None else gap_binding.request.subject_digest,
            gap_verification_evidence_digest=None
            if gap_binding is None
            else gap_binding.verification_evidence_digest,
        )
        budget.value_bytes(result)
        return result

    if terminal is not None:
        budget.value_bytes(terminal)
        marker_binding = _admitted(terminal.admission_request(), admission, budget)
    if terminal is None or marker_binding is None:
        return outcome("unestablished", "no admitted terminal marker")
    span = terminal.final_exclusive - terminal.first_index
    if span < 0 or span != terminal.expected_count:
        return outcome("invalid", "terminal range and declared count disagree")
    if gap_clearance is not None:
        gap = GapClearance.model_validate(gap_clearance)
        budget.value_bytes(gap)
        if (
            gap.domain != terminal.domain
            or gap.marker_subject_digest != marker_binding.request.subject_digest
        ):
            raise ValueError("gap clearance differs from the exact terminal subject or domain")
        gap_binding = _admitted(gap.admission_request(), admission, budget)

    seen_slots: set[int] = set()
    slots: dict[int, SourceEventIdentity] = {}
    duplicate = False
    out_of_range = False
    for item in items.values():
        sequence = item.source_sequence
        if (
            sequence is None
            or sequence.basis != "authoritative_producer_local"
            or sequence.domain != terminal.domain
            or _admitted(item.sequence_admission_request(), admission, budget) is None
        ):
            continue
        if sequence.index in seen_slots:
            duplicate = True
        seen_slots.add(sequence.index)
        if not terminal.first_index <= sequence.index < terminal.final_exclusive:
            out_of_range = True
        else:
            slots[sequence.index] = item.identity
    if duplicate:
        return outcome("invalid", "distinct source identities claim one local slot")
    count = len(slots)
    # Unique in-range cardinality equality proves exact contiguity. A complete
    # contradiction cannot be hidden by pending gap evidence or an outside slot.
    if (
        span
        and count == span
        and (
            _ordered_identity_digest((slots[index] for index in sorted(slots)), budget)
            != terminal.ordered_identity_digest
        )
    ):
        return outcome("invalid", "ordered source identity digest differs", count)
    if span == 0:
        return outcome("profile_required", "empty range needs its admitted policy")
    if out_of_range:
        return outcome("profile_required", "same-domain position outside terminal range")
    if count < span or gap_binding is None:
        return outcome("pending", "qualified in-range records or gap evidence incomplete", count)
    return outcome("closed", "exact unique contiguous admitted coverage and digest", count)


class CausalEdge(V1ClosedValue):
    before: SourceEventIdentity
    after: SourceEventIdentity
    scope_digest: V1Digest
    basis: Literal[
        "authoritative_global",
        "authoritative_producer_local",
        "workflow_transition",
        "communication",
        "lifecycle",
    ]
    admission_subjects: V1Tuple[V1Digest]
    verification_evidence_digests: V1Tuple[V1Digest]

    @model_validator(mode="after")
    def _validate_bindings(self) -> Self:
        expected = (
            2 if self.basis in {"authoritative_global", "authoritative_producer_local"} else 1
        )
        if self.before == self.after or self.before.run_id != self.after.run_id:
            raise ValueError("causal edge requires distinct endpoints in one run")
        if (
            len(self.admission_subjects) != expected
            or len(set(self.admission_subjects)) != expected
            or len(self.verification_evidence_digests) != expected
        ):
            raise ValueError("causal edge must retain exact subject and admission evidence pairs")
        return self


def admitted_causal_edges(
    observations: Iterable[OrderingObservation],
    explicit_facts: Iterable[HappensBeforeFact] = (),
    *,
    admission: AdmissionResolver | None = None,
) -> tuple[CausalEdge, ...]:
    """Return a deterministic sparse edge basis, rejecting contradictory admitted facts.

    Adjacent admitted source positions suffice for transitive sequence order.
    Local partitions include producer/epoch/class/channel; global partitions
    require a separately admitted shared scope and explicit global epoch.
    Disjoint scopes may coexist but no endpoint may bridge distinct scope digests.
    """
    budget = _ProjectionBudget()
    items = _deduplicate(observations, budget)
    partitions: dict[tuple[str, ...], dict[int, tuple[OrderingObservation, AdmissionBinding]]] = (
        defaultdict(dict)
    )
    for item in items.values():
        sequence = item.source_sequence
        if sequence is None:
            continue
        binding = _admitted(item.sequence_admission_request(), admission, budget)
        if binding is None:
            continue
        domain = sequence.domain
        common = (
            sequence.basis,
            domain.run_id,
            domain.scope_digest,
            domain.authority_contract_id,
            domain.authority_contract_digest,
            domain.channel,
            domain.event_class,
        )
        partition: tuple[str, ...]
        if sequence.basis == "authoritative_producer_local":
            partition = (*common, domain.producer_id, domain.producer_epoch)
        else:
            assert sequence.global_sequence_epoch is not None
            partition = (*common, sequence.global_sequence_epoch)
        positions = partitions[partition]
        if sequence.index in positions:
            raise ValueError("distinct admitted identities claim one sequence slot")
        positions[sequence.index] = (item, binding)
    edges: dict[bytes, CausalEdge] = {}
    vertex_scopes: dict[SourceEventIdentity, str] = {}

    def append(edge: CausalEdge) -> None:
        for endpoint in (edge.before, edge.after):
            if vertex_scopes.setdefault(endpoint, edge.scope_digest) != edge.scope_digest:
                raise ValueError(
                    "causal graph must not compose distinct admitted scopes at one identity"
                )
        encoded = canonical_bytes(edge.model_dump(mode="json"))
        if encoded not in edges:
            budget.consume(len(encoded))
            edges[encoded] = edge

    for positions in partitions.values():
        ordered = [positions[index] for index in sorted(positions)]
        for (before, left), (after, right) in zip(ordered, ordered[1:], strict=False):
            sequence = before.source_sequence
            assert sequence is not None
            append(
                CausalEdge(
                    before=before.identity,
                    after=after.identity,
                    scope_digest=sequence.domain.scope_digest,
                    basis=sequence.basis,
                    admission_subjects=(left.request.subject_digest, right.request.subject_digest),
                    verification_evidence_digests=(
                        left.verification_evidence_digest,
                        right.verification_evidence_digest,
                    ),
                )
            )
    for index, raw in enumerate(explicit_facts):
        if index >= MAX_ORDERING_RECORDS:
            raise ValueError("happens-before fact bound exceeded")
        fact = HappensBeforeFact.model_validate(raw)
        budget.value_bytes(fact)
        binding = _admitted(fact.admission_request(), admission, budget)
        if binding is None:
            continue
        if fact.before not in items or fact.after not in items:
            raise ValueError("admitted happens-before endpoint is not in the observation set")
        for endpoint in (fact.before, fact.after):
            seq = items[endpoint].source_sequence
            if seq is not None and seq.domain.scope_digest != fact.scope_digest:
                raise ValueError("happens-before scope differs from qualified endpoint")
        append(
            CausalEdge(
                before=fact.before,
                after=fact.after,
                scope_digest=fact.scope_digest,
                basis=fact.basis,
                admission_subjects=(binding.request.subject_digest,),
                verification_evidence_digests=(binding.verification_evidence_digest,),
            )
        )
    outgoing: dict[SourceEventIdentity, set[SourceEventIdentity]] = defaultdict(set)
    indegree = dict.fromkeys(items, 0)
    for edge in edges.values():
        if edge.after not in outgoing[edge.before]:
            outgoing[edge.before].add(edge.after)
            indegree[edge.after] += 1
    ready = deque(item for item, degree in indegree.items() if degree == 0)
    count = 0
    while ready:
        item_id = ready.popleft()
        count += 1
        for following in outgoing[item_id]:
            indegree[following] -= 1
            if indegree[following] == 0:
                ready.append(following)
    if count != len(items):
        raise ValueError("admitted ordering facts form a causal cycle")
    return tuple(edges[key] for key in sorted(edges))
