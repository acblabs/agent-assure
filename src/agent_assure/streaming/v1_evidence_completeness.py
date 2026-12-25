"""Bounded fixture-only evidence completeness over admitted producer closure."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import chain
from typing import Literal, Self

from pydantic import model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import V1ClosedValue, V1Digest, V1Identifier, V1Tuple
from agent_assure.schema.v1_identity import SourceEventIdentity
from agent_assure.schema.v1_ordering import (
    MAX_ORDERING_PROJECTION_BYTES,
    MAX_ORDERING_RECORDS,
    AdmissionBinding,
    AdmissionRequest,
    AdmissionResolver,
    GapClearance,
    OrderingObservation,
    QualifiedSequence,
    SequenceDomain,
    TerminalClosure,
    TerminalCountMarker,
    terminal_count_closure,
)

CoverageStatus = Literal["complete", "incomplete", "invalid"]


class EvidenceRoster(V1ClosedValue):
    """The verifier-supplied set of required domains for one predicate."""

    predicate_id: V1Identifier
    run_id: V1Identifier
    scope_digest: V1Digest
    membership_resolved: bool
    required_domains: V1Tuple[SequenceDomain]

    @model_validator(mode="after")
    def _exact_roster(self) -> Self:
        if not self.required_domains:
            raise ValueError("evidence completeness requires a nonempty domain roster")
        if len(set(self.required_domains)) != len(self.required_domains):
            raise ValueError("the evidence roster requires distinct sequence domains")
        if any(not self.covers(domain) for domain in self.required_domains):
            raise ValueError("required domains must bind the exact run and scope")
        return self

    def covers(self, domain: SequenceDomain) -> bool:
        return (domain.run_id, domain.scope_digest) == (self.run_id, self.scope_digest)


class EvidenceShard(V1ClosedValue):
    """One fixture evaluation boundary, with no lifecycle or causal authority."""

    roster: EvidenceRoster
    observations: V1Tuple[OrderingObservation] = ()
    markers: V1Tuple[TerminalCountMarker] = ()
    gap_clearances: V1Tuple[GapClearance] = ()
    known_loss: V1Tuple[SequenceDomain] = ()


@dataclass(frozen=True)
class DomainCoverage:
    domain: SequenceDomain
    status: CoverageStatus
    reason: str
    known_loss: bool
    closure: TerminalClosure
    accepted_closure: TerminalClosure | None


@dataclass(frozen=True)
class EvidenceCoverage:
    roster: EvidenceRoster
    domains: tuple[DomainCoverage, ...]
    unknown_domains: tuple[SequenceDomain, ...]
    unresolved_source_membership: bool
    status: CoverageStatus
    authorization_effect: Literal["none"] = field(default="none", init=False)


@dataclass(frozen=True)
class EvidenceCoverageReplay:
    """Verifier-owned in-memory fixture inputs and their conditional result."""

    shards: tuple[EvidenceShard, ...]
    result: EvidenceCoverage
    _admissions: tuple[tuple[AdmissionRequest, AdmissionBinding | None], ...] = field(repr=False)

    def resume(
        self, shards: Iterable[EvidenceShard], *, admission: AdmissionResolver
    ) -> EvidenceCoverageReplay:
        """Replay the exact prefix bindings and resolve new requests in the suffix.

        Remember missing bindings as well as accepted ones so the suffix cannot
        retroactively admit a prefix. Derive results from the replayed inputs.
        """
        prior = dict(self._admissions)

        def resolve(request: AdmissionRequest) -> AdmissionBinding | None:
            if request in prior:
                return prior[request]
            return admission(request)

        return replay_fixture_coverage(chain(self.shards, shards), admission=resolve)


@dataclass
class _DomainLedger:
    records: list[OrderingObservation] = field(default_factory=list)
    has_global_only_observation: bool = False
    marker: TerminalCountMarker | None = None
    gaps: dict[str, GapClearance] = field(default_factory=dict)
    known_loss: bool = False
    conflict: str | None = None
    accepted: TerminalClosure | None = None
    attempted_closure: bool = False

    def selected_gap(self) -> GapClearance | None:
        if self.marker is None:
            return None
        return self.gaps.get(self.marker.admission_request().subject_digest)

    def evaluate(self, admission: AdmissionResolver) -> TerminalClosure:
        return terminal_count_closure(
            self.records if self.marker is not None else (),
            self.marker,
            admission=admission,
            gap_clearance=self.selected_gap(),
        )

    def retain_accepted_closure(self, admission: AdmissionResolver) -> None:
        if (
            self.attempted_closure
            or self.conflict
            or self.known_loss
            or self.marker is None
            or len(self.records) < self.marker.expected_count
            or self.selected_gap() is None
        ):
            return
        # Both the admitted marker and existing records persist. Once a full
        # count is present, an obstructed closure cannot be repaired by adding
        # records to those exact terminal positions.
        self.attempted_closure = True
        closure = self.evaluate(admission)
        if closure.status == "closed":
            self.accepted = closure

    def coverage(self, domain: SequenceDomain, admission: AdmissionResolver) -> DomainCoverage:
        closure = self.evaluate(admission)
        if self.conflict is not None:
            status: CoverageStatus = "invalid"
            reason = self.conflict
        elif self.accepted is not None and closure.status != "closed":
            status = "invalid"
            reason = "admitted evidence contradicts accepted closure"
        elif closure.status == "invalid":
            status = "invalid"
            reason = closure.reason
        elif self.known_loss:
            status = "incomplete"
            reason = "known loss in the required sequence domain"
        elif closure.status == "closed" and self.has_global_only_observation:
            status = "incomplete"
            reason = "admitted observation lacks a verified producer-local position"
        elif closure.status == "closed":
            status = "complete"
            reason = closure.reason
        else:
            status = "incomplete"
            reason = closure.reason
        return DomainCoverage(domain, status, reason, self.known_loss, closure, self.accepted)


@dataclass
class _SourceIdentityLedger:
    content_digest: str
    content_conflict: bool = False
    in_scope_sequence: QualifiedSequence | None = None


class _Replay:
    def __init__(self, admission: AdmissionResolver) -> None:
        self.resolve = admission
        self.admissions: dict[AdmissionRequest, AdmissionBinding | None] = {}
        self.claimed: dict[SequenceDomain, _DomainLedger] = {}
        self.identities: dict[SourceEventIdentity, _SourceIdentityLedger] = {}
        self.roster: EvidenceRoster | None = None
        self.unresolved_source_membership = False

    def _admitted(self, request: AdmissionRequest) -> bool:
        if request not in self.admissions:
            binding = self.resolve(request)
            if binding is not None:
                if not isinstance(binding, AdmissionBinding):
                    raise TypeError("admission resolver must return an exact binding or None")
                binding = AdmissionBinding.model_validate(binding)
                if binding.request != request:
                    raise ValueError("admission binding substituted a different exact subject")
            self.admissions[request] = binding
        return self.admissions[request] is not None

    def _ledger(self, domain: SequenceDomain) -> _DomainLedger:
        if domain not in self.claimed:
            self.claimed[domain] = _DomainLedger()
        return self.claimed[domain]

    def _observation(self, item: OrderingObservation, roster: EvidenceRoster) -> None:
        if item.identity.run_id != roster.run_id:
            return
        sequence = item.source_sequence
        if sequence is None:
            self.unresolved_source_membership = True
            return
        ledger = self._ledger(sequence.domain) if roster.covers(sequence.domain) else None
        if not self._admitted(item.sequence_admission_request()):
            return

        # An admitted observation can contradict an exact source identity across scopes.
        # Its sequence and coverage obligations still belong to its own scope.
        identity = self.identities.setdefault(
            item.identity, _SourceIdentityLedger(item.content_digest)
        )
        if identity.content_digest != item.content_digest:
            identity.content_conflict = True
        prior = identity.in_scope_sequence
        if identity.content_conflict or (
            ledger is not None and prior is not None and prior != sequence
        ):
            reason = "conflicting admitted source identity"
            if prior is not None:
                self._ledger(prior.domain).conflict = reason
            if ledger is not None:
                ledger.conflict = reason
        if ledger is not None and prior is None:
            identity.in_scope_sequence = sequence
            if sequence.basis == "authoritative_producer_local":
                ledger.records.append(item)
            else:
                ledger.has_global_only_observation = True

    def advance(self, shard: EvidenceShard) -> None:
        roster = shard.roster
        previous = self.roster
        if previous is not None:
            if (roster.predicate_id, roster.run_id, roster.scope_digest) != (
                previous.predicate_id,
                previous.run_id,
                previous.scope_digest,
            ):
                raise ValueError("a replay must retain the same predicate, run and scope")
            if not set(previous.required_domains).issubset(roster.required_domains):
                raise ValueError("a restart must retain its preceding required domains")
        self.roster = roster
        for item in shard.observations:
            self._observation(item, roster)
        for marker in shard.markers:
            if not roster.covers(marker.domain):
                continue
            ledger = self._ledger(marker.domain)
            if self._admitted(marker.admission_request()):
                if ledger.marker is None:
                    ledger.marker = marker
                elif ledger.marker != marker:
                    ledger.conflict = "conflicting admitted terminal markers"
        for clearance in shard.gap_clearances:
            if roster.covers(clearance.domain):
                ledger = self._ledger(clearance.domain)
                if self._admitted(clearance.admission_request()):
                    ledger.gaps.setdefault(clearance.marker_subject_digest, clearance)
        for domain in shard.known_loss:
            if roster.covers(domain):
                self._ledger(domain).known_loss = True
        for domain in roster.required_domains:
            self._ledger(domain).retain_accepted_closure(self.admissions.get)

    def result(self, roster: EvidenceRoster) -> EvidenceCoverage:
        unknown = set(self.claimed).difference(roster.required_domains)
        domains = tuple(
            self.claimed[domain].coverage(domain, self.admissions.get)
            for domain in roster.required_domains
        )
        if any(item.status == "invalid" for item in domains):
            status: CoverageStatus = "invalid"
        elif (
            unknown
            or self.unresolved_source_membership
            or not roster.membership_resolved
            or any(item.status != "complete" for item in domains)
        ):
            status = "incomplete"
        else:
            status = "complete"
        return EvidenceCoverage(
            roster,
            domains,
            tuple(
                sorted(unknown, key=lambda domain: canonical_bytes(domain.model_dump(mode="json")))
            ),
            self.unresolved_source_membership,
            status,
        )


def replay_fixture_coverage(
    shards: Iterable[EvidenceShard], *, admission: AdmissionResolver
) -> EvidenceCoverageReplay:
    """Rebuild coverage from bounded shards and independently supplied exact admission.

    A shard boundary can establish an accepted closure before later evidence
    contradicts it. Transport ordinals inside a shard carry no source authority.
    The resolver can admit observations in other scopes of the selected run for
    identity contradiction checks. Coverage applies only to the supplied roster.
    """
    replay = _Replay(admission)
    history: list[EvidenceShard] = []
    records = encoded_bytes = 0
    for raw in shards:
        shard = EvidenceShard.model_validate(raw)
        records += (
            1
            + len(shard.observations)
            + len(shard.markers)
            + len(shard.gap_clearances)
            + len(shard.known_loss)
        )
        if records > MAX_ORDERING_RECORDS:
            raise ValueError("evidence replay exceeds the ordering record bound")
        encoded_bytes += len(canonical_bytes(shard.model_dump(mode="json")))
        if encoded_bytes > MAX_ORDERING_PROJECTION_BYTES:
            raise ValueError("evidence replay exceeds the ordering projection byte bound")
        replay.advance(shard)
        history.append(shard)
    if not history:
        raise ValueError("evidence replay requires an initial shard with a predicate roster")
    return EvidenceCoverageReplay(
        tuple(history), replay.result(history[-1].roster), tuple(replay.admissions.items())
    )
