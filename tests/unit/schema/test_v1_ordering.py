from __future__ import annotations

import hashlib
import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema import v1_ordering as ordering
from agent_assure.schema.v1_identity import SourceEventIdentity

D = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
D3 = "sha256:" + "c" * 64
FIXTURE = Path(__file__).parents[2] / "fixtures/v1/schema/wave2/ordering-terminal-count-cases.json"


def domain(**changes: Any) -> ordering.SequenceDomain:
    return ordering.SequenceDomain.model_validate(
        dict(
            run_id="run",
            scope_digest=D,
            producer_id="producer",
            producer_epoch="epoch",
            channel="channel",
            event_class="event",
            authority_contract_id="contract/v1",
            authority_contract_digest=D2,
        )
        | changes
    )


def event(
    index: int,
    event_id: str | None = None,
    *,
    selected: ordering.SequenceDomain | None = None,
    ordinal: int = 0,
    basis: ordering.OrderingBasis = "authoritative_producer_local",
    global_epoch: str = "clock-1",
) -> ordering.OrderingObservation:
    bound = domain() if selected is None else selected
    identity = SourceEventIdentity(
        identity_contract_id="source-event-identity/v1",
        run_id=bound.run_id,
        producer_id=bound.producer_id,
        producer_epoch=bound.producer_epoch,
        event_id=event_id if event_id is not None else f"event-{index}",
    )
    sequence = (
        ordering.QualifiedSequence(
            basis=basis,
            domain=bound,
            index=index,
            global_sequence_epoch=global_epoch if basis == "authoritative_global" else None,
            provenance_digest=D3,
        )
        if basis in ("authoritative_global", "authoritative_producer_local")
        else None
    )
    return ordering.OrderingObservation(
        identity=identity,
        content_digest=D,
        transport_ordinal=ordinal,
        basis=basis,
        source_sequence=sequence,
    )


def marker(
    records: tuple[ordering.OrderingObservation, ...],
    *,
    first: int = 7,
    final: int = 10,
    count: int = 3,
    selected: ordering.SequenceDomain | None = None,
) -> ordering.TerminalCountMarker:
    return ordering.TerminalCountMarker(
        profile="producer-terminal-count/v1",
        domain=domain() if selected is None else selected,
        first_index=first,
        final_exclusive=final,
        expected_count=count,
        ordered_identity_digest=ordering.ordered_identity_digest(
            record.identity for record in records
        ),
        provenance_digest=D3,
    )


def gap(terminal: ordering.TerminalCountMarker) -> ordering.GapClearance:
    return ordering.GapClearance(
        marker_subject_digest=terminal.admission_request().subject_digest,
        domain=terminal.domain,
        provenance_digest=D3,
    )


def synthetic_lookup(*subjects: ordering.AdmissionRequest) -> ordering.AdmissionResolver:
    """Finite synthetic fixture only; this is explicitly not a trust verifier."""
    bindings = {
        subject.subject_digest: ordering.AdmissionBinding(
            request=subject,
            verification_evidence_digest=D,
        )
        for subject in subjects
    }

    def lookup(request: ordering.AdmissionRequest) -> ordering.AdmissionBinding | None:
        return bindings.get(request.subject_digest)

    return lookup


def close(
    records: tuple[ordering.OrderingObservation, ...],
    terminal: ordering.TerminalCountMarker | None,
    *,
    clear: bool = True,
    admit_marker: bool = True,
) -> ordering.TerminalClosure:
    subjects = [
        record.sequence_admission_request()
        for record in records
        if record.source_sequence is not None
    ]
    clearance = None if terminal is None or not clear else gap(terminal)
    if terminal is not None and admit_marker:
        subjects.append(terminal.admission_request())
    if clearance is not None:
        subjects.append(clearance.admission_request())
    return ordering.terminal_count_closure(
        records, terminal, admission=synthetic_lookup(*subjects), gap_clearance=clearance
    )


def test_reviewed_terminal_count_cases() -> None:
    a, b, c = records = (event(7, ordinal=2), event(8, ordinal=1), event(9, ordinal=0))
    selected = marker(records)
    cases = {
        "an unresolved gap blocks an equal numeric count": close(records, selected, clear=False),
        "complete range with reversed ordered identities": close(
            records, marker(tuple(reversed(records)))
        ),
        "distinct events at the same local slot": close((a, event(7, "different"), c), selected),
        "empty range needs explicit selection": close((), marker((), first=7, final=7, count=0)),
        "exact source redelivery is idempotent": close(
            (*records, a.model_copy(update={"transport_ordinal": 6})), selected
        ),
        "marker arrives before any source facts": close((), selected),
        "marker count must equal exclusive span": close(records, marker(records, count=2)),
        "one slot missing under an admitted marker": close((a, c), selected),
        "out-of-order delivery closes contiguous range": close((c, a, b), selected),
        "records without an admitted marker": close(records, selected, admit_marker=False),
        "source-local slot outside selected range remains unclassified": close(
            (*records, event(10)), selected
        ),
        "transport-only position cannot fill a qualified slot": close(
            (a, event(8, basis="transport_only"), c), selected
        ),
        "very large sparse interval remains pending without allocating slots": close(
            (a,), marker((a,), first=7, final=2**53 - 1, count=2**53 - 8)
        ),
    }
    for label, change in {
        "authority_contract": {"authority_contract_id": "other"},
        "channel": {"channel": "other"},
        "epoch": {"producer_epoch": "other"},
        "event_class": {"event_class": "other"},
        "run_scope_fingerprint": {"run_id": "other"},
        "scope": {"scope_digest": D2},
    }.items():
        cases[f"numerically matching {label} cannot fill range"] = close(
            (a, event(8, selected=domain(**change)), c), selected
        )
    expected = json.loads(FIXTURE.read_bytes())["expected_cases"]
    assert {
        name: {"status": value.status, "accepted_count": value.accepted_count}
        for name, value in cases.items()
    } == expected
    assert all(value.authorization_effect == "none" for value in cases.values())


def test_exhaustive_tiny_subsets_and_permutations() -> None:
    count = 0
    for size in range(1, 7):
        records = tuple(event(index) for index in range(7, 7 + size))
        terminal = marker(records, final=7 + size, count=size)
        for mask in range(2**size):
            subset = tuple(row for i, row in enumerate(records) if mask & (1 << i))
            result = close(subset, terminal)
            assert result.status == ("closed" if len(subset) == size else "pending")
            assert result.accepted_count == len(subset)
            count += 1
    assert count == json.loads(FIXTURE.read_bytes())["subset_checks"]
    records = (event(7), event(8), event(9))
    terminal = marker(records)
    assert all(
        close(permutation, terminal).status == "closed"
        for permutation in itertools.permutations(records)
    )


def test_identity_digest_exact_projection() -> None:
    records = (event(7), event(8), event(9))
    identity_bytes = canonical_bytes(
        [record.identity.model_dump(mode="json") for record in records]
    )
    expected = (
        "sha256:" + hashlib.sha256(ordering.ORDERED_IDENTITY_DOMAIN + identity_bytes).hexdigest()
    )
    assert ordering.ordered_identity_digest(record.identity for record in records) == expected
    assert (
        ordering.ordered_identity_digest(record.identity for record in reversed(records))
        != expected
    )


def test_only_bound_admission_and_gap_can_close() -> None:
    records = (event(7), event(8), event(9))
    terminal = marker(records)
    clearance = gap(terminal)
    assert ordering.terminal_count_closure(records, terminal).status == "unestablished"
    admission = synthetic_lookup(
        terminal.admission_request(),
        clearance.admission_request(),
        records[0].sequence_admission_request(),
    )
    assert (
        ordering.terminal_count_closure(
            records, terminal, admission=admission, gap_clearance=clearance
        ).accepted_count
        == 1
    )
    all_source = synthetic_lookup(
        terminal.admission_request(), *(row.sequence_admission_request() for row in records)
    )
    assert (
        ordering.terminal_count_closure(
            records, terminal, admission=all_source, gap_clearance=clearance
        ).status
        == "pending"
    )
    with pytest.raises(ValueError, match="gap clearance differs"):
        ordering.terminal_count_closure(
            records, terminal, admission=all_source, gap_clearance=gap(marker(records, count=2))
        )
    with pytest.raises(ValidationError):
        ordering.terminal_count_closure(
            records, terminal, admission=all_source, gap_clearance=False
        )  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="exact binding"):
        ordering.terminal_count_closure(records, terminal, admission=lambda _: True)  # type: ignore[arg-type,return-value]

    wrong = ordering.AdmissionBinding(
        request=clearance.admission_request(), verification_evidence_digest=D
    )
    with pytest.raises(ValueError, match="substituted"):
        ordering.terminal_count_closure(records, terminal, admission=lambda _: wrong)


def test_strict_identity_and_conflicting_redelivery() -> None:
    row = event(7)
    with pytest.raises(ValueError, match="conflicting content"):
        close(
            (row, row.model_copy(update={"content_digest": D2})), marker((row,), final=8, count=1)
        )
    with pytest.raises(ValidationError, match="wrong ordering basis or source identity"):
        ordering.OrderingObservation.model_validate(
            row.model_dump()
            | {"source_sequence": event(7, selected=domain(producer_epoch="other")).source_sequence}
        )
    with pytest.raises(ValidationError):
        event(True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="global sequence epoch"):
        ordering.QualifiedSequence(
            basis="authoritative_global",
            domain=domain(),
            index=1,
            global_sequence_epoch=None,
            provenance_digest=D3,
        )
    with pytest.raises(ValidationError, match="qualified source sequence"):
        ordering.OrderingObservation.model_validate(row.model_dump() | {"source_sequence": None})
    assert len({event(7).identity, event(7, "distinct").identity}) == 2


def test_causal_edges_use_only_admitted_sequence_or_explicit_facts() -> None:
    a, b, c = event(7, ordinal=9), event(8, ordinal=0), event(9, basis="transport_only")
    assert ordering.admitted_causal_edges((a, b, c)) == ()
    lookup = synthetic_lookup(a.sequence_admission_request(), b.sequence_admission_request())
    edges = ordering.admitted_causal_edges((c, b, a), admission=lookup)
    assert [(edge.before, edge.after, edge.basis) for edge in edges] == [
        (a.identity, b.identity, "authoritative_producer_local")
    ]
    fact = ordering.HappensBeforeFact(
        before=b.identity,
        after=c.identity,
        basis="communication",
        scope_digest=D,
        authority_contract_id="explicit/v1",
        authority_contract_digest=D2,
        provenance_digest=D3,
    )
    lookup = synthetic_lookup(
        a.sequence_admission_request(), b.sequence_admission_request(), fact.admission_request()
    )
    assert len(ordering.admitted_causal_edges((a, b, c), (fact,), admission=lookup)) == 2
    assert ordering.admitted_causal_edges(
        (c, b, a), (fact,), admission=lookup
    ) == ordering.admitted_causal_edges((a, b, c), (fact,), admission=lookup)
    reverse = fact.model_copy(update={"before": b.identity, "after": a.identity})
    lookup = synthetic_lookup(
        a.sequence_admission_request(), b.sequence_admission_request(), reverse.admission_request()
    )
    with pytest.raises(ValueError, match="causal cycle"):
        ordering.admitted_causal_edges((a, b), (reverse,), admission=lookup)
    other = event(8, selected=domain(producer_id="other"))
    assert (
        ordering.admitted_causal_edges(
            (a, other),
            admission=synthetic_lookup(
                a.sequence_admission_request(), other.sequence_admission_request()
            ),
        )
        == ()
    )


def test_global_sequence_requires_a_shared_admitted_global_domain() -> None:
    a = event(7, basis="authoritative_global")
    b = event(9, selected=domain(producer_id="other"), basis="authoritative_global")
    lookup = synthetic_lookup(a.sequence_admission_request(), b.sequence_admission_request())
    assert len(ordering.admitted_causal_edges((a, b), admission=lookup)) == 1
    assert close((a, b), marker((a, b), final=9, count=2)).status == "pending"
    c = event(
        9,
        selected=domain(producer_id="second"),
        basis="authoritative_global",
        global_epoch="other-clock",
    )
    assert (
        ordering.admitted_causal_edges(
            (a, c),
            admission=synthetic_lookup(
                a.sequence_admission_request(), c.sequence_admission_request()
            ),
        )
        == ()
    )
    collision = event(7, selected=domain(producer_id="other"), basis="authoritative_global")
    with pytest.raises(ValueError, match="one sequence slot"):
        ordering.admitted_causal_edges(
            (a, collision),
            admission=synthetic_lookup(
                a.sequence_admission_request(), collision.sequence_admission_request()
            ),
        )


def test_resource_caps_before_unbounded_projections(monkeypatch: pytest.MonkeyPatch) -> None:
    records = (event(7), event(8), event(9))
    terminal = marker(records)
    monkeypatch.setattr(ordering, "MAX_ORDERING_RECORDS", 2)
    with pytest.raises(ValueError, match="record bound"):
        ordering.terminal_count_closure(records, terminal)
    with pytest.raises(ValueError, match="record bound"):
        ordering.ordered_identity_digest(row.identity for row in records)
    monkeypatch.setattr(ordering, "MAX_ORDERING_PROJECTION_BYTES", 1)
    with pytest.raises(ValueError, match="byte bound"):
        ordering.ordered_identity_digest((records[0].identity,))
    with pytest.raises(ValueError, match="byte bound"):
        ordering.terminal_count_closure(records[:1], terminal)


def test_terminal_status_has_fixed_invalid_precedence_under_permutation() -> None:
    a, b, c = records = (event(7), event(8), event(9))
    terminal = marker(records)
    contradictory = (a, b, event(7, "duplicate"), event(10, "outside"))
    outcomes = [
        close(permutation, terminal) for permutation in itertools.permutations(contradictory)
    ]
    assert all(value.status == "invalid" and value.accepted_count == 0 for value in outcomes)
    assert all(value == outcomes[0] for value in outcomes)
    # Contradiction is established by an exact complete but mismatched identity
    # commitment; a missing gap clearance or outside slot cannot hide it.
    mismatch = marker((c, b, a))
    assert close(records, mismatch, clear=False).status == "invalid"
    assert close((*records, event(10)), mismatch, clear=False).status == "invalid"
    assert (
        close((event(10), event(10, "other")), marker((), first=7, final=7, count=0)).status
        == "invalid"
    )


def test_closure_binds_admitted_marker_and_exact_gap_subjects() -> None:
    records = (event(7), event(8), event(9))
    terminal = marker(records)
    first = close(records, terminal)
    assert first.marker_subject_digest == terminal.admission_request().subject_digest
    assert first.gap_subject_digest == gap(terminal).admission_request().subject_digest
    assert first.marker_verification_evidence_digest == D
    assert first.gap_verification_evidence_digest == D
    second_marker = terminal.model_copy(update={"provenance_digest": D2})
    second = close(records, second_marker)
    assert second.status == first.status == "closed" and second.domain == first.domain
    assert second != first
    assert second.marker_subject_digest != first.marker_subject_digest
    assert second.gap_subject_digest != first.gap_subject_digest
    pending = close(records, terminal, clear=False)
    assert pending.marker_subject_digest == first.marker_subject_digest
    assert pending.gap_subject_digest is None
    unestablished = ordering.terminal_count_closure(records, terminal)
    assert unestablished.domain is None and unestablished.marker_subject_digest is None
    with pytest.raises(ValidationError, match="requires an admitted gap"):
        ordering.TerminalClosure.model_validate(
            first.model_dump()
            | {"gap_subject_digest": None, "gap_verification_evidence_digest": None}
        )
    with pytest.raises(ValidationError, match="bindings must agree"):
        ordering.TerminalClosure.model_validate(
            first.model_dump() | {"marker_verification_evidence_digest": None}
        )


def test_causal_edges_retain_scope_and_admission_and_never_bridge_scopes() -> None:
    a, b, c, d = tuple(event(index, basis="transport_only") for index in (7, 8, 9, 10))

    def relation(
        before: ordering.OrderingObservation, after: ordering.OrderingObservation, scope: str
    ) -> ordering.HappensBeforeFact:
        return ordering.HappensBeforeFact(
            before=before.identity,
            after=after.identity,
            basis="communication",
            scope_digest=scope,
            authority_contract_id="explicit/v1",
            authority_contract_digest=D2,
            provenance_digest=D3,
        )

    left = relation(a, b, D)
    bridge = relation(b, c, D2)
    resolver = synthetic_lookup(left.admission_request(), bridge.admission_request())
    for facts in ((left, bridge), (bridge, left)):
        with pytest.raises(ValueError, match="distinct admitted scopes"):
            ordering.admitted_causal_edges((a, b, c), facts, admission=resolver)
    disjoint = relation(c, d, D2)
    resolver = synthetic_lookup(left.admission_request(), disjoint.admission_request())
    edges = ordering.admitted_causal_edges((d, b, c, a), (disjoint, left), admission=resolver)
    by_scope = {edge.scope_digest: edge for edge in edges}
    assert set(by_scope) == {D, D2}
    for fact in (left, disjoint):
        edge = by_scope[fact.scope_digest]
        assert edge.admission_subjects == (fact.admission_request().subject_digest,)
        assert edge.verification_evidence_digests == (D,)
    with pytest.raises(ValidationError, match="subject and admission evidence pairs"):
        ordering.CausalEdge.model_validate(
            edges[0].model_dump() | {"verification_evidence_digests": ()}
        )
    one, two = event(7), event(8)
    resolver = synthetic_lookup(one.sequence_admission_request(), two.sequence_admission_request())
    (edge,) = ordering.admitted_causal_edges((one, two), admission=resolver)
    assert edge.scope_digest == D
    assert edge.admission_subjects == (
        one.sequence_admission_request().subject_digest,
        two.sequence_admission_request().subject_digest,
    )
    assert edge.verification_evidence_digests == (D, D)


def test_shared_projection_budget_charges_multiple_materialized_categories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = (event(7), event(8))
    cap = sum(len(canonical_bytes(row.model_dump(mode="json"))) for row in records)
    monkeypatch.setattr(ordering, "MAX_ORDERING_PROJECTION_BYTES", cap)
    assert ordering.admitted_causal_edges(records) == ()
    resolver = synthetic_lookup(*(record.sequence_admission_request() for record in records))
    with pytest.raises(ValueError, match="aggregate projection byte bound"):
        ordering.admitted_causal_edges(records, admission=resolver)
    # Each order identity projection fits on its own; terminal calculation must
    # share the budget with retained source/marker/admission material.
    terminal = marker(records, final=9, count=2)
    with pytest.raises(ValueError, match="aggregate projection byte bound"):
        close(records, terminal)
