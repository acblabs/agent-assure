from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.schema import v1_ordering as ordering
from agent_assure.schema.v1_identity import SourceEventIdentity
from agent_assure.streaming import v1_evidence_completeness as evidence

SCOPE = "sha256:" + "a" * 64
CONTRACT = "sha256:" + "b" * 64
PROVENANCE = "sha256:" + "c" * 64
CONTENT = "sha256:" + "d" * 64
OTHER_CONTENT = "sha256:" + "e" * 64
VERIFIED = "sha256:" + "f" * 64
FIXTURE = Path(__file__).parents[2] / "fixtures/v1/evid-01/completeness-cases.json"
CASES = json.loads(FIXTURE.read_bytes())["cases"]


def domain(epoch: str) -> ordering.SequenceDomain:
    return ordering.SequenceDomain(
        run_id="run-1",
        scope_digest=VERIFIED if epoch == "foreign" else SCOPE,
        producer_id="other-producer" if epoch == "other" else "primary-producer",
        producer_epoch=epoch,
        channel="channel",
        event_class="event",
        authority_contract_id="contract/v1",
        authority_contract_digest=CONTRACT,
    )


def roster(*epochs: str, resolved: bool = True) -> evidence.EvidenceRoster:
    return evidence.EvidenceRoster(
        predicate_id="predicate",
        run_id="run-1",
        scope_digest=SCOPE,
        membership_resolved=resolved,
        required_domains=tuple(map(domain, epochs)),
    )


def observation(label: str) -> ordering.OrderingObservation:
    epoch, raw_index, *extra = label.split(":")
    index = int(raw_index)
    variant = extra[0] if extra else ""
    mode: ordering.OrderingBasis
    if variant == "transport":
        mode = "transport_only"
    elif variant.startswith("global"):
        mode = "authoritative_global"
    else:
        mode = "authoritative_producer_local"
    selected = domain(epoch)
    return ordering.OrderingObservation(
        identity=SourceEventIdentity(
            identity_contract_id="source-event-identity/v1",
            run_id=selected.run_id,
            producer_id=selected.producer_id,
            producer_epoch=selected.producer_epoch,
            event_id=f"event-{index}" if variant != "distinct" else f"late-event-{index}",
        ),
        content_digest=OTHER_CONTENT if variant in {"conflict", "global-conflict"} else CONTENT,
        transport_ordinal=100 if variant in {"again", "global-again"} else 10 - index,
        basis=mode,
        source_sequence=(
            None
            if mode == "transport_only"
            else ordering.QualifiedSequence(
                basis=mode,
                domain=selected,
                index=index,
                global_sequence_epoch="global-1" if mode == "authoritative_global" else None,
                provenance_digest=PROVENANCE,
            )
        ),
    )


def terminal(label: str) -> ordering.TerminalCountMarker:
    epoch, *extra = label.split(":")
    variant = extra[0] if extra else ""
    positions = (7,) if epoch == "other" else (7, 8)
    identities = [observation(f"{epoch}:{i}").identity.model_dump() for i in positions]
    if variant == "reversed":
        identities.reverse()
    # These fixtures use ASCII values and keys. The independent expected digest
    # uses stdlib JSON instead of the producer-closure digest helper.
    raw = json.dumps(identities, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(b"agent-assure:producer-terminal-count:ordered-identities/v1\0" + raw)
    return ordering.TerminalCountMarker(
        profile="producer-terminal-count/v1",
        domain=domain(epoch),
        first_index=7,
        final_exclusive=positions[-1] + 1,
        expected_count=len(positions) - int(variant == "count"),
        ordered_identity_digest="sha256:" + digest.hexdigest(),
        provenance_digest=PROVENANCE,
    )


def clearance(label: str) -> ordering.GapClearance:
    selected = terminal(label)
    return ordering.GapClearance(
        marker_subject_digest=selected.admission_request().subject_digest,
        domain=selected.domain,
        provenance_digest=PROVENANCE,
    )


def decode(frame: dict[str, Any]) -> evidence.EvidenceShard:
    # The producer_exit label is scenario context. Lifecycle metadata is
    # outside the evidence-closure input, so this label contributes no facts.
    return evidence.EvidenceShard(
        roster=roster(*frame["roster"], resolved=frame.get("resolved", True)),
        observations=tuple(map(observation, frame.get("records", []))),
        markers=tuple(map(terminal, frame.get("markers", []))),
        gap_clearances=tuple(map(clearance, frame.get("gaps", []))),
        known_loss=tuple(map(domain, frame.get("loss", []))),
    )


def fixture_admission(
    shards: tuple[evidence.EvidenceShard, ...],
    *,
    withhold: str = "",
) -> ordering.AdmissionResolver:
    requests: set[ordering.AdmissionRequest] = set()
    for shard in shards:
        requests.update(
            item.sequence_admission_request()
            for item in shard.observations
            if item.source_sequence is not None
        )
        requests.update(item.admission_request() for item in shard.markers)
        requests.update(item.admission_request() for item in shard.gap_clearances)
    bindings = {
        item: ordering.AdmissionBinding(request=item, verification_evidence_digest=VERIFIED)
        for item in requests
        if item.kind != withhold
    }
    return bindings.get


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_frozen_consumer_cases_and_every_restart(case: dict[str, Any]) -> None:
    frames = case["frames"]
    shards = tuple(map(decode, frames))
    admission = fixture_admission(shards)
    full = evidence.replay_fixture_coverage(shards, admission=admission)
    accepted: dict[ordering.SequenceDomain, ordering.TerminalClosure] = {}
    for length, frame in enumerate(frames, start=1):
        prefix = evidence.replay_fixture_coverage(shards[:length], admission=admission)
        result = prefix.result
        assert result.authorization_effect == "none"
        assert result.status == frame["status"]
        if "closure" in frame:
            assert {
                item.domain.producer_epoch: item.closure.status for item in result.domains
            } == frame["closure"]
        assert {item.domain.producer_epoch: item.status for item in result.domains} == frame[
            "domains"
        ]
        assert [item.producer_epoch for item in result.unknown_domains] == frame.get("unknown", [])
        assert [
            item.domain.producer_epoch for item in result.domains if item.accepted_closure
        ] == frame["accepted"]
        for item in result.domains:
            if item.accepted_closure is not None:
                original = accepted.setdefault(item.domain, item.accepted_closure)
                assert item.accepted_closure == original
                assert original.status == "closed"
                assert original.marker_verification_evidence_digest == VERIFIED
                assert original.gap_verification_evidence_digest == VERIFIED
                assert original.accepted_count == (1 if item.domain == domain("other") else 2)
        assert prefix.resume(shards[length:], admission=admission).result == full.result


def test_readmitted_closure_requires_exact_verifier_facts() -> None:
    shard = decode(CASES[0]["frames"][0])
    for omitted in ("source_sequence", "terminal_marker", "gap_clearance"):
        result = evidence.replay_fixture_coverage(
            (shard,), admission=fixture_admission((shard,), withhold=omitted)
        ).result
        assert result.status == "incomplete"
        assert all(item.accepted_closure is None for item in result.domains)
    substituted = clearance("e1").admission_request()
    binding = ordering.AdmissionBinding(request=substituted, verification_evidence_digest=VERIFIED)
    with pytest.raises(ValueError, match="substituted"):
        evidence.replay_fixture_coverage((shard,), admission=lambda _: binding)


def test_same_run_transport_only_event_holds_membership() -> None:
    closed = decode(CASES[0]["frames"][0])
    tail = evidence.EvidenceShard(
        roster=closed.roster, observations=(observation("e1:9:transport"),)
    )
    shards = (closed, tail)
    result = evidence.replay_fixture_coverage(shards, admission=fixture_admission(shards)).result
    assert result.unresolved_source_membership
    assert result.status == "incomplete"
    assert all(item.status == "complete" for item in result.domains)


def test_loss_is_retained_on_original_epoch_after_restart() -> None:
    case = next(
        item for item in CASES if item["name"] == "restart keeps open predecessor and known loss"
    )
    shards = tuple(map(decode, case["frames"]))
    result = evidence.replay_fixture_coverage(shards, admission=fixture_admission(shards)).result
    assert {item.domain.producer_epoch: item.known_loss for item in result.domains} == {
        "e1": True,
        "e2": False,
    }


def test_roster_requires_exact_nonempty_domains_and_cannot_forget_an_epoch() -> None:
    with pytest.raises(ValidationError, match="nonempty"):
        roster()
    with pytest.raises(ValidationError, match="distinct"):
        roster("e1", "e1")
    with pytest.raises(ValidationError, match="run and scope"):
        roster("foreign")
    before = evidence.EvidenceShard(roster=roster("e1"))
    after = evidence.EvidenceShard(roster=roster("e2"))
    checkpoint = evidence.replay_fixture_coverage((before,), admission=lambda _: None)
    with pytest.raises(ValueError, match="required domains"):
        checkpoint.resume((after,), admission=lambda _: None)


def test_unadmitted_positions_and_conflicting_delivery_cannot_invalidate_closure() -> None:
    closed = decode(CASES[0]["frames"][0])
    tail = evidence.EvidenceShard(
        roster=closed.roster,
        observations=(
            observation("e1:9"),
            observation("e1:7:conflict"),
            observation("e1:7:global-conflict"),
        ),
    )
    admission = fixture_admission((closed,))
    base = evidence.replay_fixture_coverage((closed,), admission=admission)
    assert base.resume((tail,), admission=admission).result == base.result


def test_evaluation_requires_replay_context_and_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="initial shard"):
        evidence.replay_fixture_coverage((), admission=lambda _: None)
    original = evidence.EvidenceShard(roster=roster("e1"))
    changed = evidence.EvidenceShard(
        roster=evidence.EvidenceRoster.model_validate(
            original.roster.model_dump() | {"predicate_id": "another-predicate"}
        )
    )
    with pytest.raises(ValueError, match="same predicate, run and scope"):
        evidence.replay_fixture_coverage((original, changed), admission=lambda _: None)
    monkeypatch.setattr(evidence, "MAX_ORDERING_RECORDS", 1)
    with pytest.raises(ValueError, match="record bound"):
        evidence.replay_fixture_coverage((original, original), admission=lambda _: None)
    monkeypatch.setattr(evidence, "MAX_ORDERING_PROJECTION_BYTES", 1)
    with pytest.raises(ValueError, match="projection byte bound"):
        evidence.replay_fixture_coverage((original,), admission=lambda _: None)


def test_resume_keeps_exact_prefix_admissions_with_suffix_only_resolver() -> None:
    case = next(
        item
        for item in CASES
        if item["name"] == "restart creates an obligation despite closed predecessor"
    )
    shards = tuple(map(decode, case["frames"]))
    prefix = evidence.replay_fixture_coverage(shards[:1], admission=fixture_admission(shards[:1]))
    original = prefix.result.domains[0].accepted_closure
    assert original is not None
    assert original.marker_subject_digest is not None and original.gap_subject_digest is not None
    suffix = shards[1:]
    resumed = prefix.resume(suffix, admission=fixture_admission(suffix)).result
    assert resumed.status == "complete"
    assert resumed.domains[0].accepted_closure == original
    assert (
        resumed
        == evidence.replay_fixture_coverage(shards, admission=fixture_admission(shards)).result
    )


def test_resume_keeps_rejected_prefix_bindings_and_admits_new_exact_clearance() -> None:
    first = decode(
        {
            "roster": ["e1"],
            "records": ["e1:7", "e1:8"],
            "markers": ["e1"],
            "gaps": ["e1"],
        }
    )
    prefix = evidence.replay_fixture_coverage(
        (first,), admission=fixture_admission((first,), withhold="gap_clearance")
    )
    assert prefix.result.status == "incomplete"
    repeated = prefix.resume((first,), admission=fixture_admission((first,)))
    assert repeated.result.status == "incomplete"
    assert repeated.result.domains[0].accepted_closure is None

    later_receipt = ordering.GapClearance.model_validate(
        first.gap_clearances[0].model_dump() | {"provenance_digest": VERIFIED}
    )
    suffix = evidence.EvidenceShard(roster=first.roster, gap_clearances=(later_receipt,))
    completed = repeated.resume((suffix,), admission=fixture_admission((suffix,))).result
    selected = completed.domains[0].accepted_closure
    assert completed.status == "complete"
    assert selected is not None
    assert selected.gap_subject_digest == later_receipt.admission_request().subject_digest
