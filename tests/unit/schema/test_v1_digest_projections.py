"""Exact identity and provisional root projections; no dependency acceptance."""

from __future__ import annotations

import copy
import hashlib
import json
from types import MappingProxyType
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from agent_assure.canonical import v1 as canonical_v1
from agent_assure.canonical.v1 import source_event_identity_projection_bytes as project
from agent_assure.schema import v1_authorization as matching_wire
from agent_assure.schema import v1_release as release_wire
from agent_assure.schema.v1_base import V1_SCHEMA_CONTRACT_IDS
from agent_assure.schema.v1_identity import SourceEventIdentity

IDENTITY = {
    "identity_contract_id": "source-event-identity/v1",
    "run_id": "r",
    "producer_id": "p",
    "producer_epoch": "e",
    "event_id": "v",
}
COMPONENTS = ("run_id", "producer_id", "producer_epoch", "event_id")
KNOWN_BYTES = (
    b'{"event_id":"v","identity_contract_id":"source-event-identity/v1",'
    b'"producer_epoch":"e","producer_id":"p","run_id":"r"}'
)


def test_source_identity_projection_matches_independently_written_canonical_bytes() -> None:
    assert project(IDENTITY) == KNOWN_BYTES
    reordered = dict(reversed(tuple(IDENTITY.items())))
    assert project(reordered) == KNOWN_BYTES
    assert IDENTITY == json.loads(KNOWN_BYTES)


def test_source_identity_projection_preserves_raw_unicode_case_whitespace_and_escapes() -> None:
    value = {
        **IDENTITY,
        "run_id": " Run ",
        "producer_id": "\u00e9",
        "producer_epoch": "e\u0301",
        "event_id": 'line\n"\\',
    }
    actual = project(value)
    expected = (
        r'{"event_id":"line\n\"\\","identity_contract_id":"source-event-identity/v1",'
        '"producer_epoch":"e\u0301","producer_id":"\u00e9","run_id":" Run "}'
    ).encode("utf-8")
    assert actual == expected
    assert json.loads(actual) == value
    assert actual != project({**value, "producer_epoch": "\u00e9"})
    assert actual != project({**value, "run_id": " run "})


def test_source_identity_projection_keeps_delimiter_collisions_distinct() -> None:
    first = {**IDENTITY, "run_id": "a:b", "producer_id": "c"}
    second = {**IDENTITY, "run_id": "a", "producer_id": "b:c"}
    assert ":".join((first["run_id"], first["producer_id"])) == ":".join(
        (second["run_id"], second["producer_id"])
    )
    assert project(first) != project(second)


@pytest.mark.parametrize("field", COMPONENTS)
def test_source_identity_projection_accepts_512_astral_characters_without_truncation(
    field: str,
) -> None:
    value = {**IDENTITY, field: "\U0001f9ea" * 512}
    assert json.loads(project(value)) == value


@pytest.mark.parametrize("missing", tuple(IDENTITY))
def test_source_identity_projection_never_supplies_missing_fields(missing: str) -> None:
    value = {key: item for key, item in IDENTITY.items() if key != missing}
    with pytest.raises(ValueError):
        project(value)


@pytest.mark.parametrize("extra", ["artifact_kind", "schema_version", "digest", "signature"])
def test_source_identity_projection_never_strips_extra_fields(extra: str) -> None:
    with pytest.raises(ValueError):
        project({**IDENTITY, extra: "unaccepted"})


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("invalid", [None, True, 1, 1.5, b"x", [], {}, "", "x" * 513])
def test_source_identity_projection_rejects_hostile_components_before_serialization(
    monkeypatch: pytest.MonkeyPatch, field: str, invalid: Any
) -> None:
    def forbidden(_: object) -> bytes:
        raise AssertionError("invalid identity reached serialization")

    monkeypatch.setattr(canonical_v1, "canonical_bytes", forbidden)
    with pytest.raises(ValueError):
        project({**IDENTITY, field: invalid})


@pytest.mark.parametrize("invalid", [None, True, "source-event-identity/v2", "x" * 513])
def test_source_identity_projection_requires_the_exact_contract_discriminator(invalid: Any) -> None:
    with pytest.raises(ValueError):
        project({**IDENTITY, "identity_contract_id": invalid})


@pytest.mark.parametrize("field", COMPONENTS)
@pytest.mark.parametrize("invalid", ["\ud800", "\udfff", "\ud83d\ude00"])
def test_source_identity_projection_rejects_invalid_unicode_before_serialization(
    monkeypatch: pytest.MonkeyPatch, field: str, invalid: str
) -> None:
    def forbidden(_: object) -> bytes:
        raise AssertionError("invalid Unicode reached serialization")

    monkeypatch.setattr(canonical_v1, "canonical_bytes", forbidden)
    with pytest.raises(ValueError, match="invalid Unicode"):
        project({**IDENTITY, field: invalid})


def test_source_identity_projection_requires_plain_json_objects_and_strings() -> None:
    class HostileDict(dict[str, str]):
        def __getitem__(self, key: str) -> str:
            raise AssertionError("custom mapping behavior must never execute")

    class StringSubclass(str):
        pass

    subclass_key = {key: value for key, value in IDENTITY.items() if key != "event_id"}
    subclass_key[StringSubclass("event_id")] = "v"
    for invalid in (
        None,
        list(IDENTITY.items()),
        MappingProxyType(IDENTITY),
        HostileDict(IDENTITY),
        SourceEventIdentity.model_validate(IDENTITY),
        {**IDENTITY, "event_id": StringSubclass("v")},
        subclass_key,
    ):
        with pytest.raises(ValueError):
            project(invalid)


def _matching_identity(event_id: str) -> dict[str, str]:
    return {**IDENTITY, "event_id": event_id}


def _matching_vertex(kind: str, event_id: str) -> list[Any]:
    return [kind, _matching_identity(event_id)]


def _matching_graph() -> dict[str, Any]:
    approval = _matching_vertex("approval", "a")
    action = _matching_vertex("action", "x")
    return {
        "contract_id": "matching-graph/v1",
        "graph_role": "must",
        "accepted_facts_digest": "sha256:" + "0" * 64,
        "fixed_pair_universe_digest": "sha256:" + "1" * 64,
        "approval_vertex_keys": [approval],
        "action_vertex_keys": [action],
        "edges": [[approval, action]],
    }


def _matching_history() -> dict[str, Any]:
    graph = _matching_graph()
    return {
        "contract_id": "matching-history-projection/v1",
        "completion_domain_id": "strict-precedence-only/v1",
        "accepted_facts_digest": graph["accepted_facts_digest"],
        "fixed_pair_universe_digest": graph["fixed_pair_universe_digest"],
        "ordered_vertex_keys": [*graph["approval_vertex_keys"], *graph["action_vertex_keys"]],
    }


MATCHING_KNOWN_HISTORY_BYTES = (
    b'{"accepted_facts_digest":"sha256:'
    + b"0" * 64
    + (
        b'","completion_domain_id":"strict-precedence-only/v1",'
        b'"contract_id":"matching-history-projection/v1","fixed_pair_universe_digest":"sha256:'
    )
    + b"1" * 64
    + (
        b'","ordered_vertex_keys":[["approval",{"event_id":"a",'
        b'"identity_contract_id":"source-event-identity/v1","producer_epoch":"e",'
        b'"producer_id":"p","run_id":"r"}],["action",{"event_id":"x",'
        b'"identity_contract_id":"source-event-identity/v1","producer_epoch":"e",'
        b'"producer_id":"p","run_id":"r"}]]}'
    )
)


def test_matching_history_uses_independent_bytes_and_distinct_hash_domain() -> None:
    history, graph = _matching_history(), _matching_graph()
    actual = canonical_v1.matching_history_projection_bytes(history, graph_context=graph)
    assert actual == MATCHING_KNOWN_HISTORY_BYTES
    expected = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-witness/v1\x00" + MATCHING_KNOWN_HISTORY_BYTES,
        ).hexdigest()
    )
    assert canonical_v1.matching_history_digest(history, graph_context=graph) == expected
    wrong = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-projection/v1\x00" + MATCHING_KNOWN_HISTORY_BYTES,
        ).hexdigest()
    )
    assert expected != wrong
    assert (
        canonical_v1.matching_history_projection_bytes(
            dict(reversed(tuple(history.items()))),
            graph_context=graph,
        )
        == actual
    )


def test_matching_history_sequence_is_preserved_and_requires_complete_context() -> None:
    history, graph = _matching_history(), _matching_graph()
    graph["edges"] = []
    original = canonical_v1.matching_history_projection_bytes(history, graph_context=graph)
    history["ordered_vertex_keys"].reverse()
    assert canonical_v1.matching_history_projection_bytes(history, graph_context=graph) != original
    for change in ("missing", "unknown", "facts", "universe"):
        invalid = copy.deepcopy(history)
        if change == "missing":
            invalid["ordered_vertex_keys"].pop()
        elif change == "unknown":
            invalid["ordered_vertex_keys"][0] = _matching_vertex("action", "unknown")
        elif change == "facts":
            invalid["accepted_facts_digest"] = "sha256:" + "2" * 64
        else:
            invalid["fixed_pair_universe_digest"] = "sha256:" + "2" * 64
        with pytest.raises(ValueError):
            canonical_v1.matching_history_projection_bytes(invalid, graph_context=graph)


def test_matching_graph_rejects_noncanonical_sets_pairs_duplicates_and_unknown_members() -> None:
    graph = _matching_graph()
    a1, a2 = _matching_vertex("approval", "a1"), _matching_vertex("approval", "a2")
    x1, x2 = _matching_vertex("action", "x1"), _matching_vertex("action", "x2")
    graph.update(
        approval_vertex_keys=[a1, a2],
        action_vertex_keys=[x1, x2],
        edges=[[a1, x1], [a2, x1], [a1, x2]],
    )
    canonical_v1.matching_graph_projection_bytes(graph)
    for change in ("vertices", "duplicate_vertex", "pairs", "duplicate_pair", "unknown"):
        invalid = copy.deepcopy(graph)
        if change == "vertices":
            invalid["approval_vertex_keys"].reverse()
        elif change == "duplicate_vertex":
            invalid["approval_vertex_keys"].append(a2)
        elif change == "pairs":
            invalid["edges"].reverse()
        elif change == "duplicate_pair":
            invalid["edges"].append([a1, x2])
        else:
            invalid["edges"] = [[_matching_vertex("approval", "unlisted"), x1]]
        with pytest.raises(ValueError):
            canonical_v1.matching_graph_projection_bytes(invalid)


def test_matching_vertex_bytes_preserve_raw_unicode_and_cross_kind_order() -> None:
    graph = _matching_graph()
    graph["approval_vertex_keys"][0][1]["event_id"] = "a"
    graph["action_vertex_keys"][0][1]["event_id"] = "z"
    parsed = matching_wire.MatchingGraphProjection.model_validate(graph)
    approval = matching_wire.matching_vertex_key_bytes(parsed.approval_vertex_keys[0])
    action = matching_wire.matching_vertex_key_bytes(parsed.action_vertex_keys[0])
    assert action < approval
    assert b'"event_id":"z"' in action
    first = _matching_graph()
    first["approval_vertex_keys"][0][1]["producer_epoch"] = "e\u0301"
    second = copy.deepcopy(first)
    second["approval_vertex_keys"][0][1]["producer_epoch"] = "\u00e9"
    assert canonical_v1.matching_graph_projection_bytes(
        first
    ) != canonical_v1.matching_graph_projection_bytes(second)


def _matching_candidate_set() -> dict[str, Any]:
    history = _matching_history()
    failing = copy.deepcopy(history)
    failing["ordered_vertex_keys"].reverse()
    failing_bytes = json.dumps(failing, sort_keys=True, separators=(",", ":")).encode("ascii")
    failing_digest = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-witness/v1\x00" + failing_bytes,
        ).hexdigest()
    )
    digest = (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:matching-history-witness/v1\x00" + MATCHING_KNOWN_HISTORY_BYTES,
        ).hexdigest()
    )
    return {
        "contract_id": "matching-witness-candidate-set/v1",
        "completion_domain_id": history["completion_domain_id"],
        "accepted_facts_digest": history["accepted_facts_digest"],
        "fixed_pair_universe_digest": history["fixed_pair_universe_digest"],
        "candidates": [
            {
                "witness_class": "failing",
                "history_projection": failing,
                "history_digest": failing_digest,
            },
            {
                "witness_class": "passing",
                "history_projection": copy.deepcopy(history),
                "history_digest": digest,
            },
        ],
    }


def test_matching_candidate_set_binds_exact_history_digest_and_canonical_class_order() -> None:
    value, graph = _matching_candidate_set(), _matching_graph()
    graph["graph_role"] = "may"
    actual = canonical_v1.matching_witness_candidate_set_projection_bytes(
        value,
        graph_context=graph,
    )
    assert json.loads(actual)["candidates"][0]["witness_class"] == "failing"
    assert canonical_v1.matching_witness_candidate_set_digest(value, graph_context=graph) == (
        "sha256:"
        + hashlib.sha256(b"agent-assure:matching-witness-candidate-set/v1\x00" + actual).hexdigest()
    )
    for change in ("digest", "order", "duplicate", "root_subject", "history", "extra"):
        invalid = copy.deepcopy(value)
        if change == "digest":
            invalid["candidates"][0]["history_digest"] = "sha256:" + "f" * 64
        elif change == "order":
            invalid["candidates"].reverse()
        elif change == "duplicate":
            invalid["candidates"].insert(1, copy.deepcopy(invalid["candidates"][0]))
        elif change == "root_subject":
            invalid["completion_domain_id"] = "another-domain/v1"
        elif change == "history":
            invalid["candidates"][0]["history_projection"]["ordered_vertex_keys"].pop()
        else:
            invalid["candidates"][0]["diagnostic_history"] = ["a", "x"]
        with pytest.raises(ValueError):
            canonical_v1.matching_witness_candidate_set_projection_bytes(
                invalid,
                graph_context=graph,
            )


@pytest.mark.parametrize("invalid", ["\ud800", "\udfff", "\ud83d\ude00"])
def test_matching_unicode_fails_before_any_canonical_serialization(
    monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    def forbidden(_: object) -> bytes:
        raise AssertionError("invalid Unicode reached canonical serialization")

    graph = _matching_graph()
    graph["approval_vertex_keys"][0][1]["run_id"] = invalid
    monkeypatch.setattr(matching_wire, "canonical_bytes", forbidden)
    monkeypatch.setattr(canonical_v1, "canonical_bytes", forbidden)
    with pytest.raises(ValueError, match="invalid Unicode"):
        canonical_v1.matching_graph_projection_bytes(graph)


def test_matching_wire_rejects_hostile_types_cycles_and_joint_limits_before_jcs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(_: object) -> bytes:
        raise AssertionError("invalid raw wire reached canonical serialization")

    class HostileDict(dict[str, Any]):
        def items(self) -> Any:
            raise AssertionError("custom dict behavior executed")

    class HostileString(str):
        pass

    cycle: dict[str, Any] = {}
    cycle["cycle"] = cycle
    deep: Any = "leaf"
    for _ in range(matching_wire.MATCHING_MAX_DEPTH + 1):
        deep = [deep]
    graph = _matching_graph()
    invalids = (
        HostileDict(graph),
        {**graph, "accepted_facts_digest": HostileString("sha256:" + "0" * 64)},
        {**graph, "edges": tuple(graph["edges"])},
        {**graph, "unexpected": cycle},
        {**graph, "unexpected": deep},
        {**graph, "unexpected": [False] * (matching_wire.MATCHING_MAX_NODES + 1)},
        {**graph, "unexpected": "x" * (matching_wire.MATCHING_MAX_TEXT_BYTES + 1)},
    )
    monkeypatch.setattr(matching_wire, "canonical_bytes", forbidden)
    monkeypatch.setattr(canonical_v1, "canonical_bytes", forbidden)
    for invalid in invalids:
        with pytest.raises(ValueError):
            canonical_v1.matching_graph_projection_bytes(invalid)


def test_matching_pair_universe_and_graph_use_their_exact_domains() -> None:
    graph = _matching_graph()
    universe = {
        "contract_id": "complete-pair-universe/v1",
        "approval_use_semantics": "allocation_feasibility",
        "edge_uncertainty_contract_id": "strict-precedence-only/v1",
        "vertex_identity_contract_id": "source-event-identity/v1",
        "approval_vertex_keys": graph["approval_vertex_keys"],
        "action_vertex_keys": graph["action_vertex_keys"],
        "fixed_non_order_eligible_pairs": graph["edges"],
        "omitted_pairs_semantics": "fixed_ineligible",
        "fixed_pair_universe_complete": True,
    }
    for payload, project_fn, digest_fn, domain in (
        (
            universe,
            canonical_v1.complete_pair_universe_projection_bytes,
            canonical_v1.complete_pair_universe_digest,
            b"agent-assure:complete-pair-universe/v1",
        ),
        (
            graph,
            canonical_v1.matching_graph_projection_bytes,
            canonical_v1.matching_graph_digest,
            b"agent-assure:matching-graph/v1",
        ),
    ):
        expected = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
        assert project_fn(payload) == expected
        assert digest_fn(payload) == (
            "sha256:" + hashlib.sha256(domain + b"\x00" + expected).hexdigest()
        )


# Release projection fixtures extend the declared-value fixtures already used by
# test_v1_wire_contracts.py. They are not signed release or dependency evidence.
_RELEASE_DIGEST = "sha256:" + "1" * 64
_RELEASE_OTHER_DIGEST = "sha256:" + "2" * 64
_RELEASE_THIRD_DIGEST = "sha256:" + "3" * 64
_RELEASE_PROJECTION_MODELS = {
    "assurance-head-commit-proof/v1": release_wire.AssuranceHeadCommitProof,
    "assurance-registry-descriptor/v1": release_wire.AssuranceRegistryDescriptor,
    "assurance-release-head/v1": release_wire.AssuranceReleaseHead,
    "candidate-equivalence-transfer/v1": release_wire.CandidateEquivalenceTransfer,
    "candidate-install-verification/v1": release_wire.CandidateInstallVerification,
    "channel-artifact-manifest/v1": release_wire.ChannelArtifactManifest,
    "channel-publication-receipt/v1": release_wire.ChannelPublicationReceipt,
    "pilot-bundle/v1": release_wire.PilotBundle,
    "pilot-readiness/v1": release_wire.PilotReadiness,
    "preview-publication/v1": release_wire.PreviewPublication,
    "profile-lifecycle-transition/v1": release_wire.ProfileLifecycleTransition,
    "qualification-bundle/v1": release_wire.QualificationBundle,
    "release-candidate-manifest/v1": release_wire.ReleaseCandidateManifest,
}


def _projection_release_json(value: object) -> bytes:
    # These explicit fixtures contain ASCII strings and safe integers only.
    # Independent stdlib serialization therefore equals their RFC8785 bytes.
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("ascii")
    return encoded


def _projection_release_digest(domain: str, value: object) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            domain.encode("ascii") + b"\0" + _projection_release_json(value)
        ).hexdigest()
    )


def _release_candidate() -> dict[str, Any]:
    return {
        "candidate_manifest_digest": _RELEASE_DIGEST,
        "subject": {
            "candidate_id": "candidate-1",
            "package_version": "1.0.0rc1",
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "tenant_id": "tenant",
            "release_family_id": "family",
        },
    }


def _release_authority(person: str = "verifier") -> dict[str, Any]:
    return {
        "person_id": person,
        "key_id": person + "-key",
        "role": "release-verifier",
        "competence_scope": "release-family",
        "scope_digest": _RELEASE_DIGEST,
        "trust_snapshot_digest": _RELEASE_DIGEST,
        "authority_receipt_digest": _RELEASE_DIGEST,
        "signature_envelope_digest": _RELEASE_DIGEST,
    }


def _release_external(role: str) -> dict[str, Any]:
    return {
        "role": role,
        "reference_contract_id": role + "/v1",
        "reference_digest": _RELEASE_DIGEST,
        "subject_digest": _RELEASE_DIGEST,
        "scope_digest": _RELEASE_DIGEST,
        "authority": _release_authority(),
    }


def _release_inventory(rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if rows is None:
        rows = [
            {
                "path": "package-1.0.0rc1-py3-none-any.whl",
                "kind": "wheel",
                "size": 1,
                "sha256": _RELEASE_DIGEST,
            },
            {
                "path": "package-1.0.0rc1.tar.gz",
                "kind": "sdist",
                "size": 2,
                "sha256": _RELEASE_DIGEST,
            },
        ]
    return {
        "entries": copy.deepcopy(rows),
        "count": len(rows),
        "set_digest": "sha256:"
        + hashlib.sha256(
            b"agent-assure:channel-artifact-inventory/v1\0" + _projection_release_json(rows)
        ).hexdigest(),
    }


def _release_pypi_target() -> dict[str, Any]:
    return {
        "channel": "pypi",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "normalized_index_origin": "https://pypi.org",
        "project": "package",
        "exact_version": "1.0.0rc1",
        "trusted_publisher_subject": {
            "repository_node_id": "repository",
            "workflow_path": ".github/workflows/release.yml",
            "environment_identity": "pypi",
            "oidc_subject": "release-subject",
        },
    }


def _release_capability() -> dict[str, Any]:
    return {
        "capability_receipt_digest": _RELEASE_DIGEST,
        "execution_subject": {
            "repository_node_id": "repository",
            "workflow_path": ".github/workflows/verify.yml",
            "workflow_definition_digest": _RELEASE_DIGEST,
            "job_id": "verify",
            "trigger_event": "workflow_dispatch",
            "event_ref": "refs/tags/v1.0.0rc1",
            "environment_identity": "verify",
            "verifier_principal_id": "verifier",
            "policy_trust_snapshot_digest": _RELEASE_DIGEST,
        },
        "authorized_signer": _release_authority(),
        "validity": {
            "issued_at_utc": "2026-11-10T10:00:00Z",
            "expires_at_utc": "2026-11-10T14:00:00Z",
        },
        "read_capabilities": ["pypi_read", "receipt_signing"],
        "publisher_credentials_access": False,
        "publisher_environment_access": False,
        "publisher_secret_access": False,
        "publish_or_upload_capability": False,
    }


def _release_readback() -> dict[str, Any]:
    inventory = _release_inventory()
    return {
        "candidate": _release_candidate(),
        "target": _release_pypi_target(),
        "target_manifest_digest": _RELEASE_DIGEST,
        "target_manifest_created_at_utc": "2026-11-10T11:00:00Z",
        "expected_inventory": inventory,
        "observed_inventory": copy.deepcopy(inventory),
        "inventory_equal": True,
        "remote_objects": [
            {
                "path": row["path"],
                "immutable_remote_object_id": row["path"],
                "readback_evidence_digest": _RELEASE_DIGEST,
            }
            for row in inventory["entries"]
        ],
        "publisher_person_id": "publisher",
        "verifier": _release_authority(),
        "verifier_capability": _release_capability(),
        "readback_started_at_utc": "2026-11-10T12:00:00Z",
        "readback_completed_at_utc": "2026-11-10T13:00:00Z",
        "trusted_clock_proof": _release_external("clock_provenance"),
        "terminal_state": "COMPLETE_VISIBLE_VERIFIED",
        "outcome": "complete",
        "reasons": [],
    }


def _release_schema_graph(contract_id: str) -> dict[str, Any]:
    schema_ref = {
        "kind": "external",
        "dependency_kind": "schema",
        "instance_id": contract_id,
        "digest": _RELEASE_DIGEST,
        "digest_basis": "exact-file-bytes",
        "projection_domain": None,
    }
    dependency = {"kind": "external", "target": schema_ref, "binding_role": "schema"}
    return {
        "subject": {
            "contract_id": contract_id,
            "instance_id": "instance",
            "scope_digest": _RELEASE_DIGEST,
            "lineage_positions": [],
            "dependencies": [dependency],
        },
        "nodes": [
            {
                "reference": schema_ref,
                "scope_digest": None,
                "lineage_positions": [],
                "dependencies": [],
            }
        ],
        "edges": [{"source": {"kind": "subject"}, "dependency": dependency}],
    }


def _release_channel_manifest() -> dict[str, Any]:
    contract_id = "channel-artifact-manifest/v1"
    return {
        "contract_id": contract_id,
        "artifact_kind": "channel-artifact-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate(),
        "target": _release_pypi_target(),
        "expected_inventory": _release_inventory(),
        "manifest_created_at_utc": "2026-11-10T11:00:00Z",
        "verifier_policy_digest": _RELEASE_DIGEST,
        "signature_bundle_content_paths": [],
    }


def _release_valid_pilot_scenario() -> dict[str, Any]:
    candidate = _release_candidate()
    return {
        "scenario_id": "valid-authorization",
        "scenario_kind": "valid_authorization",
        "candidate": candidate,
        "protocol_digest": _RELEASE_DIGEST,
        "model_identity": {
            "contract_id": "model-identity/v1",
            "instance_id": "model",
            "digest": _RELEASE_DIGEST,
            "scope_digest": _RELEASE_DIGEST,
            "candidate": candidate,
        },
        "identity_preflight": _release_external("identity_reachability"),
        "environment_digest": _RELEASE_DIGEST,
        "source_evidence_digest": _RELEASE_DIGEST,
        "commands": [
            {
                "command_role": "pilot_scenario",
                "argv": ["/owned/env/bin/agent-assure", "pilot"],
                "working_directory": "/owned/verification",
                "sanitized_environment_digest": _RELEASE_DIGEST,
                "exit_code": 0,
                "stdout_digest": _RELEASE_DIGEST,
                "stderr_digest": _RELEASE_DIGEST,
                "started_at_utc": "2026-11-10T12:00:00Z",
                "completed_at_utc": "2026-11-10T12:01:00Z",
            }
        ],
        "execution_status": "completed",
        "conclusion": "supported",
        "authorized": True,
        "authorization_artifact_digest": _RELEASE_DIGEST,
        "output_digest": _RELEASE_DIGEST,
        "output_equivalent_bypass": False,
        "inconclusive_obligation_rate": {
            "availability": "available",
            "numerator": 0,
            "denominator": 1,
            "metric_definition_digest": _RELEASE_DIGEST,
            "source_ledger_digest": _RELEASE_DIGEST,
        },
    }


def _release_candidate_manifest() -> dict[str, Any]:
    contract_id = "release-candidate-manifest/v1"
    policies = {name: _RELEASE_DIGEST for name in release_wire.ReleasePolicyBindings.model_fields}
    return {
        "contract_id": contract_id,
        "artifact_kind": "release-candidate-manifest",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate()["subject"],
        "working_tree_clean": True,
        "build_recipe_digest": _RELEASE_DIGEST,
        "build_toolchain_digest": _RELEASE_DIGEST,
        "build_environment_digest": _RELEASE_DIGEST,
        "staged_artifacts": _release_inventory(),
        "policies": policies,
        "schemas": [
            {
                "contract_id": contract,
                "resource_digest": _RELEASE_DIGEST,
                "projection_digest": _RELEASE_DIGEST,
                "compatibility_matrix_digest": policies["schema_matrix_digest"],
            }
            for contract in V1_SCHEMA_CONTRACT_IDS
        ],
        "optional_profiles": [],
        "ordered_promotion_intents": [],
        "input_attestations": [],
    }


def _release_github_readback() -> dict[str, Any]:
    wire = _release_readback()
    wire["target"] = {
        "channel": "github",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "repository_node_id": "repository",
        "tag": "v1.0.0rc1",
        "release_identity": "release-1",
    }
    kinds = (
        "capability_manifest",
        "dependency_lock",
        "provenance",
        "sbom",
        "signature_bundle",
    )
    rows = [
        {
            "path": f"github/{index:02}-{kind}.json",
            "kind": kind,
            "size": 1,
            "sha256": _RELEASE_DIGEST,
        }
        for index, kind in enumerate(kinds)
    ]
    rows.extend(
        [
            {
                "path": "github/package.tar.gz",
                "kind": "sdist",
                "size": 2,
                "sha256": _RELEASE_DIGEST,
            },
            {
                "path": "github/package.whl",
                "kind": "wheel",
                "size": 1,
                "sha256": _RELEASE_DIGEST,
            },
        ]
    )
    wire["expected_inventory"] = _release_inventory(rows)
    wire["observed_inventory"] = copy.deepcopy(wire["expected_inventory"])
    wire["remote_objects"] = [
        {
            "path": row["path"],
            "immutable_remote_object_id": row["path"],
            "readback_evidence_digest": _RELEASE_DIGEST,
        }
        for row in rows
    ]
    wire["verifier_capability"]["read_capabilities"] = [
        "github_releases_read",
        "receipt_signing",
    ]
    wire["terminal_state"] = "PUBLISHED_COMPLETE"
    return wire


def _release_head_with_distinct_channel_paths() -> dict[str, Any]:
    pypi = _release_readback()
    github = _release_github_readback()
    private = _release_readback()
    private["target"] = {
        "channel": "private_candidate_store",
        "discovery_policy_digest": _RELEASE_DIGEST,
        "service_id": "store",
        "repository_or_bucket_id": "bucket",
        "namespace": "candidate",
        "candidate_id": _release_candidate()["subject"]["candidate_id"],
    }
    private_rows = private["expected_inventory"]["entries"]
    for row in private_rows:
        row["path"] = "private/" + row["path"]
    private["expected_inventory"] = _release_inventory(private_rows)
    private["observed_inventory"] = copy.deepcopy(private["expected_inventory"])
    private["remote_objects"] = [
        {
            "path": row["path"],
            "immutable_remote_object_id": row["path"],
            "readback_evidence_digest": _RELEASE_DIGEST,
        }
        for row in private_rows
    ]
    private["verifier_capability"]["read_capabilities"] = [
        "private_candidate_store_read",
        "receipt_signing",
    ]
    private["terminal_state"] = "VERIFIED_INERT"

    def receipt(publication: dict[str, Any]) -> dict[str, Any]:
        return {
            "contract_id": "channel-publication-receipt/v1",
            "artifact_kind": "channel-publication-receipt",
            "schema_version": "1.0.0rc1",
            "instance_id": "instance",
            "scope_digest": _RELEASE_DIGEST,
            "self_digest": _RELEASE_OTHER_DIGEST,
            "digest_graph": _release_schema_graph("channel-publication-receipt/v1"),
            "publication": publication,
            "signer": _release_authority(),
        }

    def candidate_reference(contract_id: str) -> dict[str, Any]:
        return {
            "contract_id": contract_id,
            "instance_id": "instance",
            "digest": _RELEASE_DIGEST,
            "scope_digest": _RELEASE_DIGEST,
            "candidate": _release_candidate(),
        }

    staged_rows = _release_inventory()["entries"]
    for row in staged_rows:
        row["path"] = "staged/" + row["path"]
    return {
        "contract_id": "assurance-release-head/v1",
        "artifact_kind": "assurance-release-head",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph("assurance-release-head/v1"),
        "candidate": _release_candidate(),
        "registry_descriptor_digest": _RELEASE_DIGEST,
        "predecessor": {
            "binding_kind": "initialization",
            "initialization_policy": _release_external("registry_initialization"),
            "trust_anchor_digest": _RELEASE_DIGEST,
            "declared_initial_subject_digest": _RELEASE_DIGEST,
        },
        "head_index": 0,
        "exact_artifact_inventory": _release_inventory(staged_rows),
        "required_claim_manifest": candidate_reference("required-claim-manifest/v1"),
        "install_verification": candidate_reference("candidate-install-verification/v1"),
        "qualification": candidate_reference("qualification-bundle/v1"),
        "pilot": candidate_reference("pilot-bundle/v1"),
        "product_gate": candidate_reference("product-gate-record/v1"),
        "qualification_evidence_origin": "fresh_run",
        "equivalence_transfer": None,
        "release_approvals": [_release_external("release_approval")],
        "channel_receipts": [receipt(private), receipt(github), receipt(pypi)],
        "lifecycle_actions": [],
        "resolved_profiles": [],
        "resolved_profile_map_digest": _projection_release_digest(
            "agent-assure:resolved-release-profile-map/v1", []
        ),
        "signed_at_utc": "2026-11-10T14:30:00Z",
        "signer": _release_authority(),
    }


def test_original_release_head_requires_the_exact_predecessor_scope() -> None:
    contract = "assurance-release-head/v1"
    prior = _release_head_with_distinct_channel_paths()
    prior_digest = _projection_release_digest(
        "agent-assure:" + contract,
        {name: item for name, item in prior.items() if name != "self_digest"},
    )
    value = copy.deepcopy(prior)
    value["instance_id"] = "successor-head"
    value["digest_graph"]["subject"]["instance_id"] = value["instance_id"]
    value["head_index"] = prior["head_index"] + 1
    prior_candidate = prior["candidate"]["subject"]
    value["predecessor"] = {
        "binding_kind": "predecessor",
        "head": {
            "contract_id": contract,
            "instance_id": prior["instance_id"],
            "digest": prior_digest,
            "scope_digest": prior["scope_digest"],
            "registry_descriptor_digest": prior["registry_descriptor_digest"],
            "tenant_id": prior_candidate["tenant_id"],
            "release_family_id": prior_candidate["release_family_id"],
            "head_index": prior["head_index"],
        },
        "committed_oid": "d" * 40,
        "ancestry_proof": _release_external("ancestry_proof"),
    }

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        value["self_digest"] = _projection_release_digest(
            "agent-assure:" + contract,
            {name: item for name, item in value.items() if name != "self_digest"},
        )
        raw = _census_raw(value)
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=value["self_digest"],
        )

    accepted = inspect()
    assert accepted.projection_digest == value["self_digest"] != prior_digest
    assert accepted.canonical_original_bytes == _census_raw(value)

    value["predecessor"]["head"]["scope_digest"] = _RELEASE_OTHER_DIGEST
    with pytest.raises(ValueError, match="head predecessor registry/scope/index/ancestry differs"):
        inspect()


def _release_install_verification() -> dict[str, Any]:
    contract_id = "candidate-install-verification/v1"
    environment_path = "/owned/env"
    interpreter_path = environment_path + "/bin/python"
    wheel_path = "/staged/package-1.0.0rc1-py3-none-any.whl"
    wheelhouse_path = "/wheelhouse"
    lock_path = "/locks/requirements.txt"
    commands = (
        ("environment_create", ["/usr/bin/python", "-m", "venv", "--clear", environment_path]),
        (
            "dependency_install",
            [
                interpreter_path,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--find-links",
                wheelhouse_path,
                "--require-hashes",
                "--no-deps",
                "--requirement",
                lock_path,
            ],
        ),
        (
            "wheel_install",
            [interpreter_path, "-m", "pip", "install", "--no-index", "--no-deps", wheel_path],
        ),
        ("pip_check", [interpreter_path, "-m", "pip", "check"]),
        ("metadata_probe", [interpreter_path, "-m", "importlib.metadata"]),
        ("cli_probe", [environment_path + "/bin/agent-assure", "--version"]),
    )
    return {
        "contract_id": contract_id,
        "artifact_kind": "candidate-install-verification",
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
        "candidate": _release_candidate(),
        "install_source_wheel_sha256": _RELEASE_DIGEST,
        "install_source_wheel_path": wheel_path,
        "wheelhouse_path": wheelhouse_path,
        "dependency_lock_path": lock_path,
        "dependency_lock_digest": _RELEASE_DIGEST,
        "platform_wheelhouse_digest": _RELEASE_DIGEST,
        "environment": {
            "path_flavour": "posix",
            "environment_path": environment_path,
            "source_checkout_path": "/source/checkout",
            "interpreter_path": interpreter_path,
            "imported_module_path": environment_path + "/lib/site-packages/agent_assure",
            "console_script_path": environment_path + "/bin/agent-assure",
            "console_interpreter_path": interpreter_path,
            "interpreter_version": "3.12.13",
            "platform_id": "linux-x86_64",
            "no_system_site_packages": True,
            "user_site_disabled": True,
            "pythonpath_cleared": True,
            "verifier_owned": True,
            "environment_creation_receipt_digest": _RELEASE_DIGEST,
        },
        "installed_metadata_version": "1.0.0rc1",
        "cli_version": "1.0.0rc1",
        "release_entry_version": "1.0.0rc1",
        "installed_record_digest": _RELEASE_DIGEST,
        "direct_url_evidence_digest": _RELEASE_DIGEST,
        "installed_dependency_inventory_digest": _RELEASE_DIGEST,
        "commands": [
            {
                "command_role": role,
                "argv": argv,
                "working_directory": "/owned/verification",
                "sanitized_environment_digest": _RELEASE_DIGEST,
                "exit_code": 0,
                "stdout_digest": _RELEASE_DIGEST,
                "stderr_digest": _RELEASE_DIGEST,
                "started_at_utc": f"2026-11-10T11:{index:02d}:00Z",
                "completed_at_utc": f"2026-11-10T11:{index + 1:02d}:00Z",
            }
            for index, (role, argv) in enumerate(commands)
        ],
        "verifier": _release_authority(),
        "verifier_capability": _release_external("verifier_capability"),
        "outcome": "verified",
        "candidate_integrity_acceptance": True,
        "reasons": [],
    }


def _release_projection_base(contract_id: str) -> dict[str, Any]:
    return {
        "contract_id": contract_id,
        "artifact_kind": contract_id.removesuffix("/v1"),
        "schema_version": "1.0.0rc1",
        "instance_id": "instance",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "digest_graph": _release_schema_graph(contract_id),
    }


def _release_projection_candidate_ref(contract_id: str) -> dict[str, Any]:
    return {
        "contract_id": contract_id,
        "instance_id": "reference-" + contract_id,
        "digest": _RELEASE_DIGEST,
        "scope_digest": _RELEASE_DIGEST,
        "candidate": _release_candidate(),
    }


def _release_projection_review() -> dict[str, Any]:
    return {
        "reviewer": _release_authority(),
        "producer_person_ids": ["producer"],
        "independence_receipt_digest": _RELEASE_DIGEST,
        "reviewed_subject_digest": _RELEASE_DIGEST,
        "review_result": "pending",
    }


def _release_projection_receipt(publication: dict[str, Any]) -> dict[str, Any]:
    return {
        **_release_projection_base("channel-publication-receipt/v1"),
        "publication": publication,
        "signer": _release_authority(),
    }


def _release_projection_transfer() -> dict[str, Any]:
    source = _release_candidate()
    source["candidate_manifest_digest"] = _RELEASE_THIRD_DIGEST
    source["subject"]["candidate_id"] = "source-candidate"
    return {
        **_release_projection_base("candidate-equivalence-transfer/v1"),
        "source_candidate": source,
        "target_candidate": _release_candidate(),
        "predecessor_head_digest": _RELEASE_DIGEST,
        "source_ancestry": _release_external("ancestry_proof"),
        "impact_closure_digest": _RELEASE_DIGEST,
        "controls": [
            {
                "control_id": "schema-control",
                "area": "schema_resource",
                "disposition": "unresolved",
                "source_binding_digest": _RELEASE_DIGEST,
                "target_binding_digest": _RELEASE_THIRD_DIGEST,
                "evidence_digest": _RELEASE_DIGEST,
                "residual_rerun": [],
                "reason": "Unresolved synthetic impact requires a full rerun.",
            }
        ],
        "validity": {
            "issued_at_utc": "2026-11-10T10:00:00Z",
            "expires_at_utc": "2026-11-10T14:00:00Z",
        },
        "invalidators": ["source_changed"],
        "review": _release_projection_review(),
        "transfer_disposition": "full_rerun_required",
        "pilot_or_product_exposure_transferred": False,
    }


def _release_projection_qualification() -> dict[str, Any]:
    command = copy.deepcopy(_release_valid_pilot_scenario()["commands"][0])
    command["command_role"] = "qualification"
    return {
        **_release_projection_base("qualification-bundle/v1"),
        "candidate": _release_candidate(),
        "model_identity": _release_projection_candidate_ref("model-identity/v1"),
        "method_id": "method",
        "profile_id": "profile",
        "platform_id": "linux-x86_64",
        "qualified_envelope": _release_external("qualification_envelope"),
        "execution_authorization": _release_external("execution_authorization"),
        "controls": [
            {
                "control_id": "schema-control",
                "method_result": _release_external("qualified_method_result"),
                "golden_review": _release_external("golden_review"),
                "commands": [command],
                "resources": {
                    "work_profile_digest": _RELEASE_DIGEST,
                    "wall_milliseconds": 1,
                    "cpu_milliseconds": 1,
                    "peak_memory_bytes": 1024,
                    "retained_output_bytes": 1,
                    "resource_receipt_digest": _RELEASE_DIGEST,
                },
                "result": "pending",
            }
        ],
        "required_control_ids": ["schema-control"],
        "review": _release_projection_review(),
        "outcome": "pending",
    }


def _release_projection_readiness() -> dict[str, Any]:
    controls = (
        "protocol",
        "identity",
        "rollback",
        "deactivation",
        "stop",
        "escalation",
        "data",
        "resource",
        "network",
        "credentials",
        "evidence_destination",
        "qualification",
    )
    return {
        **_release_projection_base("pilot-readiness/v1"),
        "candidate": _release_candidate(),
        "environment_digest": _RELEASE_DIGEST,
        "decision_subject_digest": _RELEASE_DIGEST,
        "qualification": _release_projection_candidate_ref("qualification-bundle/v1"),
        "pilot_execution_authorization": _release_external("execution_authorization"),
        "checks": [
            {
                "control": control,
                "result": "pending",
                "evidence": _release_external("resource_controls"),
                "explanation": "Unverified synthetic control declaration.",
            }
            for control in controls
        ],
        "partner_contexts": [
            {
                "partner_id": "partner",
                "deployment_context_id": "context",
                "model_identity": _release_projection_candidate_ref("model-identity/v1"),
                "required_claim_manifest": _release_projection_candidate_ref(
                    "required-claim-manifest/v1"
                ),
                "identity_reachability": _release_external("identity_reachability"),
                "whole_manifest_reachable": False,
            }
        ],
        "validity": {
            "issued_at_utc": "2026-11-10T10:00:00Z",
            "expires_at_utc": "2026-11-10T14:00:00Z",
        },
        "invalidators": ["source_changed"],
        "readiness_disposition": "NOT_READY",
        "signer": _release_authority(),
        "authorization_effect": "none",
    }


def _release_projection_pilot() -> dict[str, Any]:
    scenarios = [_release_valid_pilot_scenario()]
    for kind in ("process_violation", "observation_gap", "tamper_invalid"):
        scenario = _release_valid_pilot_scenario()
        scenario.update(
            scenario_id=kind,
            scenario_kind=kind,
            authorized=False,
            authorization_artifact_digest=None,
        )
        if kind == "process_violation":
            scenario.update(conclusion="violated", output_equivalent_bypass=True)
        elif kind == "observation_gap":
            scenario["conclusion"] = "inconclusive"
        else:
            scenario.update(execution_status="invalid", conclusion="not_evaluated")
        scenarios.append(scenario)
    return {
        **_release_projection_base("pilot-bundle/v1"),
        "candidate": _release_candidate(),
        "readiness": _release_projection_candidate_ref("pilot-readiness/v1"),
        "qualification": _release_projection_candidate_ref("qualification-bundle/v1"),
        "candidate_producer_person_id": "producer",
        "operator": _release_authority("operator"),
        "operator_independence": _release_external("independent_review"),
        "source_configuration_digest": _RELEASE_DIGEST,
        "environment_digest": _RELEASE_DIGEST,
        "scenarios": scenarios,
        "review": _release_projection_review(),
        "pilot_equivalence_transfer_used": False,
    }


def _release_projection_profile() -> dict[str, Any]:
    return {
        **_release_projection_base("profile-lifecycle-transition/v1"),
        "profile_instance_id": "profile",
        "profile_version": "1.0.0",
        "subject": {"subject_kind": "candidate", "candidate": _release_candidate()},
        "predecessor": {
            "binding_kind": "initialization",
            "initialization_policy": _release_external("profile_initialization"),
            "trust_anchor_digest": _RELEASE_DIGEST,
            "declared_initial_subject_digest": _RELEASE_DIGEST,
        },
        "transition_index": 0,
        "from_state": "absent",
        "to_state": "staged",
        "effective_at_utc": "2026-11-10T11:00:00Z",
        "authorization_scope_digest": _RELEASE_DIGEST,
        "support_deadline_utc": None,
        "replacement_profile_instance_id": None,
        "migration_notice_digest": None,
        "reason": "Synthetic staged declaration.",
        "policy_owner": _release_authority(),
    }


def _release_projection_registry() -> dict[str, Any]:
    return {
        **_release_projection_base("assurance-registry-descriptor/v1"),
        "backend": "protected-git-ref/v1",
        "tenant_id": "tenant",
        "release_family_id": "family",
        "discovery_origin": "verifier_owned_policy",
        "discovery_reference": _release_external("registry_discovery"),
        "repository_node_id": "repository",
        "authenticated_repository_locator": "https://example.invalid/repository.git",
        "protected_ref": "refs/heads/assurance",
        "sole_writer_principal_id": "writer",
        "writer_authority": _release_authority("writer"),
        "trust_snapshot_digest": _RELEASE_DIGEST,
        "authentication_policy_digest": _RELEASE_DIGEST,
        "expected_predecessor_cas_policy_digest": _RELEASE_DIGEST,
        "readback_policy_digest": _RELEASE_DIGEST,
        "freshness_policy": _release_external("freshness_policy"),
        "outage_policy": _release_external("outage_policy"),
        "rollback_policy": _release_external("rollback_policy"),
        "fork_disposition": "stop_authorization",
        "outage_disposition": "freshness_unavailable",
        "force_update_allowed": False,
        "ref_rewind_allowed": False,
        "ref_delete_allowed": False,
    }


def _release_projection_preview() -> dict[str, Any]:
    candidate = _release_candidate()
    tickets = ("SCHEMA-01A", "SCHEMA-01D")
    receipt_digests = {
        ticket: "sha256:" + hashlib.sha256(ticket.encode("ascii")).hexdigest() for ticket in tickets
    }
    closure = [
        {
            "ticket_id": ticket,
            "receipt_digest": receipt_digests[ticket],
            "receipt": dict(
                _release_external("source_ticket_completion"),
                reference_digest=receipt_digests[ticket],
            ),
            "source_commit": candidate["subject"]["source_commit"],
            "source_tree": candidate["subject"]["source_tree"],
            "accepted_status": "accepted",
        }
        for ticket in tickets
    ]
    return {
        **_release_projection_base("preview-publication/v1"),
        "candidate": candidate,
        "version_selection": {
            "selection": "exact_pin",
            "project": "package",
            "package_version": "1.0.0rc1",
            "exact_requirement": "package==1.0.0rc1",
            "opt_in_policy_digest": None,
        },
        "release_plan": _release_external("release_plan"),
        "release_entry": _release_external("release_entry"),
        "ordered_release_ticket_ids": [*tickets, "REL-01G"],
        "final_publication_ticket_id": "REL-01G",
        "source_ticket_closure": closure,
        "source_ticket_closure_digest": _projection_release_digest(
            "agent-assure:source-ticket-closure/v1",
            [
                {"ticket_id": ticket, "receipt_digest": receipt_digests[ticket]}
                for ticket in tickets
            ],
        ),
        "github": _release_projection_receipt(_release_github_readback()),
        "pypi": _release_projection_receipt(_release_readback()),
        "publisher_authorization": _release_external("publisher_authorization"),
        "policies": {
            name: _RELEASE_DIGEST for name in release_wire.ReleasePolicyBindings.model_fields
        },
        "downloaded_wheel": {
            "normalized_index_origin": "https://pypi.org",
            "project": "package",
            "exact_version": "1.0.0rc1",
            "filename": "package-1.0.0rc1-py3-none-any.whl",
            "archive_sha256": _RELEASE_DIGEST,
            "download_origin": "https://files.pythonhosted.org",
            "download_evidence_digest": _RELEASE_DIGEST,
        },
        "install_verification": _release_projection_candidate_ref(
            "candidate-install-verification/v1"
        ),
        "installed_metadata_version": "1.0.0rc1",
        "installed_record_digest": _RELEASE_DIGEST,
        "verifier": _release_authority(),
        "authorization_effect": "none",
        "assurance_profile_activated": False,
    }


def _release_projection_commit_proof() -> dict[str, Any]:
    contract_id = "assurance-head-commit-proof/v1"
    graph = _release_schema_graph(contract_id)
    schema_binding = graph["subject"]["dependencies"][0]
    for target_contract, instance in (
        ("assurance-registry-descriptor/v1", "registry"),
        ("assurance-release-head/v1", "head"),
    ):
        reference = {
            "kind": "contract",
            "contract_id": target_contract,
            "instance_id": instance,
            "digest": _RELEASE_DIGEST,
        }
        binding = {"kind": "current", "target": reference}
        graph["subject"]["dependencies"].append(binding)
        graph["nodes"].append(
            {
                "reference": reference,
                "scope_digest": _RELEASE_DIGEST,
                "lineage_positions": [],
                "dependencies": [copy.deepcopy(schema_binding)],
            }
        )
        graph["edges"].extend(
            [
                {"source": {"kind": "subject"}, "dependency": binding},
                {"source": reference, "dependency": copy.deepcopy(schema_binding)},
            ]
        )
    graph["subject"]["dependencies"].sort(key=_projection_release_json)
    graph["nodes"].sort(key=lambda node: _projection_release_json(node["reference"]))
    graph["edges"].sort(key=_projection_release_json)
    return {
        **_release_projection_base(contract_id),
        "digest_graph": graph,
        "head": {
            "contract_id": "assurance-release-head/v1",
            "instance_id": "head",
            "digest": _RELEASE_DIGEST,
            "scope_digest": _RELEASE_DIGEST,
            "registry_descriptor_digest": _RELEASE_DIGEST,
            "tenant_id": "tenant",
            "release_family_id": "family",
            "head_index": 0,
        },
        "registry_descriptor_digest": _RELEASE_DIGEST,
        "predecessor": {
            "binding_kind": "initialization",
            "initialization_policy": _release_external("registry_initialization"),
            "trust_anchor_digest": _RELEASE_DIGEST,
            "declared_initial_subject_digest": _RELEASE_DIGEST,
        },
        "expected_repository_node_id": "repository",
        "expected_protected_ref": "refs/heads/assurance",
        "winning_commit_oid": "c" * 40,
        "cas_result": "committed",
        "head_signed_at_utc": "2026-11-10T11:00:00Z",
        "committed_at_utc": "2026-11-10T12:00:00Z",
        "remote_readback": {
            "repository_node_id": "repository",
            "protected_ref": "refs/heads/assurance",
            "observed_commit_oid": "c" * 40,
            "observed_head_digest": _RELEASE_DIGEST,
            "authenticated_readback": _release_external("authenticated_readback"),
            "readback_at_utc": "2026-11-10T13:00:00Z",
        },
        "verified_at_utc": "2026-11-10T14:00:00Z",
        "verifier": _release_authority(),
        "trust_snapshot_digest": _RELEASE_DIGEST,
    }


def _release_projection_fixture(contract_id: str) -> dict[str, Any]:
    factories = {
        "assurance-head-commit-proof/v1": _release_projection_commit_proof,
        "assurance-registry-descriptor/v1": _release_projection_registry,
        "assurance-release-head/v1": _release_head_with_distinct_channel_paths,
        "candidate-equivalence-transfer/v1": _release_projection_transfer,
        "candidate-install-verification/v1": _release_install_verification,
        "channel-artifact-manifest/v1": _release_channel_manifest,
        "channel-publication-receipt/v1": lambda: _release_projection_receipt(_release_readback()),
        "pilot-bundle/v1": _release_projection_pilot,
        "pilot-readiness/v1": _release_projection_readiness,
        "preview-publication/v1": _release_projection_preview,
        "profile-lifecycle-transition/v1": _release_projection_profile,
        "qualification-bundle/v1": _release_projection_qualification,
        "release-candidate-manifest/v1": _release_candidate_manifest,
    }
    return factories[contract_id]()


_RELEASE_NESTED_REFERENCE_PATHS = {
    "assurance-head-commit-proof/v1": (
        "remote_readback",
        "authenticated_readback",
        "reference_digest",
    ),
    "assurance-registry-descriptor/v1": ("authentication_policy_digest",),
    "assurance-release-head/v1": ("release_approvals", 0, "reference_digest"),
    "candidate-equivalence-transfer/v1": ("controls", 0, "evidence_digest"),
    "candidate-install-verification/v1": ("installed_record_digest",),
    "channel-artifact-manifest/v1": ("verifier_policy_digest",),
    "channel-publication-receipt/v1": ("publication", "trusted_clock_proof", "reference_digest"),
    "pilot-bundle/v1": ("scenarios", 0, "output_digest"),
    "pilot-readiness/v1": ("checks", 0, "evidence", "reference_digest"),
    "preview-publication/v1": ("policies", "dependency_lock_digest"),
    "profile-lifecycle-transition/v1": ("predecessor", "initialization_policy", "reference_digest"),
    "qualification-bundle/v1": ("controls", 0, "golden_review", "reference_digest"),
    "release-candidate-manifest/v1": ("policies", "dependency_lock_digest"),
}


def _release_set_path(value: dict[str, Any], path: tuple[Any, ...], replacement: object) -> None:
    target: Any = value
    for component in path[:-1]:
        target = target[component]
    target[path[-1]] = replacement


@pytest.mark.parametrize("contract_id", tuple(_RELEASE_PROJECTION_MODELS))
def test_release_root_projection_matches_independent_complete_bytes(contract_id: str) -> None:
    value = _release_projection_fixture(contract_id)
    parsed = _RELEASE_PROJECTION_MODELS[contract_id].model_validate(value)
    assert parsed.model_dump(mode="json") == value
    schema = _RELEASE_PROJECTION_MODELS[contract_id].model_json_schema()
    Draft202012Validator(schema).validate(value)
    expected = _projection_release_json(
        {key: item for key, item in value.items() if key != "self_digest"}
    )
    actual = canonical_v1.v1_root_projection_bytes(contract_id, value)
    assert actual == expected
    assert json.loads(actual)["digest_graph"] == value["digest_graph"]
    assert "digest" not in value["digest_graph"]["subject"]
    assert "self_digest" not in value["digest_graph"]["subject"]
    assert canonical_v1.v1_root_digest(contract_id, value) == _projection_release_digest(
        "agent-assure:" + contract_id, json.loads(expected)
    )


@pytest.mark.parametrize("contract_id", tuple(_RELEASE_PROJECTION_MODELS))
def test_release_projection_excludes_only_root_self_digest(contract_id: str) -> None:
    value = _release_projection_fixture(contract_id)
    original = copy.deepcopy(value)
    expected = canonical_v1.v1_root_projection_bytes(contract_id, value)
    changed = copy.deepcopy(value)
    actual_digest = canonical_v1.v1_root_digest(contract_id, value)
    changed["self_digest"] = (
        _RELEASE_DIGEST if actual_digest != _RELEASE_DIGEST else _RELEASE_OTHER_DIGEST
    )
    assert canonical_v1.v1_root_projection_bytes(contract_id, changed) == expected
    with pytest.raises(ValueError, match="self-digest differs"):
        canonical_v1.require_v1_root_self_digest(contract_id, changed)
    assert value == original


@pytest.mark.parametrize("contract_id", tuple(_RELEASE_PROJECTION_MODELS))
def test_release_self_digest_checker_rejects_changed_nested_binding(contract_id: str) -> None:
    value = _release_projection_fixture(contract_id)
    value["self_digest"] = canonical_v1.v1_root_digest(contract_id, value)
    canonical_v1.require_v1_root_self_digest(contract_id, value)
    changed = copy.deepcopy(value)
    _release_set_path(changed, _RELEASE_NESTED_REFERENCE_PATHS[contract_id], _RELEASE_THIRD_DIGEST)
    _RELEASE_PROJECTION_MODELS[contract_id].model_validate(changed)
    assert canonical_v1.v1_root_digest(contract_id, changed) != value["self_digest"]
    with pytest.raises(ValueError, match="self-digest differs"):
        canonical_v1.require_v1_root_self_digest(contract_id, changed)


@pytest.mark.parametrize("contract_id", tuple(_RELEASE_PROJECTION_MODELS))
@pytest.mark.parametrize("location", ("root", "graph_subject"))
def test_release_projection_rejects_unknown_fields_instead_of_stripping(
    contract_id: str, location: str
) -> None:
    value = _release_projection_fixture(contract_id)
    target = value if location == "root" else value["digest_graph"]["subject"]
    target["unreviewed_field"] = "must reject"
    with pytest.raises(ValueError):
        canonical_v1.v1_root_projection_bytes(contract_id, value)


@pytest.mark.parametrize("contract_id", tuple(_RELEASE_PROJECTION_MODELS))
def test_release_projection_requires_exact_required_identity(contract_id: str) -> None:
    value = _release_projection_fixture(contract_id)
    for field in ("contract_id", "artifact_kind", "schema_version", "self_digest"):
        missing = {key: item for key, item in value.items() if key != field}
        with pytest.raises(ValueError):
            canonical_v1.v1_root_projection_bytes(contract_id, missing)
    with pytest.raises(ValueError, match="plain JSON object"):
        canonical_v1.v1_root_projection_bytes(contract_id, MappingProxyType(value))


@pytest.mark.parametrize(
    "contract_id,path",
    (
        ("assurance-release-head/v1", ("channel_receipts", 0, "self_digest")),
        ("preview-publication/v1", ("github", "self_digest")),
    ),
)
def test_release_projection_preserves_nested_root_self_digests(
    contract_id: str, path: tuple[Any, ...]
) -> None:
    value = _release_projection_fixture(contract_id)
    changed = copy.deepcopy(value)
    _release_set_path(changed, path, _RELEASE_THIRD_DIGEST)
    assert canonical_v1.v1_root_digest(contract_id, value) != canonical_v1.v1_root_digest(
        contract_id, changed
    )


def test_release_projection_preserves_prior_signature_reference_metadata() -> None:
    contract_id = "preview-publication/v1"
    value = _release_projection_fixture(contract_id)
    changed = copy.deepcopy(value)
    changed["release_plan"]["authority"]["signature_envelope_digest"] = _RELEASE_THIRD_DIGEST
    assert canonical_v1.v1_root_digest(contract_id, value) != canonical_v1.v1_root_digest(
        contract_id, changed
    )


def test_release_projection_roster_is_exact_and_unknown_roots_fail_closed() -> None:
    assert len(_RELEASE_PROJECTION_MODELS) == 13
    assert set(_RELEASE_PROJECTION_MODELS) == set(canonical_v1._V1_RELEASE_ROOT_MODELS)
    unknown = "unregistered-root/v1"
    with pytest.raises(ValueError, match="no reviewed digest profile"):
        canonical_v1.v1_root_projection_bytes(unknown, {"contract_id": unknown})
    value = _release_projection_fixture("channel-artifact-manifest/v1")
    with pytest.raises(ValueError, match="mismatched exact identity"):
        canonical_v1.v1_root_projection_bytes("channel-publication-receipt/v1", value)


def _census_raw(value: dict[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _census_inspect(value: dict[str, Any]) -> canonical_v1.V1OriginalContentReadback:
    raw = _census_raw(value)
    contract = value.get("contract_id", value.get("identity_contract_id"))
    return canonical_v1.inspect_v1_original_content(
        raw,
        expected_contract_id=contract,
        expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
        expected_projection_digest=canonical_v1.v1_root_digest(contract, value),
    )


@pytest.mark.parametrize("conflicting_overlap", [False, True])
def test_dispatch_original_reader_requires_consistent_overlapping_source_bytes(
    conflicting_overlap: bool,
) -> None:
    kind = "dispatch-context"
    contract = kind + "/v1"
    path = "docs/source.md"
    source_bytes = "A\u00e9\u4e2dBCDEF".encode("utf-8")

    def digest(raw: bytes) -> str:
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    def external(
        dependency_kind: str, name: str, pin: str = _RELEASE_DIGEST
    ) -> dict[str, str | None]:
        return {
            "kind": "external",
            "dependency_kind": dependency_kind,
            "instance_id": name,
            "digest": pin,
            "digest_basis": "exact-file-bytes",
            "projection_domain": None,
        }

    def slice_row(name: str, start: int, end: int, body: bytes) -> dict[str, object]:
        assert end - start == len(body)
        return {
            "slice_id": name,
            "source_path": path,
            "normative_section_id": name,
            "start_byte": start,
            "end_byte_exclusive": end,
            "length_bytes": len(body),
            "sha256": digest(body),
            "utf8": body.decode("utf-8"),
        }

    source = external("source-ledger", "fixture-source", digest(source_bytes))
    policy = external("policy", "fixture-policy")
    build = external("build", "fixture-build")
    schema = external("schema", "fixture-schema")
    refs = sorted([source, policy, build, schema], key=_census_raw)
    dependencies = sorted(
        (
            {"kind": "external", "binding_role": ref["dependency_kind"], "target": ref}
            for ref in refs
        ),
        key=_census_raw,
    )
    overlap_bytes = b"\xe6\x96\x87BCD" if conflicting_overlap else source_bytes[3:9]
    value = {
        "contract_id": contract,
        "artifact_kind": kind,
        "schema_version": "1.0.0rc1",
        "dispatch_id": "fixture-dispatch",
        "scope_digest": _RELEASE_DIGEST,
        "source": {
            "path": path,
            "revision": "fixture-revision",
            "sha256": digest(source_bytes),
            "size_bytes": len(source_bytes),
            "exact_source_reference": source,
        },
        "implementation_source_commit": "a" * 40,
        "occurrence": {
            "ticket_id": "fixture-ticket",
            "sprint": "S3",
            "release": "fixture-release",
            "profile_id": "fixture-profile",
            "candidate_id": "fixture-candidate",
            "profile_instance_id": "fixture-instance",
            "independently_adopted_expectation_reference": policy,
        },
        "dispatch_kind": "implementation",
        "work_package_ids": ["fixture-package"],
        "global_invariant_slice_ids": ["anchor"],
        "normative_slices": [
            slice_row("touching", 9, 11, source_bytes[9:11]),
            slice_row("overlap", 3, 9, overlap_bytes),
            slice_row("nested", 1, 3, source_bytes[1:3]),
            slice_row("anchor", 0, 8, source_bytes[:8]),
        ],
        "accepted_adr_references": [policy],
        "direct_prerequisite_ids": [],
        "transitive_prerequisite_ids": [],
        "prerequisite_receipts": [],
        "semantic_seed_slice_ids": ["overlap"],
        "allowed_files": [
            {
                "path": "src/proposal.py",
                "operation": "create",
                "baseline_sha256": None,
                "baseline_size_bytes": None,
                "purpose": "Synthetic scope for the original reader.",
                "generated_resource": False,
                "frozen_resource": False,
                "resource_review_reference": None,
            }
        ],
        "commands": [
            {
                "command_id": "fixture-command",
                "executable_reference": build,
                "argv": ["check"],
                "shell": False,
                "candidate_code": False,
                "privilege_policy_reference": policy,
                "work_profile_reference": policy,
            }
        ],
        "work_limits": {
            "memory_bytes": 1024 * 1024,
            "wall_seconds": 10,
            "owned_output_bytes": 1024,
            "operations": 64,
            "implementation_streams": 1,
            "top_level_test_processes": 1,
            "approved_profile_reference": policy,
        },
        "stop_conditions": [
            {
                "stop_id": "fixture-stop",
                "source_slice_ids": ["touching"],
                "exact_rule": "Stop when the synthetic rule is checked.",
            }
        ],
        "lazy_retrieval_manifest": [],
        "generator_id": "fixture-generator",
        "generator_version": "fixture-version",
        "generator_reference": build,
        "accountability": {
            "owner_person_id": "fixture-owner",
            "implementation_agents": ["fixture-agent"],
            "reviewer_person_id": "fixture-reviewer",
            "reviewer_competence_reference": policy,
            "approval_mode": "fixture-mode",
            "assignment_capacity_reference": policy,
            "conflict_reference": policy,
            "assigned_checkout_reference": policy,
        },
        "issued_at_utc": "2026-11-10T00:00:00Z",
        "valid_until_utc": "2026-11-10T00:01:00Z",
        "signature_profile": "signature-envelope/v1",
        "signature_policy_reference": policy,
        "dependency_graph": {
            "subject": {
                "contract_id": contract,
                "instance_id": "fixture-dispatch",
                "scope_digest": _RELEASE_DIGEST,
                "lineage_positions": [],
                "dependencies": dependencies,
            },
            "nodes": [
                {
                    "reference": ref,
                    "scope_digest": None,
                    "lineage_positions": [],
                    "dependencies": [],
                }
                for ref in refs
            ],
            "edges": sorted(
                (
                    {"source": {"kind": "subject"}, "dependency": dependency}
                    for dependency in dependencies
                ),
                key=_census_raw,
            ),
        },
    }
    domain = ("agent-assure:" + contract).encode("ascii")
    value["self_digest"] = digest(domain + b"\0" + _census_raw(value))
    raw = _census_raw(value)

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256=digest(raw),
            expected_projection_digest=value["self_digest"],
        )

    if conflicting_overlap:
        with pytest.raises(ValueError, match="overlapping dispatch source slices disagree"):
            inspect()
    else:
        assert inspect().canonical_original_bytes == raw


@pytest.mark.parametrize("stale_claim", [False, True])
def test_release_original_reader_projects_its_already_validated_root(
    monkeypatch: pytest.MonkeyPatch, stale_claim: bool
) -> None:
    value = _release_projection_preview()
    contract = value["contract_id"]
    original_projection = {key: item for key, item in value.items() if key != "self_digest"}
    projection = _census_raw(original_projection)
    digest = _projection_release_digest("agent-assure:" + contract, original_projection)
    value["self_digest"] = _RELEASE_DIGEST if stale_claim else digest
    assert (value["self_digest"] != digest) is stale_claim
    assert canonical_v1.v1_root_projection_bytes(contract, value) == projection
    raw = _census_raw(value)
    checked: list[object] = []
    validate = release_wire.PreviewPublication.model_validate

    def record(payload: object) -> release_wire.PreviewPublication:
        checked.append(payload)
        return validate(payload)

    monkeypatch.setattr(release_wire.PreviewPublication, "model_validate", staticmethod(record))

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=digest,
        )

    if stale_claim:
        with pytest.raises(ValueError, match="self-digest"):
            inspect()
    else:
        readback = inspect()
        assert readback.projection_bytes == projection
        assert readback.canonical_original_bytes == raw
    assert checked == [value]


def test_preview_original_reader_requires_distinct_source_ticket_receipts() -> None:
    contract = "preview-publication/v1"
    value = _release_projection_preview()

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        value["self_digest"] = _projection_release_digest(
            "agent-assure:" + contract,
            {name: item for name, item in value.items() if name != "self_digest"},
        )
        raw = _census_raw(value)
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=value["self_digest"],
        )

    assert inspect().projection_digest == value["self_digest"]

    rows = value["source_ticket_closure"]
    repeated = rows[0]["receipt_digest"]
    rows[1]["receipt_digest"] = repeated
    rows[1]["receipt"]["reference_digest"] = repeated
    value["source_ticket_closure_digest"] = _projection_release_digest(
        "agent-assure:source-ticket-closure/v1",
        [{"ticket_id": row["ticket_id"], "receipt_digest": row["receipt_digest"]} for row in rows],
    )
    with pytest.raises(
        ValueError, match="preview source-ticket completion receipt digests must be unique"
    ):
        inspect()


@pytest.mark.parametrize(
    ("protected_ref", "valid"),
    [
        ("refs/heads/assurance/stable-1.0", True),
        ("refs/tags/assurance/stable-1.0", False),
        ("refs/heads/assurance/../stable-1.0", False),
    ],
)
def test_original_commit_proof_requires_a_canonical_protected_branch_ref(
    protected_ref: str, valid: bool
) -> None:
    value = _release_projection_commit_proof()
    value["expected_protected_ref"] = protected_ref
    value["remote_readback"]["protected_ref"] = protected_ref
    contract = value["contract_id"]
    projection = {name: item for name, item in value.items() if name != "self_digest"}
    value["self_digest"] = _projection_release_digest("agent-assure:" + contract, projection)
    raw = _census_raw(value)

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=value["self_digest"],
        )

    if valid:
        readback = inspect()
        assert readback.canonical_original_bytes == raw
        assert readback.projection_digest == value["self_digest"]
    else:
        with pytest.raises(
            ValueError, match="registry requires a canonical protected branch namespace"
        ):
            inspect()


@pytest.mark.parametrize(
    ("lock_flags", "admitted"),
    [
        pytest.param(("--require-hashes",), True, id="cut"),
        pytest.param(("--require-hashes", "--only-binary=:all:"), True, id="preview"),
        pytest.param(("--only-binary=:all:",), False, id="missing-hashes"),
        pytest.param(("--require-hashes", "--only-binary=:none:"), False, id="source-allowed"),
        pytest.param(("--only-binary=:all:", "--require-hashes"), False, id="out-of-order"),
        pytest.param(
            ("--require-hashes", "--only-binary=:all:", "--only-binary=:all:"),
            False,
            id="duplicate-binary-option",
        ),
    ],
)
def test_original_install_verification_requires_an_exact_dependency_command(
    lock_flags: tuple[str, ...], admitted: bool
) -> None:
    value = _release_install_verification()
    dependency = next(
        command for command in value["commands"] if command["command_role"] == "dependency_install"
    )
    argv = dependency["argv"]
    hashes = argv.index("--require-hashes")
    argv[hashes : hashes + 1] = lock_flags
    contract = value["contract_id"]
    projection = {key: item for key, item in value.items() if key != "self_digest"}
    value["self_digest"] = _projection_release_digest("agent-assure:" + contract, projection)
    raw = _census_raw(value)

    def inspect() -> canonical_v1.V1OriginalContentReadback:
        return canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=value["self_digest"],
        )

    if admitted:
        readback = inspect()
        assert readback.canonical_original_bytes == raw
        assert readback.projection_digest == value["self_digest"]
    else:
        with pytest.raises(ValueError, match="dependency install differs from the exact offline"):
            inspect()


def _census_b1_batch_checkpoint() -> dict[str, Any]:
    # Reporting-only replay has no D1 bet vector to check the shared batch binding.
    pin = "sha256:" + "1" * 64
    commitment = "sha256:" + "2" * 64
    endpoint_id = "reporting-endpoint"
    protocol_name = "fixed-batch-boundary/v1"
    b1_method = "uniform-beta-binomial/v1"
    unit_rational = {"representation": "rational", "denominator": "1"}
    clusters = []
    for position in (1, 2, 3):
        draw = f"sha256:{position:064x}"
        clusters.append(
            {
                **dict.fromkeys(
                    (
                        "batch_assignment_digest",
                        "endpoint_set_digest",
                        "execution_context_digest",
                        "rng_root_digest",
                        "source_evidence_digest",
                        "terminal_disposition_digest",
                        "within_draw_protocol_digest",
                    ),
                    pin,
                ),
                "position": position,
                "cluster_identity": {
                    "cluster_contract_id": "verifier-scheduled-draw-cluster/v1",
                    "position": position,
                    "signed_draw_receipt_digest": draw,
                    "sampling_design_digest": pin,
                    "reset_isolation_receipt_digest": pin,
                    "case_lineage_digest": pin,
                },
                "source_identity": {**IDENTITY, "event_id": f"draw-{position}"},
                "committed_checkpoint_digest": commitment,
                "draw_receipt_digest": draw,
                "batch_ordinal": 1,
                "checkpoint_tick": 3,
                "draw_issued_tick": position + 3,
                "execution_start_tick": position + 4,
                "terminal_tick": position + 7,
            }
        )
    return {
        **dict.fromkeys(
            (
                "allocation_context_digest",
                "batch_assignment_digest",
                "consumed_prefix_head_digest",
                "endpoint_set_digest",
                "expected_head_digest",
                "full_filtration_contract_digest",
                "ordered_source_ledger_digest",
                "predecessor_checkpoint_digest",
                "predecessor_registration_projection_digest",
                "registration_digest",
                "schedule_parameters_digest",
                "self_digest",
                "statistical_identity_digest",
                "writer_lease_receipt_digest",
            ),
            pin,
        ),
        "contract_id": "statistical-checkpoint/v1",
        "artifact_kind": "statistical-checkpoint",
        "schema_version": "1.0.0rc1",
        "scope": {
            **dict.fromkeys(
                (
                    "family_root_creation_receipt_digest",
                    "family_root_digest",
                    "horizon_closure_policy_digest",
                    "policy_lineage_digest",
                    "population_frame_digest",
                    "program_decision_digest",
                    "required_claim_namespace_digest",
                ),
                pin,
            ),
            "tenant_id": "fixture-tenant",
        },
        "registration_index": 2,
        "registration_lifecycle": "activated",
        "registration_stop_status": "OPEN",
        "endpoint_registrations": [
            {
                "endpoint_id": endpoint_id,
                "endpoint_definition_digest": pin,
                "endpoint_protocol_digest": pin,
                "mandatory_pass": False,
                "pass_direction": None,
                "fail_veto_direction": None,
                "registered_margin": None,
                "normalized_lower": {**unit_rational, "numerator": "0"},
                "normalized_upper": {**unit_rational, "numerator": "1"},
                "reporting": {
                    "method_id": b1_method,
                    "method_version_digest": pin,
                    "coverage_policy_digest": pin,
                    "method_admission_digest": pin,
                    "qualification_digest": pin,
                    "reporting_allocation": {
                        "representation": "rational",
                        "numerator": "1",
                        "denominator": "40",
                    },
                    "use": "reporting_only",
                },
            }
        ],
        "protocol": {
            **dict.fromkeys(
                (
                    "cluster_derivation_digest",
                    "frozen_probability_distribution_digest",
                    "full_filtration_contract_digest",
                    "missingness_protocol_digest",
                    "model_identity_requirement_digest",
                    "quarantine_protocol_digest",
                    "reducer_digest",
                    "retry_protocol_digest",
                    "sampling_design_digest",
                    "stationarity_assumption_digest",
                    "within_draw_protocol_digest",
                ),
                pin,
            ),
            "sampling_design_id": "iid-superpopulation-draw/v1",
            "draw_timeout_seconds": 30,
            "retry_attempt_limit": 2,
        },
        "schedule": {
            "predictable_update_protocol_id": protocol_name,
            "analysis_order": "registered_position_order",
            "batch_assignment_digest": pin,
            "batch_schedule_parameters_digest": pin,
            "batch_size": 3,
            "first_batch_size": 3,
            "horizon": 6,
            "maximum_in_flight": 2,
            "next_batch_gate": "all_launched_positions_terminal",
        },
        "work_profile": {
            "arithmetic_profile_digest": pin,
            "work_profile_digest": pin,
            "maximum_digits": 16,
            "maximum_memory_bytes": 1048576,
            "maximum_operations": 4096,
            "maximum_precision_bits": 256,
            "maximum_wall_seconds": 10,
        },
        "checkpoint_ordinal": 1,
        "checkpoint_tick": 20,
        "issued_at_utc": "2026-01-02T03:04:05Z",
        "signer_id": "fixture-signer",
        "atomic_publication_intent": {
            **dict.fromkeys(
                (
                    "family_root_digest",
                    "statistical_identity_digest",
                    "expected_checkpoint_head_digest",
                    "consumed_prefix_head_digest",
                    "writer_lease_receipt_digest",
                ),
                pin,
            ),
            "checkpoint_ordinal": 1,
            "checkpoint_tick": 20,
            "registration_index": 2,
            "transaction_id": "fixture-checkpoint",
        },
        "consumed_prefix": 3,
        "ordered_clusters": clusters,
        "endpoints": [
            {
                "endpoint_id": endpoint_id,
                "endpoint_protocol_digest": pin,
                "d1": None,
                "b1": {
                    "method_id": b1_method,
                    "ordered_binary_values": [1, 0, 1],
                    "historical_exclusion_certificate_digests": [],
                    "retained_cover_certificate_digest": pin,
                    "reporting_result_digest": pin,
                    "use": "reporting_only",
                },
                "endpoint_state": "OPEN",
                "endpoint_close_evidence_digest": None,
                "frozen_decision_prefix": None,
            }
        ],
        "predictable_update_protocol_id": protocol_name,
        "close_policy": "close-on-first-decisive-crossing/v1",
        "committed_next_batch": {
            "assignment_digest": pin,
            "batch_ordinal": 2,
            "bets": [],
            "checkpoint_tick": 20,
            "first_position": 4,
            "last_position": 6,
            "terminal_prior_batch_evidence_digest": pin,
        },
        "authorization_effect": "none",
    }


@pytest.mark.parametrize(
    ("field", "different"),
    (("committed_checkpoint_digest", "sha256:" + "3" * 64), ("checkpoint_tick", 2)),
)
def test_original_reader_rejects_split_b1_batch_checkpoint(field: str, different: object) -> None:
    contract = "statistical-checkpoint/v1"
    value = _census_b1_batch_checkpoint()
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    assert _census_inspect(value).projection_digest == value["self_digest"]

    value["ordered_clusters"][1][field] = different
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    with pytest.raises(
        ValueError, match="draws in one registered batch must bind the same checkpoint"
    ):
        _census_inspect(value)


def _census_b1_checkpoint_with_batches(batch_count: int) -> dict[str, Any]:
    value = _census_b1_batch_checkpoint()
    clusters = value["ordered_clusters"]

    # The latest first-batch terminal disposition comes from the first position.
    clusters[0]["terminal_tick"] = 10
    clusters[2]["terminal_tick"] = 8
    for batch_ordinal in range(2, batch_count + 1):
        commitment = "sha256:" + f"{batch_ordinal + 2:x}" * 64
        commit_tick = max(row["terminal_tick"] for row in clusters)
        # Draw issuance need not follow registered position order within a batch.
        for offset, tick_offset in enumerate((3, 1, 2), start=1):
            row = copy.deepcopy(clusters[0])
            position = (batch_ordinal - 1) * 3 + offset
            draw_receipt = f"sha256:{position:064x}"
            draw_tick = commit_tick + tick_offset
            row.update(
                position=position,
                batch_ordinal=batch_ordinal,
                checkpoint_tick=commit_tick,
                committed_checkpoint_digest=commitment,
                draw_receipt_digest=draw_receipt,
                draw_issued_tick=draw_tick,
                execution_start_tick=draw_tick + 1,
                terminal_tick=draw_tick + 5,
            )
            row["source_identity"]["event_id"] = f"draw-{position}"
            row["cluster_identity"].update(
                position=position, signed_draw_receipt_digest=draw_receipt
            )
            clusters.append(row)
        value["endpoints"][0]["b1"]["ordered_binary_values"].extend([0, 1, 0])

    prefix = len(clusters)
    checkpoint_tick = max(row["terminal_tick"] for row in clusters) + 2
    predecessor = clusters[-1]["committed_checkpoint_digest"]
    value.update(
        consumed_prefix=prefix,
        checkpoint_ordinal=batch_count,
        checkpoint_tick=checkpoint_tick,
        predecessor_checkpoint_digest=predecessor,
        expected_head_digest=predecessor,
    )
    value["atomic_publication_intent"].update(
        checkpoint_ordinal=batch_count,
        checkpoint_tick=checkpoint_tick,
        expected_checkpoint_head_digest=predecessor,
    )
    value["schedule"]["horizon"] = prefix + 3
    value["committed_next_batch"].update(
        batch_ordinal=batch_count + 1,
        checkpoint_tick=checkpoint_tick,
        first_position=prefix + 1,
        last_position=prefix + 3,
    )
    return value


def test_original_reader_rejects_checkpoint_before_prior_batch_terminal_tick() -> None:
    contract = "statistical-checkpoint/v1"
    value = _census_b1_checkpoint_with_batches(2)
    clusters = value["ordered_clusters"]

    # The checkpoint may share the latest prior terminal tick; draws must follow it.
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    assert _census_inspect(value).projection_digest == value["self_digest"]

    # Every later draw still waits for the prior batch, with a shared earlier checkpoint.
    for cluster in clusters[3:]:
        cluster["checkpoint_tick"] = 9
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    with pytest.raises(
        ValueError, match="batch checkpoint cannot precede a prior batch's terminal disposition"
    ):
        _census_inspect(value)


@pytest.mark.parametrize("reused_batch", [2, 3])
def test_original_reader_rejects_checkpoint_digest_reused_across_batches(reused_batch: int) -> None:
    contract = "statistical-checkpoint/v1"
    value = _census_b1_checkpoint_with_batches(3)
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    assert _census_inspect(value).projection_digest == value["self_digest"]

    clusters = value["ordered_clusters"]
    first_digest = clusters[0]["committed_checkpoint_digest"]
    for row in clusters:
        if row["batch_ordinal"] == reused_batch:
            row["committed_checkpoint_digest"] = first_digest
    value["self_digest"] = canonical_v1.v1_root_digest(contract, value)
    with pytest.raises(
        ValueError, match="one checkpoint digest cannot commit multiple registered batches"
    ):
        _census_inspect(value)


def _census_topology_report(
    edge_pairs: tuple[tuple[str, str], ...],
    partitions: tuple[tuple[str, ...], ...],
    *,
    terminal: bool,
    partial: bool,
) -> dict[str, Any]:
    group = "fixture-group"
    pin = "sha256:" + "1" * 64
    owner = {
        "contract_id": "fixture-topology-reference/v1",
        "semantic_projection_domain": "agent-assure:fixture-topology-reference/v1",
        **dict.fromkeys(
            (
                "schema_digest",
                "contract_revision_digest",
                "first_writer_acceptance_digest",
                "authority_admission_digest",
                "trust_snapshot_digest",
            ),
            pin,
        ),
    }
    reference = {
        "owner_contract": owner,
        **dict.fromkeys(
            (
                "artifact_digest",
                "exact_file_sha256",
                "subject_digest",
                "scope_digest",
                "signature_envelope_digest",
            ),
            pin,
        ),
        "signer_person_id": "fixture-reviewer",
        "signer_key_id": "fixture-key",
    }
    state_keys = [{"group_id": group, "state_id": state} for state in ("a", "b")]
    states = []
    for key in state_keys:
        state = key["state_id"]
        terminal_state = state == "b" and terminal
        # In the partial case, b's reverse edge is observed but omitted from retention.
        departures = sum(source == state for source, _ in edge_pairs) + int(
            partial and state == "b"
        )
        states.append(
            {
                **key,
                "category": "success" if terminal_state else "ordinary",
                "protection": "protected" if terminal_state else "unprotected",
                "terminal": terminal_state,
                "exposure_count": 2,
                "departure_count": departures,
                "terminal_count": 2 if terminal_state else 0,
                "novelty": "existing",
                "novelty_evidence": reference,
            }
        )

    value = {
        "contract_id": "structural-exploratory-topology-report/v1",
        "artifact_kind": "structural-exploratory-topology-report",
        "schema_version": "1.0.0rc1",
        "self_digest": pin,
        "scope_digest": pin,
        "sources": [
            {
                "source_identity": dict(IDENTITY),
                "source_evidence_digest": pin,
                "group_id": group,
                "cluster_id": "fixture-cluster",
                "source_contract": owner,
                "source_resolution": reference,
            }
        ],
        "policies": dict.fromkeys(
            (
                "transition_definition",
                "cluster_definition",
                "state_identity_definition",
                "protected_state_policy",
                "exploratory_selection_policy",
                "pooling_policy",
                "resource_profile",
                "uncertainty_definition",
                "advisory_limitations",
            ),
            reference,
        ),
        "states": states,
        "edges": [
            {
                "group_id": group,
                "source_state_id": source,
                "target_state_id": target,
                "transition_count": 1,
            }
            for source, target in edge_pairs
        ],
        "components": [
            {
                "group_id": group,
                "component_id": f"component-{index}",
                "state_ids": list(members),
                "decomposition_result": reference,
            }
            for index, members in enumerate(partitions)
        ],
        "self_loops": [
            {
                "group_id": group,
                "state_id": source,
                "transition_count": 1,
            }
            for source, target in edge_pairs
            if source == target
        ],
        "two_cycles": [
            {
                "group_id": group,
                "first_state_id": source,
                "second_state_id": target,
                "first_to_second_count": 1,
                "second_to_first_count": 1,
            }
            for source, target in edge_pairs
            if source < target and (target, source) in edge_pairs
        ],
        "metrics": [
            {
                **state,
                "metric_kind": metric,
                "quantity_kind": "count",
                "unit": "count",
                "estimand_contract": owner,
                "availability": "unavailable",
                "point_estimate": None,
                "uncertainty": {
                    "availability": "unavailable",
                    "reason": "synthetic unavailable",
                    "resource_or_method_receipt": reference,
                },
                "unavailable_reason": "synthetic unavailable",
                "result_reference": reference,
            }
            for state in state_keys
            for metric in ("return", "dwell", "run_concentration")
        ],
        "analyzed_state_keys": state_keys,
        "resources": {
            "limits": {
                "selected_state_budget": 2,
                "selected_edge_budget": len(edge_pairs),
                "wall_milliseconds": 5,
                "memory_bytes": 4096,
                "work_units": 10,
            },
            "profile_digest": pin,
            "observed_wall_milliseconds": 1,
            "observed_peak_memory_bytes": 1024,
            "observed_work_units": 1,
            "observed_state_count": 2,
            "observed_edge_count": len(edge_pairs) + int(partial),
            "protected_state_count": int(terminal),
            "retained_state_count": 2,
            "retained_edge_count": len(edge_pairs),
            "unpooled_state_ledger": reference,
            "unpooled_edge_ledger": reference,
            "truncation_reason": "edge_budget" if partial else "none",
            "immutable_resource_receipt": reference,
        },
        "evaluation_status": "partial_resource_limit" if partial else "evaluated",
        "advisory_limitations": ["synthetic advisory fixture"],
        "unpooled": True,
        "authorization_effect": "none",
        "veto_authority": False,
        "mutates_frozen_confirmatory_map": False,
    }
    for field in (
        "sources",
        "states",
        "edges",
        "components",
        "self_loops",
        "two_cycles",
        "metrics",
        "analyzed_state_keys",
    ):
        value[field].sort(key=_census_raw)
    for field, domain, commitment in (
        ("sources", "exploratory-topology-sources/v1", "source_set_digest"),
        ("states", "exploratory-topology-unpooled-states/v1", "unpooled_state_set_digest"),
        ("edges", "exploratory-topology-unpooled-edges/v1", "unpooled_edge_set_digest"),
    ):
        value[commitment] = _projection_release_digest("agent-assure:" + domain, value[field])
    original_projection = {key: item for key, item in value.items() if key != "self_digest"}
    value["self_digest"] = _projection_release_digest(
        "agent-assure:structural-exploratory-topology-report/v1", original_projection
    )
    return value


@pytest.mark.parametrize(
    ("edges", "partitions", "terminal", "partial", "rejected"),
    [
        ((("a", "b"), ("b", "a")), (("a", "b"),), False, False, False),
        ((("a", "b"),), (("a",), ("b",)), True, False, False),
        ((("a", "b"),), (("a", "b"),), True, False, True),
        ((("a", "a"), ("b", "b")), (("a", "b"),), False, False, True),
        ((("a", "b"),), (("a", "b"),), False, True, False),
    ],
    ids=["reciprocal", "terminal-singleton", "terminal-merged", "self-loops-only", "partial"],
)
def test_topology_original_multistate_component_degree(
    edges: tuple[tuple[str, str], ...],
    partitions: tuple[tuple[str, ...], ...],
    terminal: bool,
    partial: bool,
    rejected: bool,
) -> None:
    value = _census_topology_report(edges, partitions, terminal=terminal, partial=partial)
    if rejected:
        with pytest.raises(
            ValueError, match="multi-state SCC member lacks an internal incoming or outgoing edge"
        ):
            _census_inspect(value)
    else:
        assert _census_inspect(value).projection_digest == value["self_digest"]


@pytest.mark.parametrize("partial", [False, True], ids=["evaluated", "partial"])
def test_topology_original_rejects_split_reciprocal_states_when_evaluated(partial: bool) -> None:
    value = _census_topology_report(
        (("a", "b"), ("b", "a")), (("a",), ("b",)), terminal=False, partial=partial
    )
    if partial:
        assert _census_inspect(value).projection_digest == value["self_digest"]
    else:
        with pytest.raises(
            ValueError, match="reciprocal transitions cannot span different supplied SCCs"
        ):
            _census_inspect(value)


def _census_approval_receipt() -> dict[str, Any]:
    """Real public DTO construction; the fixtures confer no signature authority."""
    contract = "approval-receipt/v1"
    identity = dict(IDENTITY)
    identity_digest = _projection_release_digest("agent-assure:source-event-identity/v1", identity)
    source = {
        "kind": "contract",
        "contract_id": "source-event-identity/v1",
        "instance_id": identity_digest,
        "digest": identity_digest,
    }

    def external(kind: str) -> dict[str, Any]:
        return {
            "kind": "external",
            "dependency_kind": kind,
            "instance_id": "unsigned-census-" + kind,
            "digest": _RELEASE_DIGEST,
            "digest_basis": "exact-file-bytes",
            "projection_domain": None,
        }

    schema, trust, policy = (external(kind) for kind in ("schema", "trust", "policy"))
    schema_binding = {"kind": "external", "target": schema, "binding_role": "schema"}
    dependencies = [
        {"kind": "current", "target": source},
        schema_binding,
        {"kind": "external", "target": trust, "binding_role": "trust"},
        {"kind": "external", "target": policy, "binding_role": "policy"},
    ]
    dependencies.sort(key=_census_raw)
    nodes = [
        {"reference": reference, "scope_digest": None, "lineage_positions": [], "dependencies": []}
        for reference in (schema, trust, policy)
    ]
    nodes.append(
        {
            "reference": source,
            "scope_digest": _RELEASE_DIGEST,
            "lineage_positions": [],
            "dependencies": [schema_binding],
        }
    )
    nodes.sort(key=lambda node: _census_raw(node["reference"]))
    edges = [{"source": {"kind": "subject"}, "dependency": row} for row in dependencies]
    edges.append({"source": source, "dependency": schema_binding})
    edges.sort(key=_census_raw)
    value = {
        "contract_id": contract,
        "artifact_kind": "approval-receipt",
        "schema_version": "1.0.0rc1",
        "record_id": "census-approval",
        "scope_digest": _RELEASE_DIGEST,
        "self_digest": _RELEASE_OTHER_DIGEST,
        "dependency_graph": {
            "subject": {
                "contract_id": contract,
                "instance_id": "census-approval",
                "scope_digest": _RELEASE_DIGEST,
                "lineage_positions": [],
                "dependencies": dependencies,
            },
            "nodes": nodes,
            "edges": edges,
        },
        "approval_id": "census-approval",
        "approval_generation": 0,
        "candidate_subject_digest": _RELEASE_DIGEST,
        "run_id": identity["run_id"],
        "tenant_id": "census-tenant",
        "action_id": "census-action",
        "action_version_digest": _RELEASE_DIGEST,
        "source_identity": identity,
        "authority_id": "unsigned-census-authority",
        "authority_reference": trust,
        "authority_admission_reference": policy,
        "signature_profile": "signature-envelope/v1",
        "signature_policy_reference": policy,
        "validity": {
            "issued_at_utc": "2026-11-13T00:00:00Z",
            "valid_from_utc": "2026-11-13T00:00:00Z",
            "valid_until": {"kind": "finite", "at_utc": "2026-11-14T00:00:00Z"},
            "lower_inclusive": True,
            "upper_inclusive": True,
            "time_authority_reference": trust,
            "validity_policy_reference": policy,
        },
        "capacity": 1,
        "capacity_policy_reference": None,
        "use_policy_reference": policy,
        "revocation_reference": trust,
    }
    value["self_digest"] = _projection_release_digest(
        "agent-assure:" + contract,
        {key: item for key, item in value.items() if key != "self_digest"},
    )
    return value


def test_original_census_selects_the_actual_full_public_models_for_exact42_roots() -> None:
    from agent_assure.schema.export import _V1_SCHEMA_MODELS

    assert set(_V1_SCHEMA_MODELS) == set(V1_SCHEMA_CONTRACT_IDS)
    assert len(_V1_SCHEMA_MODELS) == 42
    for contract, model_type in _V1_SCHEMA_MODELS.items():
        assert canonical_v1._v1_original_model_type(contract) is model_type
    assert (
        canonical_v1._v1_original_model_type("approval-allocation-proof-bundle/v1")
        is matching_wire.AuthorizationProofBundle
    )


def test_original_census_source_identity_retains_raw_bytes_and_its_value_exception() -> None:
    compact = _census_raw(dict(IDENTITY))
    spaced = json.dumps(IDENTITY, indent=2).encode()
    expected = (
        "sha256:"
        + hashlib.sha256(b"agent-assure:source-event-identity/v1\0" + KNOWN_BYTES).hexdigest()
    )
    readings = [
        canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id="source-event-identity/v1",
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=expected,
        )
        for raw in (compact, spaced)
    ]
    assert readings[0].original_sha256 != readings[1].original_sha256
    for reading in readings:
        assert reading.canonical_original_bytes == reading.projection_bytes == KNOWN_BYTES
        assert reading.projection_digest == expected
        assert reading.typed_reference_occurrences == reading.declared_graph_paths == ()
        assert not hasattr(reading, "require_resolved")


@pytest.mark.parametrize("contract", tuple(_RELEASE_PROJECTION_MODELS))
def test_original_census_validates_real_release_roots_and_separates_declared_graphs(
    contract: str,
) -> None:
    value = _release_projection_fixture(contract)
    value["self_digest"] = _projection_release_digest(
        "agent-assure:" + contract,
        {key: item for key, item in value.items() if key != "self_digest"},
    )
    reading = _census_inspect(value)
    assert reading.canonical_original_bytes == _census_raw(value)
    assert reading.projection_digest == value["self_digest"]
    assert ("digest_graph",) in reading.declared_graph_paths
    assert all(
        row.declared_graph_path is None
        or row.wire_path[: len(row.declared_graph_path)] == row.declared_graph_path
        for row in reading.typed_reference_occurrences
    )


def test_original_census_keeps_physical_reference_multiplicity_without_schema_invention() -> None:
    value = _census_approval_receipt()
    assert matching_wire.ApprovalReceipt.model_validate(value).model_dump(mode="json") == value
    reading = _census_inspect(value)
    payload = {
        row.wire_path: row
        for row in reading.typed_reference_occurrences
        if row.declared_graph_path is None
    }
    assert set(payload) == {
        ("authority_reference",),
        ("authority_admission_reference",),
        ("signature_policy_reference",),
        ("validity", "time_authority_reference"),
        ("validity", "validity_policy_reference"),
        ("use_policy_reference",),
        ("revocation_reference",),
    }
    assert (
        payload[("authority_reference",)].canonical_reference_bytes
        == payload[("revocation_reference",)].canonical_reference_bytes
    )
    assert reading.declared_graph_paths == (("dependency_graph",),)
    assert any(
        row.declared_graph_path == ("dependency_graph",)
        for row in reading.typed_reference_occurrences
    )
    assert ("candidate_subject_digest",) in {
        row.wire_path for row in reading.unclassified_digest_strings
    }
    assert not any(row.reference_kind == "contract" for row in payload.values())
    assert not hasattr(reading, "accepted")


def test_original_census_does_not_replace_public_semantics_with_a_recomputed_claim() -> None:
    value = _census_approval_receipt()
    value["run_id"] = "a-different-run"
    value["self_digest"] = _projection_release_digest(
        "agent-assure:approval-receipt/v1",
        {key: item for key, item in value.items() if key != "self_digest"},
    )
    with pytest.raises(ValueError, match="different run"):
        _census_inspect(value)


@pytest.mark.parametrize("change", ("missing-null", "duplicate-node"))
def test_original_census_rejects_missing_fields_and_aliases_without_repair(change: str) -> None:
    value = _census_approval_receipt()
    if change == "missing-null":
        del value["capacity_policy_reference"]
    elif change == "duplicate-node":
        value["dependency_graph"]["nodes"].append(
            copy.deepcopy(value["dependency_graph"]["nodes"][0])
        )
    raw = _census_raw(value)
    expected_projection = _projection_release_digest(
        "agent-assure:approval-receipt/v1",
        {key: item for key, item in value.items() if key != "self_digest"},
    )
    with pytest.raises(ValueError):
        canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id="approval-receipt/v1",
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=expected_projection,
        )


def test_original_census_checks_stale_self_after_a_valid_independent_projection() -> None:
    contract = "channel-artifact-manifest/v1"
    value = _release_projection_fixture(contract)
    expected_projection = _projection_release_digest(
        "agent-assure:" + contract,
        {key: item for key, item in value.items() if key != "self_digest"},
    )
    value["self_digest"] = (
        _RELEASE_DIGEST if expected_projection != _RELEASE_DIGEST else _RELEASE_OTHER_DIGEST
    )
    # This actual public legacy DTO admits the claim's shape; the checker must
    # still compare the stale claim after the independently correct commitment.
    _RELEASE_PROJECTION_MODELS[contract].model_validate(value)
    raw = _census_raw(value)
    with pytest.raises(ValueError, match="self-digest differs"):
        canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id=contract,
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=expected_projection,
        )


@pytest.mark.parametrize("mismatch", ("raw", "contract", "projection", "unknown"))
def test_original_census_requires_all_independent_commitments(mismatch: str) -> None:
    value = dict(IDENTITY)
    raw = _census_raw(value)
    kwargs = {
        "expected_contract_id": "source-event-identity/v1",
        "expected_original_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "expected_projection_digest": canonical_v1.v1_root_digest(
            "source-event-identity/v1", value
        ),
    }
    if mismatch == "raw":
        raw = _census_raw({**value, "event_id": "same-shaped-substitution"})
    elif mismatch == "contract":
        kwargs["expected_contract_id"] = "signature-envelope/v1"
    elif mismatch == "projection":
        kwargs["expected_projection_digest"] = _RELEASE_DIGEST
    else:
        kwargs["expected_contract_id"] = "unregistered-root/v1"
    with pytest.raises(ValueError):
        canonical_v1.inspect_v1_original_content(raw, **kwargs)


@pytest.mark.parametrize(
    "raw",
    (
        b'{"identity_contract_id":"source-event-identity/v1","event_id":"a","event_id":"b"}',
        b'{"contract_id":"source-event-identity/v1","value":NaN}',
        b'{"contract_id":"source-event-identity/v1","value":1.5}',
        b'{"value":' + b"[" * 33 + b"0" + b"]" * 33 + b"}",
        b'{"value":9007199254740992}',
        b'{"value":"\\ud800"}',
    ),
)
def test_original_census_rejects_hostile_original_JSON_before_any_authority(raw: bytes) -> None:
    with pytest.raises(ValueError):
        canonical_v1.inspect_v1_original_content(
            raw,
            expected_contract_id="source-event-identity/v1",
            expected_original_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            expected_projection_digest=_RELEASE_DIGEST,
        )


def test_original_census_rejects_cached_models_and_the_existing_byte_budget_overflow() -> None:
    for raw in (
        dict(IDENTITY),
        SourceEventIdentity.model_validate(IDENTITY),
        b" " * (8 * 1024 * 1024 + 1),
    ):
        with pytest.raises(ValueError):
            canonical_v1.inspect_v1_original_content(
                raw,
                expected_contract_id="source-event-identity/v1",
                expected_original_sha256=_RELEASE_DIGEST,
                expected_projection_digest=_RELEASE_DIGEST,
            )


@pytest.mark.parametrize(
    "module, parser_name",
    (
        (canonical_v1, "_v1_original_json"),
        (matching_wire, "_matching_original_json"),
    ),
)
@pytest.mark.parametrize(
    "token, expected",
    (
        ("0", 0),
        ("-0", 0),
        ("1", 1),
        ("-1", -1),
        ("9007199254740991", 9007199254740991),
        ("-9007199254740991", -9007199254740991),
    ),
)
def test_original_integer_parser_preserves_safe_boundaries(
    module: Any,
    parser_name: str,
    token: str,
    expected: int,
) -> None:
    raw = b'{"number":' + token.encode("ascii") + b"}"
    assert getattr(module, parser_name)(raw) == {"number": expected}


@pytest.mark.parametrize(
    "module, parser_name",
    (
        (canonical_v1, "_v1_original_json"),
        (matching_wire, "_matching_original_json"),
    ),
)
@pytest.mark.parametrize(
    "token",
    (
        "9007199254740992",
        "-9007199254740992",
        "10000000000000000",
        "-10000000000000000",
        "7" * 10_000,
    ),
)
def test_original_unsafe_integer_rejects_before_integer_conversion(
    module: Any,
    parser_name: str,
    token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_assure.schema import v1_base as raw_core

    def unexpected_integer_conversion(value: str) -> int:
        raise AssertionError("unsafe original token reached integer conversion")

    observed_tokens: list[str] = []
    integer_callback = module.parse_v1_original_integer

    def observed_integer_callback(value: str) -> int:
        observed_tokens.append(value)
        return integer_callback(value)

    monkeypatch.setattr(raw_core, "int", unexpected_integer_conversion, raising=False)
    monkeypatch.setattr(module, "parse_v1_original_integer", observed_integer_callback)
    raw = b'{"number":' + token.encode("ascii") + b"}"
    with pytest.raises(ValueError, match="safe|RFC8785"):
        getattr(module, parser_name)(raw)
    assert observed_tokens == [token]


@pytest.mark.parametrize(
    "token",
    (
        "",
        "-",
        "+1",
        "01",
        "-01",
        "1.0",
        "1e0",
        " 1",
        "1 ",
        "１２",
        True,
        1,
        None,
        b"1",
    ),
)
def test_original_integer_callback_is_closed_to_exact_decimal_tokens(token: Any) -> None:
    from agent_assure.schema.v1_base import parse_v1_original_integer

    with pytest.raises(ValueError):
        parse_v1_original_integer(token)


def test_original_integer_safe_range_property() -> None:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    from agent_assure.schema.v1_base import parse_v1_original_integer

    limit = (1 << 53) - 1

    @settings(max_examples=150, derandomize=True)
    @given(st.integers(-limit, limit))
    def round_trip(value: int) -> None:
        assert parse_v1_original_integer(str(value)) == value

    @settings(max_examples=100, derandomize=True)
    @given(st.integers(limit + 1, limit * 10))
    def reject(value: int) -> None:
        with pytest.raises(ValueError):
            parse_v1_original_integer(str(value))
        with pytest.raises(ValueError):
            parse_v1_original_integer(str(-value))

    round_trip()
    reject()


def _recommit_topology_fixture(value: dict[str, Any]) -> None:
    for field in (
        "sources",
        "states",
        "edges",
        "components",
        "self_loops",
        "two_cycles",
        "metrics",
        "analyzed_state_keys",
    ):
        value[field].sort(key=_census_raw)
    for field, label, commitment in (
        ("sources", "exploratory-topology-sources/v1", "source_set_digest"),
        ("states", "exploratory-topology-unpooled-states/v1", "unpooled_state_set_digest"),
        ("edges", "exploratory-topology-unpooled-edges/v1", "unpooled_edge_set_digest"),
    ):
        value[commitment] = _projection_release_digest("agent-assure:" + label, value[field])
    value["self_digest"] = _projection_release_digest(
        "agent-assure:structural-exploratory-topology-report/v1",
        {key: item for key, item in value.items() if key != "self_digest"},
    )


def _estimated_topology_fixture() -> dict[str, Any]:
    value = _census_topology_report(
        (("a", "b"), ("b", "a")), (("a", "b"),), terminal=False, partial=False
    )
    metric = value["metrics"][0]
    metric.update(
        quantity_kind="fraction",
        unit="fraction",
        availability="estimated",
        point_estimate={"representation": "rational", "numerator": "1", "denominator": "2"},
        unavailable_reason=None,
    )
    metric["uncertainty"] = {
        "availability": "diagnostic_interval",
        "lower": {"representation": "rational", "numerator": "0", "denominator": "1"},
        "upper": {"representation": "rational", "numerator": "1", "denominator": "1"},
        "assurance": "diagnostic",
        "owner_contract": copy.deepcopy(metric["estimand_contract"]),
        "result_reference": copy.deepcopy(metric["result_reference"]),
    }
    return value


@pytest.mark.parametrize("kind", ["fraction", "count", "duration", "dimensionless"])
def test_topology_diagnostic_estimate_exact_quantity(kind: str) -> None:
    value = _estimated_topology_fixture()
    metric = value["metrics"][0]
    metric["quantity_kind"] = kind
    if kind == "count":
        metric["point_estimate"] = {
            "representation": "rational",
            "numerator": "1",
            "denominator": "1",
        }
    _recommit_topology_fixture(value)
    assert _census_inspect(value).projection_digest == value["self_digest"]
    assert value["authorization_effect"] == "none"


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("reverse-interval", "diagnostic uncertainty interval is reversed"),
        ("interval-owner", "uncertainty result differs"),
        ("metric-owner", "metric is not bound"),
        ("negative", "uncertainty data cannot be negative"),
        ("outside-unit", "fraction estimate is outside"),
        ("count-denominator", "count representation must have denominator one"),
        ("outside-interval", "interval does not contain"),
        ("interval-unit", "fraction uncertainty exceeds one"),
        ("missing-point", "estimated metric requires its point"),
        ("retained-count", "resource retained counts disagree"),
        ("observed-count", "fewer observed than retained"),
        ("protected-count", "protected state must remain"),
        ("unknown-analysis", "analysis keys repeat or invent"),
        ("truncated", "cannot hide truncation"),
        ("departures", "departures differ from exact edge counts"),
        ("missing-cycle", "two-cycle rows must preserve"),
        ("missing-decomposition", "decomposition must cover"),
        ("missing-metric", "retain each metric"),
        ("duplicate-metric", "metric duplicates or binds"),
        ("unknown-edge", "unknown unpooled endpoint"),
        ("bad-state-group", "state set repeats a key or invents"),
    ],
)
def test_topology_diagnostic_and_resource_fail_closed(mutation: str, message: str) -> None:
    value = _estimated_topology_fixture()
    metric = value["metrics"][0]
    interval = metric["uncertainty"]
    if mutation == "reverse-interval":
        interval["lower"] = {"representation": "rational", "numerator": "2", "denominator": "1"}
    elif mutation == "interval-owner":
        interval["owner_contract"]["schema_digest"] = "sha256:" + "d" * 64
    elif mutation == "metric-owner":
        metric["estimand_contract"] = dict(
            metric["estimand_contract"], schema_digest="sha256:" + "d" * 64
        )
    elif mutation == "negative":
        interval["lower"] = {"representation": "rational", "numerator": "-1", "denominator": "1"}
    elif mutation == "outside-unit":
        metric["point_estimate"] = {
            "representation": "rational",
            "numerator": "2",
            "denominator": "1",
        }
    elif mutation == "count-denominator":
        metric["quantity_kind"] = "count"
    elif mutation == "outside-interval":
        interval["lower"] = {"representation": "rational", "numerator": "3", "denominator": "4"}
    elif mutation == "interval-unit":
        interval["upper"] = {"representation": "rational", "numerator": "2", "denominator": "1"}
    elif mutation == "missing-point":
        metric["point_estimate"] = None
    elif mutation == "retained-count":
        value["resources"]["retained_state_count"] = 1
    elif mutation == "observed-count":
        value["resources"]["observed_state_count"] = 1
    elif mutation == "protected-count":
        value["resources"]["protected_state_count"] = 1
    elif mutation == "unknown-analysis":
        value["analyzed_state_keys"][0]["state_id"] = "unknown"
    elif mutation == "truncated":
        value["resources"]["truncation_reason"] = "edge_budget"
    elif mutation == "departures":
        value["states"][0]["departure_count"] = 2
    elif mutation == "missing-cycle":
        value["two_cycles"] = []
    elif mutation == "missing-decomposition":
        value["components"] = []
    elif mutation == "missing-metric":
        value["metrics"].pop()
    elif mutation == "duplicate-metric":
        duplicate = copy.deepcopy(metric)
        duplicate["unit"] = "another-unit"
        value["metrics"].append(duplicate)
    elif mutation == "unknown-edge":
        value["edges"][0]["target_state_id"] = "unknown"
    else:
        value["states"][0]["group_id"] = "unknown"
    _recommit_topology_fixture(value)
    with pytest.raises(ValueError, match=message):
        _census_inspect(value)


@pytest.mark.parametrize(
    "mutation", [None, "analyzed", "missing-truncation", "unexhausted", "lost-protected"]
)
def test_topology_protected_budget_preserves_all_counts(mutation: str | None) -> None:
    value = _census_topology_report(
        (("a", "b"), ("b", "a")), (("a", "b"),), terminal=False, partial=False
    )
    for state in value["states"]:
        state["protection"] = "protected"
    resources = value["resources"]
    resources["protected_state_count"] = 2
    resources["limits"]["selected_state_budget"] = 1
    resources["truncation_reason"] = "protected_state_budget"
    value.update(
        evaluation_status="not_evaluated_protected_state_budget",
        analyzed_state_keys=[],
        components=[],
        metrics=[],
    )
    message = "protected budget exhaustion"
    if mutation == "analyzed":
        value["analyzed_state_keys"] = [{"group_id": "fixture-group", "state_id": "a"}]
    elif mutation == "missing-truncation":
        resources["truncation_reason"] = "none"
    elif mutation == "unexhausted":
        resources["limits"]["selected_state_budget"] = 2
        message = "status has no corresponding exhausted budget"
    elif mutation == "lost-protected":
        resources["protected_state_count"] = 1
        message = "protected state must remain"
    _recommit_topology_fixture(value)
    if mutation is None:
        assert _census_inspect(value).projection_digest == value["self_digest"]
        assert resources["retained_state_count"] == resources["protected_state_count"] == 2
    else:
        with pytest.raises(ValueError, match=message):
            _census_inspect(value)
